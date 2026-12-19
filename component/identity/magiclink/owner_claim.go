package magiclink

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// OwnerClaim is a single-purpose sender for an operator-provisioned mailbox.
// It is never installed on the issuer handling public sign-in requests.
type OwnerClaim struct {
	id, email, origin                    string
	addr, host, username, password, from string
	roots                                *x509.CertPool
}

var errOwnerMail = errors.New("owner claim delivery failed")

func mailbox(raw string) bool {
	addr, err := mail.ParseAddress(raw)
	return err == nil && addr.Address == raw && !strings.ContainsAny(raw, "\r\n")
}

// OwnerClaimFromEnv leaves hosted claims off unless SMTP delivery is enabled.
// A partial configuration fails at startup rather than silently losing mail.
func OwnerClaimFromEnv(cfg identity.Config) (*OwnerClaim, error) {
	return ownerTransport(cfg, false)
}

func ownerTransport(cfg identity.Config, first bool) (*OwnerClaim, error) {
	get := func(name string) string { return os.Getenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_" + name) }
	c := &OwnerClaim{email: cfg.Bootstrap.OwnerEmail, origin: strings.TrimRight(cfg.BaseURL, "/"),
		addr: get("ADDR"), username: get("USERNAME"), password: get("PASSWORD"), from: get("FROM")}
	ca := get("CA_FILE")
	if c.addr == "" && c.username == "" && c.password == "" && c.from == "" && ca == "" {
		return nil, nil
	}
	invalid := errors.New("invalid hosted owner claim configuration")
	u, err := url.Parse(c.origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
		cfg.DeployProvider == "" || cfg.LocalPasskeyOnly() || (!first && !cfg.Bootstrap.HasAllRequired()) || cfg.SigningKeyB64 == "" ||
		(!first && !mailbox(c.email)) || !mailbox(c.from) || c.username == "" || c.password == "" || strings.ContainsAny(c.username+c.password, "\x00\r\n") {
		return nil, invalid
	}
	host, port, err := net.SplitHostPort(c.addr)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || host == "" {
		return nil, invalid
	}
	c.host = host
	if ca != "" {
		data, err := os.ReadFile(ca)
		c.roots = x509.NewCertPool()
		if err != nil || !c.roots.AppendCertsFromPEM(data) {
			return nil, invalid
		}
	}
	if first {
		return c, nil
	}
	// Replicas of one installation use the same opaque request ID. A new
	// revision selects a different request, invalidating earlier codes.
	revision := os.Getenv("MEMQL_IDENTITY_BOOTSTRAP_CLAIM_REVISION")
	if revision == "" {
		revision = "1"
	}
	key := hmac.New(sha256.New, []byte(cfg.SigningKeyB64))
	fmt.Fprintf(key, "owner-claim\x00%s\x00%s\x00%s\x00%s", c.origin, cfg.Bootstrap.Domain, c.email, revision)
	c.id = hex.EncodeToString(key.Sum(nil))
	return c, nil
}

// IssueLocked runs only on a startup that holds the cross-replica bootstrap
// lock. The original settings, not a new environment value, own the address.
func (c *OwnerClaim) IssueLocked(ctx context.Context, issuer *Issuer) error {
	pending, err := issuer.Store.PendingOwnerSetup(ctx, issuer.Cfg)
	if err != nil {
		return err
	}
	if pending == nil || pending.Settings.BootstrapEmail != c.email || pending.Settings.ClusterDomain != issuer.Cfg.Bootstrap.Domain {
		return identity.ErrBootstrapEnrollment
	}
	row, err := issuer.Store.LookupMagicLinkById(ctx, c.id)
	if err != nil || row != nil {
		return err
	}
	dedicated := *issuer
	dedicated.Sender = c
	_, err = dedicated.Issue(ctx, IssueInput{Email: c.email, State: "setup", AdminSession: true, Unbound: true, Bootstrap: true, ownerRequest: c.id})
	return err
}

func (c *OwnerClaim) matches(row *identity.MagicLinkRow, hash string) bool {
	if row == nil || strings.TrimPrefix(row.ID, "v1:identity:magicLinkRequest:") != c.id || row.Email != c.email ||
		!hmac.Equal([]byte(row.TokenHash), []byte(hash)) || row.HasBinding() || row.InvitationId != "" ||
		!row.ConsumedAt.IsZero() || !row.ExpiresAt.After(time.Now()) {
		return false
	}
	client, redirect, state, challenge, method, bootstrap, admin, err := decodeOAuthCtx(row.OAuthCtxJSON)
	return err == nil && bootstrap && admin && state == "setup" && client == "" && redirect == "" && challenge == "" && method == ""
}

func (c *OwnerClaim) Finish(ctx context.Context, v *Verifier, code string) (string, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(code)
	if err != nil || len(raw) != 32 || len(code) != 43 {
		return "", ErrInvalidToken
	}
	answer, err := v.Finish(ctx, FinishInput{RequestId: c.id, owner: c, ownerHash: HashMagicLinkToken(code)})
	if err != nil {
		return "", err
	}
	if !answer.Bootstrap || answer.EnrollmentToken == "" {
		return "", ErrInvalidToken
	}
	return answer.EnrollmentToken, nil
}

func (c *OwnerClaim) SendSignInDisabledNotice(context.Context, NoticeInput) error {
	return errOwnerMail
}

// Never include the code in a URL. Do not expose SMTP responses to the
// caller or logger: a remote server can echo any part of a message.
func (c *OwnerClaim) SendMagicLink(ctx context.Context, in SendInput) error {
	if !in.Bootstrap || in.Email != c.email || len(in.ownerCode) != 43 {
		return errOwnerMail
	}
	return c.deliver(ctx, c.email, fmt.Sprintf("Use this code only with your installation at %s.\r\nCode: %s\r\nThe code expires in %d seconds. Complete registration with your passkey.\r\n", c.origin, in.ownerCode, int(in.ExpiresIn.Seconds())))
}

// FirstOwnerDelivery uses dedicated setup SMTP credentials. Verification
// links are limited to the instance shell and have no sign-in authority.
func FirstOwnerDelivery(cfg identity.Config) (func(context.Context, string, string, time.Duration) error, error) {
	b := cfg.Bootstrap
	if b.OwnerEmail != "" || b.OwnerFirstName != "" || b.OwnerLastName != "" || b.OwnerGender != "" || b.OwnerPhone != "" || b.OwnerPrimaryRole != "" || b.OwnerBirthdate != "" || b.Domain == "" || cfg.ShellOrigin() == "" {
		return nil, errOwnerMail
	}
	sender, err := ownerTransport(cfg, true)
	if err != nil || sender == nil {
		return nil, errOwnerMail
	}
	prefix := cfg.ShellOrigin() + "/identity/setup#verify="
	return func(ctx context.Context, address, link string, ttl time.Duration) error {
		key, ok := strings.CutPrefix(link, prefix)
		if !ok || !linkPart.MatchString(key) || !mailbox(address) || ttl <= 0 || ttl > 10*time.Minute {
			return errOwnerMail
		}
		return sender.deliver(ctx, address, fmt.Sprintf("You requested ownership of %s. Open this link in the browser where you started and confirm your email. It expires in %d seconds.\r\n\r\n%s\r\n\r\nIf you did not request setup, ignore this message. Never forward this link.\r\n", cfg.ShellOrigin(), int(ttl.Seconds()), link))
	}, nil
}

func (c *OwnerClaim) deliver(ctx context.Context, to, message string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{ServerName: c.host, MinVersion: tls.VersionTLS12, RootCAs: c.roots}}
	conn, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return errOwnerMail
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return errOwnerMail
	}
	client, err := smtp.NewClient(conn, c.host)
	if err != nil {
		return errOwnerMail
	}
	defer client.Close()
	if client.Auth(smtp.PlainAuth("", c.username, c.password, c.host)) != nil || client.Mail(c.from) != nil || client.Rcpt(to) != nil {
		return errOwnerMail
	}
	body, err := client.Data()
	if err != nil {
		return errOwnerMail
	}
	_, err = fmt.Fprintf(body, "From: %s\r\nTo: %s\r\nSubject: Verify installation ownership\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s", c.from, to, message)
	if err != nil || body.Close() != nil {
		return errOwnerMail
	}
	_ = client.Quit()
	return nil
}

// OwnershipDelivery delivers a single role handoff to the installer's own
// origin. The invitation grants no session and requires a passkey ceremony.
func OwnershipDelivery(cfg identity.Config) (func(context.Context, string, string, string) error, error) {
	sender, err := ownerTransport(cfg, true)
	if err != nil || sender == nil || cfg.ShellOrigin() == "" {
		return nil, errOwnerMail
	}
	return func(ctx context.Context, address, scope, key string) error {
		if !mailbox(address) || !linkPart.MatchString(key) || (scope != "organization" && scope != "instance") {
			return errOwnerMail
		}
		role := "Organization Owner"
		if scope == "instance" {
			role = "Instance Owner"
		}
		link := cfg.ShellOrigin() + "/identity/setup#handoff=" + key
		return sender.deliver(ctx, address, fmt.Sprintf("You are invited to become %s on %s. Review and accept using a passkey within 24 hours.\r\n\r\n%s\r\n\r\nIf this was unexpected, ignore this message. Never forward this link.\r\n", role, cfg.ShellOrigin(), link))
	}, nil
}
