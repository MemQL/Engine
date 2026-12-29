package magiclink

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/stretchr/testify/require"
)

// tookMail is one message a mail server took, and who sent it to whom.
type tookMail struct{ login, from, to, message string }

// mailServer is a mail server on this machine that takes every message, with
// the certificate it is checked against.
func mailServer(t *testing.T) (address, authority string, took <-chan tookMail) {
	t.Helper()
	test := httptest.NewTLSServer(http.NotFoundHandler())
	defer test.Close()
	authority = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: test.Certificate().Raw}))
	server, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: test.TLS.Certificates})
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	out := make(chan tookMail, 1)
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			tp, mail := textproto.NewConn(conn), tookMail{}
			_ = tp.PrintfLine("220 local")
			for {
				line, err := tp.ReadLine()
				if err != nil {
					break
				}
				verb, rest, _ := strings.Cut(line, ":")
				switch {
				case strings.HasPrefix(line, "EHLO "):
					_ = tp.PrintfLine("250-local\r\n250 AUTH PLAIN")
				case strings.HasPrefix(line, "AUTH PLAIN "):
					login, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "AUTH PLAIN "))
					mail.login = strings.ReplaceAll(string(login), "\x00", " ")
					_ = tp.PrintfLine("235 accepted")
				case verb == "MAIL FROM":
					mail.from = rest
					_ = tp.PrintfLine("250 OK")
				case verb == "RCPT TO":
					mail.to = rest
					_ = tp.PrintfLine("250 OK")
				case line == "DATA":
					_ = tp.PrintfLine("354 send")
					message, _ := tp.ReadDotBytes()
					mail.message = string(message)
					_ = tp.PrintfLine("250 OK")
					out <- mail
				default:
					_ = tp.PrintfLine("221 bye")
				}
			}
			_ = tp.Close()
		}
	}()
	return server.Addr().String(), authority, out
}

func takeMail(t *testing.T, took <-chan tookMail) tookMail {
	t.Helper()
	select {
	case mail := <-took:
		return mail
	case <-time.After(5 * time.Second):
		t.Fatal("no message reached the mail server")
		return tookMail{}
	}
}

const mailShell = "https://os.example.test"

// mailingInstance is an instance that may send letters.
func mailingInstance() identity.Config {
	cfg := identity.Config{BaseURL: "https://identity.example.test", DeployProvider: "kubernetes", SigningKeyB64: "test", CORSAllowedOrigins: []string{mailShell}}
	cfg.Bootstrap.Domain = "example.test"
	return cfg
}

// mailSettings are the settings of a sender: BOOTSTRAP is the claim mailbox, and BROWSER sends
// the sign-in emails. What values does not name is not set.
func mailSettings(t *testing.T, prefix string, values map[string]string) {
	t.Helper()
	for _, name := range []string{"ORIGIN", "PROVIDER", "FROM", "SMTP_ADDR", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM", "SMTP_CA_FILE"} {
		t.Setenv("MEMQL_IDENTITY_"+prefix+"_"+name, values[name])
	}
}

func claimMailboxHere(t *testing.T) <-chan tookMail {
	t.Helper()
	address, authority, took := mailServer(t)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, []byte(authority), 0o600))
	mailSettings(t, "BOOTSTRAP", map[string]string{"SMTP_ADDR": address, "SMTP_USERNAME": "claims", "SMTP_PASSWORD": "fixture", "SMTP_FROM": "claims@example.test", "SMTP_CA_FILE": ca})
	return took
}

// signInMailboxHere sends the sign-in emails from a mailbox on this machine.
func signInMailboxHere(t *testing.T) (Sender, <-chan tookMail) {
	t.Helper()
	address, authority, took := mailServer(t)
	mailSettings(t, "BROWSER", map[string]string{"ORIGIN": mailShell, "SMTP_ADDR": address, "SMTP_USERNAME": "signin", "SMTP_PASSWORD": "fixture", "SMTP_FROM": "signin@example.test"})
	_, sender, err := BrowserMailFromEnv(mailingInstance())
	require.NoError(t, err)
	sender.(*browserMailer).roots = x509.NewCertPool()
	require.True(t, sender.(*browserMailer).roots.AppendCertsFromPEM([]byte(authority)))
	return sender, took
}

// signInAdapter sends the sign-in emails with an adapter, and none is sent here.
func signInAdapter(t *testing.T) Sender {
	t.Helper()
	mailSettings(t, "BROWSER", map[string]string{"ORIGIN": mailShell, "PROVIDER": "mailer", "FROM": "signin@example.test"})
	_, sender, err := BrowserMailWithDelivery(mailingInstance(), func(context.Context, string, string, string, time.Duration) error {
		t.Error("a letter went out as a sign-in email")
		return nil
	})
	require.NoError(t, err)
	return sender
}

// Where places decide there is one Owner, and no letter speaks of another.
func TestTheOneOwnersLetters(t *testing.T) {
	ctx, key := context.Background(), strings.Repeat("k", 43)
	mailSettings(t, "BOOTSTRAP", nil)
	sender, took := signInMailboxHere(t)
	send, err := OwnershipDelivery(mailingInstance(), sender, nil)
	require.NoError(t, err)
	require.NoError(t, send(ctx, "next@example.test", "instance", key))
	mail := takeMail(t, took)
	require.Contains(t, mail.message, "Subject: You are invited to become the Owner\n")
	require.Contains(t, mail.message, "You are invited to become the Owner on "+mailShell+".")
	require.Error(t, send(ctx, "next@example.test", "organization", key))

	tell, err := RecoveryLetters(mailingInstance(), sender, nil)
	require.NoError(t, err)
	require.NoError(t, tell(ctx, RecoveryLetter{To: "next@example.test", Owns: "instance", OpensAt: time.Now()}))
	require.Contains(t, takeMail(t, took).message, "Subject: Somebody used the recovery key of the Owner\n")
}

// A role invitation goes out through the sender of the sign-in emails when
// that one can write it, and through the claim mailbox when it cannot.
func TestARoleInvitationGoesOutThroughTheSignInSender(t *testing.T) {
	authtest.RolesDecide(t)
	ctx := context.Background()
	cfg := mailingInstance()
	key := strings.Repeat("k", 43)
	link := mailShell + "/identity/setup#handoff=" + key

	t.Run("an adapter that writes them", func(t *testing.T) {
		mailSettings(t, "BOOTSTRAP", nil)
		var got []OwnerInvitation
		var answer error
		send, err := OwnershipDelivery(cfg, signInAdapter(t), func(_ context.Context, in OwnerInvitation) error {
			got = append(got, in)
			return answer
		})
		require.NoError(t, err)
		require.NoError(t, send(ctx, "next@example.test", "organization", key))
		require.NoError(t, send(ctx, "next@example.test", "instance", key))
		require.Equal(t, []OwnerInvitation{
			{From: "signin@example.test", To: "next@example.test", Role: "Organization Owner", Link: link, Lifetime: 24 * time.Hour},
			{From: "signin@example.test", To: "next@example.test", Role: "Instance Owner", Link: link, Lifetime: 24 * time.Hour},
		}, got)
		for _, bad := range [][3]string{
			{"Next <next@example.test>", "organization", key},
			{"next@example.test", "viewer", key},
			{"next@example.test", "", key},
			{"next@example.test", "organization", key + "k"},
		} {
			require.Error(t, send(ctx, bad[0], bad[1], bad[2]))
		}
		require.Len(t, got, 2, "a refused invitation reached the adapter")
		answer = errors.New("the provider said " + key)
		err = send(ctx, "next@example.test", "organization", key)
		require.Error(t, err)
		require.NotContains(t, err.Error(), key, "what a provider answers stays with its adapter")
	})
	t.Run("the sign-in mailbox", func(t *testing.T) {
		mailSettings(t, "BOOTSTRAP", nil)
		sender, took := signInMailboxHere(t)
		send, err := OwnershipDelivery(cfg, sender, nil)
		require.NoError(t, err)
		require.NoError(t, send(ctx, "next@example.test", "organization", key))
		mail := takeMail(t, took)
		require.Equal(t, []string{" signin fixture", "<signin@example.test>", "<next@example.test>"}, []string{mail.login, mail.from, mail.to})
		require.Contains(t, mail.message, "Subject: You are invited to become Organization Owner\n")
		require.Contains(t, mail.message, "within 24 hours")
		require.Contains(t, mail.message, link)
	})
	for name, signIn := range map[string]func(*testing.T) Sender{
		"an adapter that does not write them": signInAdapter,
		"no sign-in sender":                   func(*testing.T) Sender { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			took := claimMailboxHere(t)
			send, err := OwnershipDelivery(cfg, signIn(t), nil)
			require.NoError(t, err)
			require.NoError(t, send(ctx, "next@example.test", "instance", key))
			mail := takeMail(t, took)
			require.Equal(t, []string{" claims fixture", "<claims@example.test>", "<next@example.test>"}, []string{mail.login, mail.from, mail.to})
			require.Contains(t, mail.message, "Subject: Verify installation ownership\n")
			require.Contains(t, mail.message, "become Instance Owner on "+mailShell)
			require.Contains(t, mail.message, link)

			mailSettings(t, "BOOTSTRAP", nil)
			_, err = OwnershipDelivery(cfg, signIn(t), nil)
			require.ErrorIs(t, err, ErrNoOwnerMailbox)
		})
	}
}

// The caller tells a claim mailbox nobody configured, which a claimed instance
// may do without, from one configured wrongly.
func TestAMissingClaimMailboxIsNotABrokenOne(t *testing.T) {
	cfg := identity.Config{BaseURL: "https://identity.example.test", DeployProvider: "kubernetes", SigningKeyB64: "test"}
	cfg.Bootstrap.Domain = "example.test"
	for _, name := range []string{"ADDR", "USERNAME", "PASSWORD", "FROM", "CA_FILE"} {
		t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_"+name, "")
	}
	_, err := FirstOwnerDelivery(cfg)
	require.ErrorIs(t, err, ErrNoOwnerMailbox)
	owned := cfg
	owned.Bootstrap.OwnerEmail = "owner@example.test"
	_, err = FirstOwnerDelivery(owned)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNoOwnerMailbox, "the earlier claim's settings are still there")
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_FROM", "claims@example.test")
	_, err = FirstOwnerDelivery(cfg)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNoOwnerMailbox, "half a mailbox is a mistake")
}
