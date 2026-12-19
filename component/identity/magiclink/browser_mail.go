package magiclink

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/MemQL/Engine/component/identity"
	"net"
	"net/smtp"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Delivery func(ctx context.Context, from, to, link string, lifetime time.Duration) error

type browserMailer struct {
	origin, addr, host, username, password, from string
	delivery                                     Delivery
}

var linkPart = regexp.MustCompile(`^[a-zA-Z0-9_-]{43}$`)

var errBrowserMail = errors.New("browser sign-in delivery unavailable")

// BrowserMailFromEnv never inherits bootstrap credentials. A partial
// configuration fails closed. Only a static first-party HTTPS origin is valid.
func BrowserMailFromEnv(cfg identity.Config) (string, Sender, error) {
	return BrowserMailWithDelivery(cfg, nil)
}

// BrowserMailWithDelivery accepts one explicitly selected transport. A
// partial or ambiguous configuration must never fall back to a different one.
func BrowserMailWithDelivery(cfg identity.Config, delivery Delivery) (string, Sender, error) {
	get := func(k string) string { return os.Getenv("MEMQL_IDENTITY_BROWSER_" + k) }
	b := browserMailer{origin: get("ORIGIN"), addr: get("SMTP_ADDR"), username: get("SMTP_USERNAME"), password: get("SMTP_PASSWORD"), from: get("SMTP_FROM")}
	external := get("PROVIDER") != ""
	smtp := b.addr != "" || b.username != "" || b.password != "" || b.from != ""
	if !external && !smtp && b.origin == "" && get("FROM") == "" && delivery == nil {
		return "", nil, nil
	}
	u, err := url.Parse(b.origin)
	host, port, e := net.SplitHostPort(b.addr)
	n, p := strconv.ParseUint(port, 10, 16)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || b.origin != "https://"+u.Host || !slices.Contains(cfg.CORSAllowedOrigins, b.origin) || !strings.HasPrefix(cfg.BaseURL, "https://") || cfg.LocalPasskeyOnly() {
		return "", nil, errBrowserMail
	}
	if external {
		if smtp || delivery == nil || !mailbox(get("FROM")) {
			return "", nil, errBrowserMail
		}
		b.from = get("FROM")
		b.delivery = delivery
		return b.origin, &b, nil
	}
	if delivery != nil || get("FROM") != "" || e != nil || p != nil || n == 0 || host == "" || !mailbox(b.from) || b.username == "" || b.password == "" || strings.ContainsAny(b.username+b.password, "\x00\r\n") {
		return "", nil, errBrowserMail
	}
	b.host = host
	return b.origin, &b, nil
}
func (b *browserMailer) SendSignInDisabledNotice(context.Context, NoticeInput) error {
	return errBrowserMail
}
func (b *browserMailer) SendMagicLink(ctx context.Context, in SendInput) error {
	dest, _, ok := strings.Cut(in.LinkURL, "#signin=")
	path, same := strings.CutPrefix(dest, b.origin)
	if !ok || !same || !BrowserPathAllowed(path) {
		return errBrowserMail
	}
	prefix := dest + "#signin="
	if in.Bootstrap || !mailbox(in.Email) || !strings.HasPrefix(in.LinkURL, prefix) || len(in.LinkURL) != len(prefix)+43 || strings.ContainsAny(in.LinkURL, "\r\n") {
		return errBrowserMail
	}
	if !linkPart.MatchString(in.LinkURL[len(prefix):]) || in.ExpiresIn <= 0 || in.ExpiresIn > 10*time.Minute {
		return errBrowserMail
	}
	if b.delivery != nil {
		if b.delivery(ctx, b.from, in.Email, in.LinkURL, in.ExpiresIn) != nil {
			return errBrowserMail
		}
		return nil
	}
	d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: b.host}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", b.addr)
	if err != nil {
		return errBrowserMail
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return errBrowserMail
	}
	c, err := smtp.NewClient(conn, b.host)
	if err != nil {
		return errBrowserMail
	}
	defer c.Close()
	if c.Auth(smtp.PlainAuth("", b.username, b.password, b.host)) != nil || c.Mail(b.from) != nil || c.Rcpt(in.Email) != nil {
		return errBrowserMail
	}
	w, err := c.Data()
	if err != nil {
		return errBrowserMail
	}
	_, err = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: Sign in to your account\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOpen this link to sign in. In a different browser, choose Generate code and enter the code in the browser where you started. Never share the code. It expires in %d seconds and works once.\r\n\r\n%s\r\n\r\nIf you did not request this, ignore this message.\r\n", b.from, in.Email, int(in.ExpiresIn.Seconds()), in.LinkURL)
	if err != nil || w.Close() != nil {
		return errBrowserMail
	}
	_ = c.Quit()
	return nil
}
