package magiclink

import (
	"context"
	"errors"
	"fmt"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Delivery sends the letter of a sign-in in the browser with a provider's own words. LetterFor
// says of its context what the letter is for.
type Delivery func(ctx context.Context, from, to, link string, lifetime time.Duration) error

// LetterPurpose is what a letter with a link is for.
type LetterPurpose string

const (
	// ForSignIn is the letter of the shell: its link signs the person in.
	ForSignIn LetterPurpose = ""
	// ForPasskey is the letter of the connect page: its link lets the person add a passkey,
	// with which they sign in from then on. Its words have to say so.
	ForPasskey LetterPurpose = "passkey"
)

type letterPurposeKey struct{}

// LetterFor is what the letter that a Delivery is asked to send is for.
func LetterFor(ctx context.Context) LetterPurpose {
	purpose, _ := ctx.Value(letterPurposeKey{}).(LetterPurpose)
	return purpose
}

// letterOf is the letter with a link to dest. asked is the request that it goes on with, and
// "" for one of the shell.
func letterOf(email, dest, token, asked string, lifetime time.Duration) SendInput {
	letter := SendInput{Email: email, LinkURL: dest + "#signin=" + token, ExpiresIn: lifetime}
	if asked != "" {
		letter.For = ForPasskey
	}
	return letter
}

type browserMailer struct {
	origin  string
	connect string // where a letter of the connect page leads
	mailer
	delivery Delivery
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
	b := browserMailer{origin: get("ORIGIN"), connect: webauthn.SignInOrigin(cfg.BaseURL, "") + ConnectLetterPath, mailer: mailer{addr: get("SMTP_ADDR"), username: get("SMTP_USERNAME"), password: get("SMTP_PASSWORD"), from: get("SMTP_FROM")}}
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
	if !ok || dest != b.connect && (!same || !BrowserPathAllowed(path)) {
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
		if b.delivery(context.WithValue(ctx, letterPurposeKey{}, in.For), b.from, in.Email, in.LinkURL, in.ExpiresIn) != nil {
			return errBrowserMail
		}
		return nil
	}
	subject, text := b.words(in)
	if b.send(ctx, in.Email, subject, text) != nil {
		return errBrowserMail
	}
	return nil
}

// words is a letter as the mailbox of the settings sends it.
func (b *browserMailer) words(in SendInput) (subject, text string) {
	subject, opens, warns := "Sign in to your account", "Open this link to sign in.", "Never share the code."
	if in.For == ForPasskey {
		subject, opens = "Add a passkey to your account", "Open this link to add a passkey to your account. With that passkey you then approve what you began. The link itself approves nothing."
		warns = "Whoever has this code can add a passkey to your account and sign in as you. Give it to nobody."
	}
	return subject, fmt.Sprintf("%s In a different browser, choose Generate code and enter the code in the browser where you started. %s It expires in %d seconds and works once.\r\n\r\n%s\r\n\r\nIf you did not request this, ignore this message.\r\n",
		opens, warns, int(in.ExpiresIn.Seconds()), in.LinkURL)
}
