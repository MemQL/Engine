package magiclink

import (
	"context"
	"github.com/MemQL/Engine/component/identity"
	"strings"
	"testing"
	"time"
)

type box struct{ to, link string }

func (b *box) SendMagicLink(_ context.Context, in SendInput) error {
	b.to = in.Email
	b.link = in.LinkURL
	return nil
}
func (b *box) SendSignInDisabledNotice(context.Context, NoticeInput) error { return ErrInvalidToken }
func TestBrowserBindingAndPolicy(t *testing.T) {
	const origin = "https://interface.example.org"
	u := &identity.UserRow{ID: "u1", Active: true, PrimaryEmail: "one@example.org", RevocationEpoch: 3}
	ctx := browserContext(u, origin)
	r := &identity.MagicLinkRow{Email: u.PrimaryEmail, OAuthCtxJSON: ctx, BindingHash: HashBindingNonce("nonce"), ExpiresAt: time.Now().Add(time.Minute)}
	if !browserAllowed(r, u, origin, "nonce") {
		t.Fatal("valid denied")
	}
	for _, change := range []func(*identity.MagicLinkRow, *identity.UserRow){
		func(r *identity.MagicLinkRow, u *identity.UserRow) { r.BindingHash = "" }, func(r *identity.MagicLinkRow, u *identity.UserRow) { r.ExpiresAt = time.Now().Add(-time.Second) }, func(r *identity.MagicLinkRow, u *identity.UserRow) { r.ConsumedAt = time.Now() }, func(r *identity.MagicLinkRow, u *identity.UserRow) { u.RevocationEpoch++ }, func(r *identity.MagicLinkRow, u *identity.UserRow) { u.Active = false }, func(r *identity.MagicLinkRow, u *identity.UserRow) { u.SignInPolicy = "passkey_only" }, func(r *identity.MagicLinkRow, u *identity.UserRow) { u.ID = "different" }, func(r *identity.MagicLinkRow, u *identity.UserRow) { r.OAuthCtxJSON = mlClientOAuthCtx },
	} {
		a, b := *r, *u
		change(&a, &b)
		if browserAllowed(&a, &b, origin, "nonce") {
			t.Fatal("unsafe completion")
		}
	}
	if browserAllowed(r, u, origin, "other") || browserAllowed(r, u, origin+"/", "nonce") {
		t.Fatal("scope")
	}
	f := &mlFakeEngine{email: u.PrimaryEmail, role: "reader"}
	b := new(box)
	i := &Issuer{Store: &identity.Store{Engine: f}, Sender: b, IsBootstrapped: func(context.Context) bool { return true }}
	result, err := i.requestBrowser(context.Background(), origin, "/", u.PrimaryEmail, "", "", strings.Repeat("x", 43), identity.NewRequestId())
	if err != nil || len(result.BindingNonce) != 43 || b.to != u.PrimaryEmail || !strings.HasPrefix(b.link, origin+"/#signin=") || strings.Contains(b.link, "?") {
		t.Fatal("delivery")
	}
}

func TestBrowserMailSettings(t *testing.T) {
	const origin = "https://interface.example.org"
	const prefix = "MEMQL_IDENTITY_BROWSER_"
	cfg := identity.Config{BaseURL: "https://id.example.org", CORSAllowedOrigins: []string{origin}}
	values := map[string]string{"ORIGIN": origin, "SMTP_ADDR": "mail.example.org:465", "SMTP_USERNAME": "local", "SMTP_PASSWORD": "fixture", "SMTP_FROM": "signin@example.org"}
	for k := range values {
		t.Setenv(prefix+k, "")
	}
	if _, sender, err := BrowserMailFromEnv(cfg); err != nil || sender != nil {
		t.Fatal("not disabled")
	}
	t.Setenv(prefix+"ORIGIN", origin)
	if _, _, err := BrowserMailFromEnv(cfg); err == nil {
		t.Fatal("partial config")
	}
	for k, v := range values {
		t.Setenv(prefix+k, v)
	}
	o, sender, err := BrowserMailFromEnv(cfg)
	if o != origin || err != nil || sender == nil {
		t.Fatal("ready")
	}
	for _, bad := range []string{"https://other.example.org/", "https://interface.example.org.example.org/", "https://interface.example.org//bad", "https://interface.example.org/?q=1"} {
		if sender.SendMagicLink(context.Background(), SendInput{Email: "test@example.org", LinkURL: bad + "#signin=" + strings.Repeat("a", 43)}) != errBrowserMail {
			t.Fatal("bad path")
		}
	}
	t.Setenv(prefix+"ORIGIN", "https://other.example.org")
	if _, _, err := BrowserMailFromEnv(cfg); err == nil {
		t.Fatal("different origin")
	}
}
