package magiclink

import (
	"context"
	"github.com/MemQL/Engine/component/identity"
	"strings"
	"testing"
	"time"
)

func TestOptionalBrowserDelivery(t *testing.T) {
	const origin = "https://os.example.org"
	const prefix = "MEMQL_IDENTITY_BROWSER_"
	cfg := identity.Config{BaseURL: "https://identity.example.org", CORSAllowedOrigins: []string{origin}}
	for _, s := range []string{"SMTP_ADDR", "SMTP_FROM", "SMTP_USERNAME", "SMTP_PASSWORD"} {
		t.Setenv(prefix+s, "")
	}
	t.Setenv(prefix+"ORIGIN", origin)
	t.Setenv(prefix+"FROM", "login@example.org")
	t.Setenv(prefix+"PROVIDER", "delivery")
	if _, _, e := BrowserMailFromEnv(cfg); e == nil {
		t.Fatal("no provider")
	}
	called := 0
	f := func(ctx context.Context, from, to, link string, ttl time.Duration) error {
		called++
		if from != "login@example.org" || to != "reader@example.org" || !strings.HasPrefix(link, origin+"/look#signin=") || ttl != time.Minute {
			t.Fatal("unexpected delivery")
		}
		return nil
	}
	o, s, e := BrowserMailWithDelivery(cfg, f)
	if e != nil || o != origin || s == nil {
		t.Fatal("missing provider")
	}
	valid := SendInput{Email: "reader@example.org", LinkURL: origin + "/look#signin=" + strings.Repeat("a", 43), ExpiresIn: time.Minute}
	if s.SendMagicLink(context.Background(), valid) != nil || called != 1 {
		t.Fatal("delivery")
	}
	for _, bad := range []func(*SendInput){
		func(a *SendInput) { a.Bootstrap = true }, func(a *SendInput) { a.Email = "malformed" }, func(a *SendInput) { a.LinkURL += "\r" },
		func(a *SendInput) { a.LinkURL = strings.Replace(a.LinkURL, "/look", "//elsewhere", 1) }, func(a *SendInput) { a.LinkURL = strings.Replace(a.LinkURL, origin, origin+".test", 1) },
	} {
		v := valid
		bad(&v)
		if s.SendMagicLink(context.Background(), v) == nil || called != 1 {
			t.Fatal("unsafe send")
		}
	}
	t.Setenv(prefix+"SMTP_PASSWORD", "conflict")
	if _, _, e := BrowserMailWithDelivery(cfg, f); e == nil {
		t.Fatal("mixed transports")
	}
	t.Setenv(prefix+"SMTP_PASSWORD", "")
	cfg.DeployProvider = "docker-local"
	if _, _, e := BrowserMailWithDelivery(cfg, f); e == nil {
		t.Fatal("passkey only")
	}
}
