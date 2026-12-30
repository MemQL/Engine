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

// THE MAIL OF THE SIGN-IN IN THE BROWSER ALSO TAKES A LETTER OF THE CONNECT PAGE. It leads to
// one page of the issuer, and to no other address there.
func TestBrowserDeliveryTakesALetterOfTheConnectPage(t *testing.T) {
	const origin, issuer = "https://os.example.org", "https://identity.example.org"
	const prefix = "MEMQL_IDENTITY_BROWSER_"
	for name, value := range map[string]string{"ORIGIN": origin, "FROM": "login@example.org", "PROVIDER": "delivery",
		"SMTP_ADDR": "", "SMTP_FROM": "", "SMTP_USERNAME": "", "SMTP_PASSWORD": ""} {
		t.Setenv(prefix+name, value)
	}
	var sent []string
	_, sender, err := BrowserMailWithDelivery(identity.Config{BaseURL: issuer + "/", CORSAllowedOrigins: []string{origin}},
		func(_ context.Context, _, _, link string, _ time.Duration) error {
			sent = append(sent, link)
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	token := "#signin=" + strings.Repeat("a", 43)
	for link, taken := range map[string]bool{
		issuer + ConnectLetterPath + token:                        true,
		issuer + "/authorize" + token:                             false,
		issuer + "/" + token:                                      false,
		issuer + ConnectLetterPath + "?to=x" + token:              false,
		issuer + ".test" + ConnectLetterPath + token:              false,
		"http://identity.example.org" + ConnectLetterPath + token: false,
	} {
		sent = nil
		err := sender.SendMagicLink(context.Background(), SendInput{Email: "reader@example.org", LinkURL: link, ExpiresIn: time.Minute})
		if (err == nil) != taken || (len(sent) == 1) != taken {
			t.Errorf("%s: %v, sent %q", link, err, sent)
		}
	}
}
