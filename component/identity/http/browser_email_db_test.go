package http

import (
	"context"
	"encoding/json"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type capturedMail chan string

func (m capturedMail) SendMagicLink(_ context.Context, in magiclink.SendInput) error {
	m <- in.LinkURL
	return nil
}
func (m capturedMail) SendSignInDisabledNotice(context.Context, magiclink.NoticeInput) error {
	return nil
}

func TestBrowserEmailAcrossReplicas(t *testing.T) {
	f := newStandingFixture(t)
	if f == nil {
		return
	}
	const origin = "https://interface.test"
	var email string
	if err := f.db.QueryRowContext(context.Background(), `SELECT payload->>'primaryEmail' FROM "MemoryNodes" WHERE id=? LIMIT 1`, f.person).Scan(&email); err != nil {
		t.Fatal("no fixture mailbox")
	}
	box := make(capturedMail, 2)
	for _, s := range f.servers {
		s.Cfg.CORSAllowedOrigins = []string{origin}
		s.BrowserOrigin = origin
		s.BrowserIssuer = &magiclink.Issuer{Cfg: s.Cfg, Store: s.Store, Sender: box, IsBootstrapped: func(context.Context) bool { return true }}
		s.MLVerifier = &magiclink.Verifier{Cfg: s.Cfg, Store: s.Store}
		s.Abuse = &abuse.Middleware{IPLimiter: abuse.NewIPRateLimiter(8, nil)}
	}
	post := func(server int, path, body string, c *http.Cookie, expected int) *httptest.ResponseRecorder {
		s := f.servers[server]
		m := http.NewServeMux()
		s.Mount(m)
		req := httptest.NewRequest("POST", s.Cfg.BaseURL+path, strings.NewReader(body))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		if c != nil {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		m.ServeHTTP(w, req)
		if w.Code != expected {
			t.Fatalf("%s status %d expected %d", path, w.Code, expected)
		}
		return w
	}
	cookie := func(w *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range w.Result().Cookies() {
			if c.Name == name && c.Secure && c.HttpOnly {
				return c
			}
		}
		t.Fatal("missing secure cookie")
		return nil
	}
	w := post(0, "/auth/email/methods", "{}", nil, 200)
	if !strings.Contains(w.Body.String(), `"email":true`) {
		t.Fatal("discovery")
	}
	for _, bad := range []string{"//other.test", "/a?next=x", "https://other.test", "/../", "/foo/bar", "/app#x"} {
		post(0, "/auth/email/request", `{"email":"`+email+`","path":"`+bad+`"}`, nil, 400)
	}
	req := post(0, "/auth/email/request", `{"email":"`+email+`","path":"/sample"}`, nil, 204)
	bound := cookie(req, emailBinding)
	var link string
	select {
	case link = <-box:
	case <-time.After(4 * time.Second):
		t.Fatal("no delivery")
	}
	token, ok := strings.CutPrefix(link, origin+"/sample#signin=")
	if !ok || len(token) != 43 {
		t.Fatal("wrong link format")
	}
	body := `{"token":"` + token + `"}`
	post(1, "/auth/email/complete", body, nil, 401)
	post(1, "/auth/email/complete", body, &http.Cookie{Name: emailBinding, Value: strings.Repeat("z", 43) + bound.Value[43:]}, 401)
	w = post(1, "/auth/email/complete", body, bound, 204)
	post(0, "/auth/email/complete", body, bound, 401)
	refresh := cookie(w, refreshCookieName)
	reply := post(0, "/auth/refresh", "{}", refresh, 200)
	var result tokenResponse
	if json.Unmarshal(reply.Body.Bytes(), &result) != nil || result.AccessToken == "" {
		t.Fatal("missing access")
	}
	requireStands(t, readStanding(t, f.servers[1], result.AccessToken))

	// Cancelling must invalidate a delivered link even if a previous binding is replayed.
	next := post(0, "/auth/email/request", `{"email":"`+email+`"}`, nil, 204)
	second := cookie(next, emailBinding)
	select {
	case link = <-box:
	case <-time.After(4 * time.Second):
		t.Fatal("no delivery")
	}
	token, ok = strings.CutPrefix(link, origin+"/#signin=")
	if !ok {
		t.Fatal("wrong destination")
	}
	cancel := post(1, "/auth/email/cancel", "{}", second, 204)
	if cookie(cancel, emailBinding).MaxAge >= 0 {
		t.Fatal("binding not removed")
	}
	post(0, "/auth/email/complete", `{"token":"`+token+`"}`, second, 401)
}
