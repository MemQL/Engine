package http

import (
	"context"
	"encoding/json"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/stretchr/testify/require"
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

type browserPost func(int, string, string, *http.Cookie, int) *httptest.ResponseRecorder
type browserCookieRead func(*httptest.ResponseRecorder, string) *http.Cookie

func browserMailFixture(t *testing.T, limit int) (*limitFixture, string, capturedMail, browserPost, browserCookieRead) {
	t.Helper()
	f := newStandingFixture(t)
	if f == nil {
		t.Fatal("missing fixture")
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
		s.Abuse = &abuse.Middleware{IPLimiter: abuse.NewIPRateLimiter(limit, nil)}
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
		if expected != 0 && w.Code != expected {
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
	return f, email, box, post, cookie
}

func TestBrowserEmailAcrossReplicas(t *testing.T) {
	const origin = "https://interface.test"
	f, email, box, post, cookie := browserMailFixture(t, 8)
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

func TestBrowserEmailTransferAcrossReplicas(t *testing.T) {
	f, email, box, post, cookie := browserMailFixture(t, 100)
	request := func() (*http.Cookie, string) {
		t.Helper()
		w := post(0, "/auth/email/request", `{"email":"`+email+`","path":"/sample"}`, nil, 204)
		bound := cookie(w, emailBinding)
		select {
		case link := <-box:
			return bound, `{"token":"` + strings.Split(link, "#signin=")[1] + `"}`
		case <-time.After(5 * time.Second):
			t.Fatal("no delivery")
			return nil, ""
		}
	}
	generate := func(link string) string {
		t.Helper()
		w := post(1, "/auth/email/generate", link, nil, 200)
		var b struct{ Code string }
		if json.Unmarshal(w.Body.Bytes(), &b) != nil || len(b.Code) != 8 || len(w.Result().Cookies()) > 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("invalid code response")
		}
		return `{"code":"` + b.Code + `"}`
	}
	bound, link := request()
	for _, c := range []*http.Cookie{nil, bound} {
		w := post(1, "/auth/email/methods", "{}", c, 200)
		var m struct{ Transfer, Pending bool }
		if json.Unmarshal(w.Body.Bytes(), &m) != nil || !m.Transfer || m.Pending != (c != nil) {
			t.Fatal("browser discovery")
		}
	}
	post(0, "/auth/email/generate", link, bound, 401)
	post(1, "/auth/email/complete", link, nil, 401)
	code := generate(link)
	post(1, "/auth/email/redeem", code, nil, 401)
	post(1, "/auth/email/redeem", code, &http.Cookie{Name: emailBinding, Value: strings.Repeat("z", 43) + bound.Value[43:]}, 401)
	post(0, "/auth/email/redeem", `{"code":"bad"}`, bound, 400)
	other, otherLink := request()
	post(1, "/auth/email/redeem", code, other, 401)
	done := post(0, "/auth/email/redeem", code, bound, 204)
	if cookie(done, emailBinding).MaxAge >= 0 {
		t.Fatal("binding retained")
	}
	post(1, "/auth/refresh", "{}", cookie(done, refreshCookieName), 200)
	post(1, "/auth/email/redeem", code, bound, 401)
	post(1, "/auth/email/complete", link, bound, 401)
	post(1, "/auth/email/generate", link, nil, 401)
	next := generate(otherLink)
	post(0, "/auth/email/cancel", "{}", other, 204)
	post(1, "/auth/email/redeem", next, other, 401)
	bound, link = request()
	code = generate(link)
	if _, err := f.db.ExecContext(context.Background(), "UPDATE identity_email_transfers SET expires_at=now()-interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	post(1, "/auth/email/redeem", code, bound, 401)
	bound, link = request()
	code = generate(link)
	wrong := `{"code":"00000000"}`
	if wrong == code {
		wrong = `{"code":"11111111"}`
	}
	for i := 0; i < 5; i++ {
		post(i%2, "/auth/email/redeem", wrong, bound, 401)
	}
	post(0, "/auth/email/redeem", code, bound, 401)
	post(1, "/auth/email/generate", link, nil, 401)
	// A locked-out code never strands a same-browser user.
	post(1, "/auth/email/complete", link, bound, 204)
	bound, link = request()
	code = generate(link)
	post(0, "/auth/email/complete", link, bound, 204)
	post(1, "/auth/email/redeem", code, bound, 401)

	// Race the two finish paths on independent servers. Only one browser
	// session can be issued even if the two submissions arrive together.
	bound, link = request()
	code = generate(link)
	replies := make(chan int, 2)
	go func() { replies <- post(0, "/auth/email/redeem", code, bound, 0).Code }()
	go func() { replies <- post(1, "/auth/email/complete", link, bound, 0).Code }()
	first, second := <-replies, <-replies
	if !(first == 204 && second == 401 || first == 401 && second == 204) {
		t.Fatalf("unexpected completion statuses %d and %d", first, second)
	}
}

// A sign-in link ends in the browser's own session. Its answer is the cookies of
// that session, with no text and no address to go to: no client's callback is
// called, so there is nothing that could name an issuer. That is so with
// assistants on as with assistants off, and whether the link was opened in the
// browser that asked for it or its code was typed there.
func TestASignInLinkAnswersWithTheBrowsersSessionAlone(t *testing.T) {
	f, email, box, post, cookie := browserMailFixture(t, 100)
	for state, door := range map[string]string{"assistants off": "", "assistants on": instanceDoor} {
		for _, s := range f.servers {
			s.Cfg.AssistantDoorURL, s.Cfg.RegisteredClients = door, []identity.RegisteredClient{helperClient}
		}
		for _, way := range []string{"complete", "redeem"} {
			t.Run(way+" with "+state, func(t *testing.T) {
				bound := cookie(post(0, "/auth/email/request", `{"email":"`+email+`"}`, nil, http.StatusNoContent), emailBinding)
				var proof string
				select {
				case link := <-box:
					proof = `{"token":"` + strings.Split(link, "#signin=")[1] + `"}`
				case <-time.After(5 * time.Second):
					t.Fatal("no delivery")
				}
				if way == "redeem" {
					var shown struct{ Code string }
					require.NoError(t, json.Unmarshal(post(1, "/auth/email/generate", proof, nil, http.StatusOK).Body.Bytes(), &shown))
					proof = `{"code":"` + shown.Code + `"}`
				}
				answer := post(1, "/auth/email/"+way, proof, bound, http.StatusNoContent)
				require.Empty(t, answer.Body.String())
				require.Empty(t, answer.Header().Values("Location"))
				var set []string
				for _, c := range answer.Result().Cookies() {
					set = append(set, c.Name)
				}
				require.ElementsMatch(t, []string{adminCookieName, refreshCookieName, sessionMarkerCookieName, emailBinding}, set)
			})
		}
	}
}
