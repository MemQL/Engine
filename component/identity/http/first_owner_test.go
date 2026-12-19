package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const testShell = "https://os.test"

type setupPost func(*Server, string, any, ...*http.Cookie) *httptest.ResponseRecorder

func setupPair(t *testing.T) (*Server, *Server, *bootstrapEngine, chan string, setupPost) {
	t.Helper()
	a, b, graph := bootstrapServers(t, "kubernetes")
	letters := make(chan string, 8)
	for _, s := range []*Server{a, b} {
		s.Cfg.CORSAllowedOrigins = []string{testShell}
		s.Cfg.Bootstrap.Domain = "test"
		s.Cfg.BrandName = "Workspace"
		s.FirstOwner = &FirstOwner{Origin: testShell, Send: func(_ context.Context, to, link string, _ time.Duration) error {
			require.Equal(t, "reader@example.test", to)
			letters <- strings.Split(link, "#verify=")[1]
			return nil
		}}
	}
	call := func(s *Server, path string, data any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		raw, err := json.Marshal(data)
		require.NoError(t, err)
		r := httptest.NewRequest("POST", s.Cfg.BaseURL+path, strings.NewReader(string(raw)))
		r.Header.Set("Origin", testShell)
		r.Header.Set("Content-Type", "application/json")
		if strings.HasPrefix(path, "/auth/webauthn/register") {
			r.Header.Set("Authorization", "FirstOwner session")
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		mux := http.NewServeMux()
		s.Mount(mux)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	return a, b, graph, letters, call
}

func TestFirstOwnerInvitation(t *testing.T) {
	a, b, e, letters, post := setupPair(t)
	const path = "/setup/first/"
	empty := map[string]string{}
	details := map[string]string{"first": "A", "last": "Reader", "email": "reader@example.test"}
	require.Equal(t, 403, post(b, "/auth/webauthn/login/begin", empty).Code)
	require.Equal(t, 403, post(a, path+"send", details).Code)
	require.Empty(t, letters)
	invite, err := a.IssueFirstOwner(t.Context())
	require.NoError(t, err)
	exchange := map[string]string{"invite": strings.Split(invite, "#invite=")[1]}
	session := post(b, path+"exchange", exchange)
	require.Equal(t, 200, session.Code)
	require.Equal(t, 403, post(a, path+"exchange", exchange).Code)
	c := session.Result().Cookies()[0]
	require.True(t, c.HttpOnly && c.Secure)
	require.Equal(t, 200, post(a, path+"send", details, c).Code)
	link := map[string]string{"proof": <-letters}
	require.Equal(t, 403, post(b, path+"verify", link).Code)
	proof := post(b, path+"verify", link, c)
	require.Equal(t, 200, proof.Code)
	require.Equal(t, 403, post(a, path+"verify", link, c).Code)
	require.Zero(t, e.users)
	grant := proof.Result().Cookies()[0]
	const reg = "/auth/webauthn/register/"
	require.Equal(t, 403, post(a, reg+"begin", empty, grant).Code)
	start := post(a, reg+"begin", empty, c, grant)
	require.Equal(t, 200, start.Code)
	ch := decodeBegin(t, start)
	key := newHTTPSoftwareAuthenticator(t)
	key.origin = testShell
	answer := WebAuthnRegisterFinishRequest{ChallengeId: ch.ChallengeId, Credential: key.create(ch.CreationOptions.Response.Challenge.String())}
	done := post(b, reg+"finish", answer, c, grant)
	require.Equal(t, 200, done.Code)
	require.Equal(t, 1, e.users)
	for _, cookie := range done.Result().Cookies() {
		require.Negative(t, cookie.MaxAge)
	}
	_, err = a.IssueFirstOwner(t.Context())
	require.Error(t, err)
	require.Contains(t, post(b, path+"status", empty).Body.String(), "claimed")
	require.Equal(t, 403, post(a, path+"exchange", exchange).Code)
}

func sessionFor(t *testing.T, s *Server, post setupPost) *http.Cookie {
	t.Helper()
	link, err := s.IssueFirstOwner(t.Context())
	require.NoError(t, err)
	w := post(s, firstPath+"exchange", map[string]string{"invite": strings.Split(link, "#invite=")[1]})
	require.Equal(t, 200, w.Code)
	return w.Result().Cookies()[0]
}

func TestFirstOwnerCompetingBrowsers(t *testing.T) {
	a, b, _, _, post := setupPair(t)
	invite, err := a.IssueFirstOwner(t.Context())
	require.NoError(t, err)
	data := map[string]string{"invite": strings.Split(invite, "#invite=")[1]}
	results := make(chan int, 2)
	for _, s := range []*Server{a, b} {
		go func() { results <- post(s, firstPath+"exchange", data).Code }()
	}
	require.ElementsMatch(t, []int{200, 403}, []int{<-results, <-results})
}

func TestFirstOwnerExpiryRotationAndRefusal(t *testing.T) {
	a, b, _, letters, post := setupPair(t)
	details := map[string]string{"first": "A", "last": "Reader", "email": "reader@example.test"}
	x := t.Context()
	old, err := a.IssueFirstOwner(x)
	require.NoError(t, err)
	c := sessionFor(t, b, post)
	require.Equal(t, 403, post(a, firstPath+"exchange", map[string]string{"invite": strings.Split(old, "#invite=")[1]}).Code)
	require.Equal(t, 400, post(a, firstPath+"send", map[string]string{"role": "owner"}, c).Code)
	require.Equal(t, 200, post(a, firstPath+"send", details, c).Code)
	earlier := <-letters
	require.Equal(t, 429, post(b, firstPath+"send", details, c).Code)
	h, err := a.readHandoff(x)
	require.NoError(t, err)
	h.Retry = time.Time{}
	require.NoError(t, a.saveHandoff(x, h))
	require.Equal(t, 200, post(b, firstPath+"send", details, c).Code)
	later := <-letters
	require.Equal(t, 403, post(a, firstPath+"verify", map[string]string{"proof": earlier}, c).Code)
	h, err = a.readHandoff(x)
	require.NoError(t, err)
	h.ProofEnd = time.Now().Add(-time.Second)
	require.NoError(t, a.saveHandoff(x, h))
	require.Equal(t, 403, post(b, firstPath+"verify", map[string]string{"proof": later}, c).Code)
	_, err = a.rotateInvitation(x, true)
	require.NoError(t, err)
	require.Equal(t, 403, post(b, firstPath+"send", details, c).Code)
	c = sessionFor(t, a, post)
	require.Equal(t, 200, post(b, firstPath+"send", details, c).Code)
	w := post(a, firstPath+"verify", map[string]string{"proof": <-letters}, c)
	require.Equal(t, 200, w.Code)
	g := w.Result().Cookies()[0]
	_, err = b.IssueFirstOwner(x)
	require.NoError(t, err)
	require.Equal(t, 403, post(a, "/auth/webauthn/register/begin", map[string]string{}, c, g).Code)
}

func TestFirstOwnerInterruptedCompletion(t *testing.T) {
	t.Run("browser", func(t *testing.T) { interruptedCompletion(t, false) })
	t.Run("installer after expiry", func(t *testing.T) { interruptedCompletion(t, true) })
}

func interruptedCompletion(t *testing.T, installer bool) {
	a, b, e, letters, post := setupPair(t)
	empty := map[string]string{}
	c := sessionFor(t, a, post)
	require.Equal(t, 200, post(a, firstPath+"send", map[string]string{"first": "A", "last": "Reader", "email": "reader@example.test"}, c).Code)
	grant := post(b, firstPath+"verify", map[string]string{"proof": <-letters}, c).Result().Cookies()[0]
	begin := decodeBegin(t, post(a, "/auth/webauthn/register/begin", empty, c, grant))
	key := newHTTPSoftwareAuthenticator(t)
	key.origin = testShell
	reply := WebAuthnRegisterFinishRequest{ChallengeId: begin.ChallengeId, Credential: key.create(begin.CreationOptions.Response.Challenge.String())}
	e.fail = "builtin configureSelfAccount("
	require.Equal(t, 409, post(b, "/auth/webauthn/register/finish", reply, c, grant).Code)
	_, err := b.IssueFirstOwner(t.Context())
	require.Error(t, err)
	require.Equal(t, 403, post(b, "/auth/webauthn/login/begin", empty).Code)
	e.fail = ""
	require.Equal(t, 403, post(a, firstPath+"resume", empty).Code)
	require.Contains(t, post(b, firstPath+"status", empty).Body.String(), "locked")
	require.Contains(t, post(b, firstPath+"status", empty, c, grant).Body.String(), "finishing")
	if installer {
		h, err := a.readHandoff(t.Context())
		require.NoError(t, err)
		h.SessionEnd = time.Now().Add(-time.Second)
		require.NoError(t, a.saveHandoff(t.Context(), h))
		require.Equal(t, 403, post(a, firstPath+"resume", empty, c, grant).Code)
		require.NoError(t, b.resumeAsInstaller(t.Context()))
	} else {
		require.Equal(t, 200, post(a, firstPath+"resume", empty, c, grant).Code)
	}
	require.Error(t, b.resumeAsInstaller(t.Context()))
	require.Equal(t, 1, e.users)
	require.Equal(t, 1, len(e.byCredentialId))
	require.Contains(t, post(b, firstPath+"status", empty).Body.String(), "claimed")
}

func TestFirstOwnerRefusesMissingHistory(t *testing.T) {
	a, _, e, _, _ := setupPair(t)
	e.settings = map[string]any{"id": "cluster", "brandName": "Existing"}
	_, err := a.IssueFirstOwner(t.Context())
	require.Error(t, err)
	e.settings = nil
	e.fail = "clusterSettingsCurrent("
	_, err = a.IssueFirstOwner(t.Context())
	require.Error(t, err)
}

func TestFirstOwnerFailedDelivery(t *testing.T) {
	a, b, _, _, post := setupPair(t)
	c := sessionFor(t, a, post)
	var proof string
	a.FirstOwner.Send = func(_ context.Context, _ string, link string, _ time.Duration) error {
		proof = strings.Split(link, "#verify=")[1]
		return context.DeadlineExceeded
	}
	require.Equal(t, 503, post(a, firstPath+"send", map[string]string{"first": "A", "last": "Reader", "email": "reader@example.test"}, c).Code)
	require.NotEmpty(t, proof)
	require.Equal(t, 403, post(b, firstPath+"verify", map[string]string{"proof": proof}, c).Code)
	require.Contains(t, post(a, firstPath+"status", map[string]string{}, c).Body.String(), "details")
}

func TestFirstOwnerInstanceAndLifetime(t *testing.T) {
	a, b, _, letters, post := setupPair(t)
	ctx := t.Context()
	link, err := a.IssueFirstOwner(ctx)
	require.NoError(t, err)
	in := map[string]string{"invite": strings.Split(link, "#invite=")[1]}
	b.FirstOwner.Origin = "https://os.other.test"
	_, err = b.IssueFirstOwner(ctx)
	require.Error(t, err)
	require.Equal(t, 403, post(b, firstPath+"exchange", in).Code)
	h, err := a.readHandoff(ctx)
	require.NoError(t, err)
	h.Deadline = time.Now().Add(-time.Minute)
	require.NoError(t, a.saveHandoff(ctx, h))
	require.Equal(t, 403, post(a, firstPath+"exchange", in).Code)
	c := sessionFor(t, a, post)
	h, err = a.readHandoff(ctx)
	require.NoError(t, err)
	h.SessionEnd = time.Now().Add(-time.Minute)
	require.NoError(t, a.saveHandoff(ctx, h))
	require.Equal(t, 403, post(a, firstPath+"send", map[string]string{"first": "A", "last": "Reader", "email": "reader@example.test"}, c).Code)
	require.Empty(t, letters)
	require.NoError(t, a.saveHandoff(ctx, handoff{Sealed: true}))
	_, err = a.IssueFirstOwner(ctx)
	require.Error(t, err)
}
