package verifier_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/core/publicerror"
)

// assistant_door_test.go -- the middleware of the one address that admits an
// assistant (MiddlewareOptions.AssistantDoor). It admits an assistant whose
// token names that address and whose session stands, and nobody else.

const doorAddress = "https://api.example.test/mcp"

// doorOptions are the options of a door at doorAddress. Its unauthorized
// handler leaves a mark, as an installer's own does.
func doorOptions(log *bytes.Buffer) verifier.MiddlewareOptions {
	return verifier.MiddlewareOptions{
		Logger:        slog.New(slog.NewJSONHandler(log, nil)),
		AssistantDoor: func(*http.Request) (string, bool) { return doorAddress, true },
		UnauthorizedHandler: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			identity.WriteErrorEnvelope(w, http.StatusUnauthorized, "unauthenticated", publicerror.RefFrom(r.Context()))
		},
	}
}

// refusedAtTheDoor checks a 401 of the door: the installer's own answer, and
// one log line under its reference. It returns that line.
func refusedAtTheDoor(t *testing.T, rec *httptest.ResponseRecorder, reached bool, log *bytes.Buffer) map[string]any {
	t.Helper()
	assert.False(t, reached, "a refused request reached the handler")
	ref := envelopeFrom(t, rec, http.StatusUnauthorized, "unauthenticated")
	assert.Equal(t, "Bearer", rec.Header().Get("WWW-Authenticate"), "the installer's own handler did not answer")
	return lineUnder(t, log, ref)
}

func assistantTokenFor(t *testing.T, iss *identity.JWTIssuer, door string) string {
	t.Helper()
	tok, _, err := iss.IssueAssistantAccessToken(identity.AssistantIssueInput{
		UserId: standingUser, Name: "Example Person", Role: "admin", SessionId: standingSession,
		Door: door, Assistant: "helper", Account: "a1",
	}, time.Now().UTC())
	require.NoError(t, err)
	return tok
}

func TestTheDoorAdmitsItsOwnAssistant(t *testing.T) {
	f := newStandingFixture(t)
	var (
		log    bytes.Buffer
		vc     *verifier.VerifiedClaims
		claims map[string]any
	)
	handler := verifier.HTTPMiddleware(f.v, doorOptions(&log))(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		vc, _ = verifier.VerifiedFromContext(r.Context())
		claims, _ = auth.ClaimsFromContext(r.Context())
	}))
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	inHeader(assistantToken(t, f.iss, time.Now().UTC()))(req)
	// A person's cookie from the same browser is not read, so it spoils nothing.
	req.AddCookie(&http.Cookie{Name: "memql_auth", Value: "not-a-token"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, vc, "the handler was not told who is calling")
	assert.Equal(t, verifier.ClassAssistant, vc.Class)
	assert.Equal(t, doorAddress, vc.Door)
	assert.Equal(t, standingUser, claims["sub"])
}

func TestTheDoorAdmitsNobodyElse(t *testing.T) {
	f := newStandingFixture(t)
	now := time.Now().UTC()
	machine, _, err := f.iss.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{Subject: "system:deploy-gate", Label: "gate"}, now)
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		carry  func(*http.Request)
		reason string // counted under
		says   string // on the log line
	}{
		{"no token", func(*http.Request) {}, metrics.ReasonMissingToken, "authorization header empty"},
		{"another scheme", func(r *http.Request) { r.Header.Set("Authorization", "Basic dTpw") }, metrics.ReasonMissingToken, "invalid authorization header format"},
		{"not a token", inHeader("not-a-token"), metrics.ReasonInvalidToken, "parse token header"},
		{"an expired one", inHeader(assistantToken(t, f.iss, now.Add(-24*time.Hour))), metrics.ReasonInvalidToken, "expired"},
		{"a person's own token", inHeader(f.session(t, 0)), metrics.ReasonWrongClass, "not an assistant's token"},
		{"a service account's token", inHeader(machine), metrics.ReasonWrongClass, "not an assistant's token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			counted := metrics.AuthRejectValue(metrics.SurfaceHTTP, tc.reason, metrics.CodeUnauthenticated)
			rec, reached := serveBearer(f.v, doorOptions(&log), tc.carry)
			line := refusedAtTheDoor(t, rec, reached, &log)
			assert.Contains(t, line["error"], tc.says)
			assert.Equal(t, counted+1, metrics.AuthRejectValue(metrics.SurfaceHTTP, tc.reason, metrics.CodeUnauthenticated))
		})
	}
	sessions, people := f.rows.reads()
	assert.Zero(t, sessions+people, "a request with no assistant's token cost a read")
}

// The address is compared as it is written: the sign-in node and this one read
// it from the same setting.
func TestTheDoorAdmitsNoTokenIssuedForAnotherAddress(t *testing.T) {
	f := newStandingFixture(t)
	for _, other := range []string{
		"https://api.other.test/mcp", "http://api.example.test/mcp", "https://api.example.test/mcp/",
		"https://api.example.test", "https://api.example.test/other", "https://API.example.test/mcp",
	} {
		t.Run(other, func(t *testing.T) {
			var log bytes.Buffer
			token := assistantTokenFor(t, f.iss, other)
			counted := metrics.AuthRejectValue(metrics.SurfaceHTTP, metrics.ReasonInvalidToken, metrics.CodeUnauthenticated)
			rec, reached := serveBearer(f.v, doorOptions(&log), inHeader(token))
			line := refusedAtTheDoor(t, rec, reached, &log)
			assert.Equal(t, other, line["door"])
			assert.Equal(t, doorAddress, line["resource"])
			assert.Equal(t, standingUser, line["subject"])
			assert.Equal(t, standingSession, line["session_id"])
			assert.NotContains(t, log.String(), token)
			assert.Equal(t, counted+1, metrics.AuthRejectValue(metrics.SurfaceHTTP, metrics.ReasonInvalidToken, metrics.CodeUnauthenticated))
		})
	}
}

// Nowhere but in the Authorization header is a token read, not even to verify
// it. A token signed with a key this node does not know makes the verifier
// fetch the key set again, so a token that is verified is one that shows here.
func TestTheDoorReadsTheAuthorizationHeaderAlone(t *testing.T) {
	var fetches atomic.Int32
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	km, iss := newIdentityIssuer(t, srv.URL)
	keys := jwksHandler(km)
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		keys(w, r)
	})
	v := newVerifier(t, srv.URL)
	v.SetStanding(verifier.SessionStanding{Source: liveRows()})
	_, stranger := newIdentityIssuer(t, srv.URL)
	good, unknown := assistantToken(t, iss, time.Now().UTC()), assistantToken(t, stranger, time.Now().UTC())

	var log bytes.Buffer
	_, reached := serveBearer(v, doorOptions(&log), inHeader(good))
	require.True(t, reached, "the token the door admits")

	for name, carry := range map[string]func(token string) func(*http.Request){
		"the WebSocket offer": func(token string) func(*http.Request) {
			return func(r *http.Request) { r.Header.Set("Sec-WebSocket-Protocol", "bearer, "+token) }
		},
		"the cookie": func(token string) func(*http.Request) {
			return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "memql_auth", Value: token}) }
		},
		"the bearer_token parameter": inQuery("bearer_token"),
		"the token parameter":        inQuery("token"),
	} {
		t.Run(name, func(t *testing.T) {
			before := fetches.Load()
			for _, token := range []string{good, unknown} {
				var log bytes.Buffer
				rec, reached := serveBearer(v, doorOptions(&log), carry(token))
				refusedAtTheDoor(t, rec, reached, &log)
				assert.NotContains(t, log.String(), token)
			}
			assert.Equal(t, before, fetches.Load(), "the token was verified")
		})
	}

	before := fetches.Load()
	rec, reached := serveBearer(v, doorOptions(&log), inHeader(unknown))
	refusedAtTheDoor(t, rec, reached, &log)
	assert.Equal(t, before+1, fetches.Load(), "in the header the same token is verified, which is what the others are measured by")
}

// The other routes' middleware lets a request past with no credential on a
// public path and anything under it, on the probes' paths, and on a
// self-authenticated path. The door lets nobody past on any of them.
func TestTheDoorTakesNoWayRound(t *testing.T) {
	f := newStandingFixture(t)
	for _, path := range []string{
		"/mcp", "/mcp/deeper", "/health", "/healthz", "/readyz", "/readyz/mcp", "/inbound/mcp",
	} {
		t.Run(path, func(t *testing.T) {
			var log bytes.Buffer
			opts := doorOptions(&log)
			opts.PublicPaths = []string{"/mcp"}
			opts.SelfAuthenticatedPaths = []string{"/inbound/"}
			at := func(r *http.Request) { r.URL.Path = path }

			other := opts
			other.AssistantDoor = nil
			_, reached := serveBearer(f.v, other, at)
			require.True(t, reached, "the other routes let this path past; if they do not, it proves nothing here")

			rec, reached := serveBearer(f.v, opts, at)
			refusedAtTheDoor(t, rec, reached, &log)
		})
	}
}

// What the rows say decides, as it does for a person's own token. A refusal is
// a 401 through the installer's handler, whatever the reason, and the reason is
// on the log line. Rows that cannot be read are not a refusal: told 401, a
// client would throw away a connection nothing is wrong with.
func TestTheDoorChecksThatTheSessionStands(t *testing.T) {
	for _, tc := range standingCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newStandingFixture(t)
			tc.arrange(f.rows)
			var log bytes.Buffer
			token := assistantToken(t, f.iss, time.Now().UTC())
			rec, reached := serveBearer(f.v, doorOptions(&log), inHeader(token))

			var line map[string]any
			switch {
			case tc.unavail:
				assert.False(t, reached)
				line = lineUnder(t, &log, envelopeFrom(t, rec, http.StatusServiceUnavailable, "session_check_unavailable"))
				assert.Equal(t, "1", rec.Header().Get("Retry-After"))
				assert.Empty(t, rec.Header().Get("WWW-Authenticate"))
			case tc.refusal != nil:
				line = refusedAtTheDoor(t, rec, reached, &log)
				assert.Equal(t, tc.refusal.Error(), line["reason"])
			default:
				assert.True(t, reached)
				assert.Equal(t, http.StatusOK, rec.Code)
				return
			}
			assert.Equal(t, standingUser, line["subject"])
			assert.Equal(t, standingSession, line["session_id"])
			assert.NotContains(t, log.String(), token)
		})
	}

	f := newStandingFixture(t)
	f.v.SetStanding(nil)
	var log bytes.Buffer
	rec, reached := serveBearer(f.v, doorOptions(&log), inHeader(assistantToken(t, f.iss, time.Now().UTC())))
	assert.False(t, reached, "a verifier with nothing to ask admits no assistant")
	envelopeFrom(t, rec, http.StatusInternalServerError, "session_check_unconfigured")
}

// A request that arrived at no door is not told where one is.
func TestWhereThereIsNoDoorNothingIsFound(t *testing.T) {
	f := newStandingFixture(t)
	var log bytes.Buffer
	opts := doorOptions(&log)
	opts.AssistantDoor = func(*http.Request) (string, bool) { return "", false }
	for name, carry := range map[string]func(*http.Request){
		"with no token":   func(*http.Request) {},
		"with a good one": inHeader(assistantToken(t, f.iss, time.Now().UTC())),
	} {
		t.Run(name, func(t *testing.T) {
			rec, reached := serveBearer(f.v, opts, carry)
			assert.False(t, reached)
			ref := envelopeFrom(t, rec, http.StatusNotFound, "not_found")
			assert.Empty(t, rec.Header().Get("WWW-Authenticate"))
			lineUnder(t, &log, ref)
		})
	}
	sessions, people := f.rows.reads()
	assert.Zero(t, sessions+people)

	// A door that names no address admits nobody, whatever a token leaves out.
	opts.AssistantDoor = func(*http.Request) (string, bool) { return "", true }
	_, reached := serveBearer(f.v, opts, inHeader(assistantToken(t, f.iss, time.Now().UTC())))
	assert.False(t, reached)
}

func TestTheDoorOfANodeWithNoVerifierAdmitsNobody(t *testing.T) {
	var log bytes.Buffer
	rec, reached := serveBearer(nil, doorOptions(&log), func(*http.Request) {})
	assert.False(t, reached)
	envelopeFrom(t, rec, http.StatusInternalServerError, "verifier_unconfigured")
}

// OpenPaths is what the middleware lets past with no credential, for a caller
// that has to keep something off those paths.
func TestOpenPathsAreThePathsLetPast(t *testing.T) {
	f := newStandingFixture(t)
	opts := verifier.MiddlewareOptions{PublicPaths: []string{"/auth/login", "/docs/"}, SelfAuthenticatedPaths: []string{"/inbound/"}}
	assert.ElementsMatch(t, []string{"/auth/login", "/docs", "/health", "/healthz", "/readyz", "/inbound"}, opts.OpenPaths())
	for _, open := range opts.OpenPaths() {
		_, reached := serveBearer(f.v, opts, func(r *http.Request) { r.URL.Path = open + "/x" })
		assert.True(t, reached, "%s/x needs a credential", open)
	}
	_, reached := serveBearer(f.v, opts, func(r *http.Request) { r.URL.Path = "/other" })
	assert.False(t, reached)
}

// With no open paths, only a session gets past: not what the other options
// name, and not the probes' paths.
func TestNoOpenPathsLetsNothingPastWithoutASession(t *testing.T) {
	f := newStandingFixture(t)
	opts := verifier.MiddlewareOptions{PublicPaths: []string{"/docs/"}, SelfAuthenticatedPaths: []string{"/inbound/"}, NoOpenPaths: true}
	assert.Empty(t, opts.OpenPaths())
	for _, path := range []string{"/docs", "/docs/x", "/inbound/x", "/health", "/healthz/x", "/readyz"} {
		rec, reached := serveBearer(f.v, opts, func(r *http.Request) { r.URL.Path = path })
		assert.False(t, reached, path)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, path)
		_, reached = serveBearer(f.v, opts, func(r *http.Request) {
			r.URL.Path = path
			inHeader(f.session(t, 0))(r)
		})
		assert.True(t, reached, "%s refuses a person's session", path)
	}
}
