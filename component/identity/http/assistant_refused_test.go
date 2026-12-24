package http

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/badge"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// assistant_refused_test.go -- no route of the sign-in node takes an
// assistant's token for a credential.

// assistantToken mints the made-up assistant's token for a person on their own
// live session, so its class is the only thing wrong with it.
func assistantToken(t *testing.T, iss *identity.JWTIssuer, person, session string) string {
	t.Helper()
	tok, _, err := iss.IssueAssistantAccessToken(identity.AssistantIssueInput{
		UserId: person, Role: "developer", SessionId: session,
		Door: "https://api.example.test/mcp", Assistant: "helper", Account: "a1", AccountName: "Example Organization",
	}, time.Now().UTC())
	require.NoError(t, err)
	return tok
}

// badgeBesidePasskeys is a person who may use every route that reads a bearer:
// their session, their passkeys and one registered badge.
type badgeBesidePasskeys struct {
	passkeyStubEngine
	badges badgeStubEngine
}

func (e *badgeBesidePasskeys) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(q, "badgeByKeyHash") {
		return e.badges.Execute(ctx, q)
	}
	return e.passkeyStubEngine.Execute(ctx, q)
}

// The routes are those behind requireBearer, the one place this node reads an
// access token (TestEveryBearerRouteAsksWhetherTheSessionStands names its
// callers and fails on another). The refusal is made there, so a route added
// later is refused too.
//
// EACH ROUTE IS FIRST DRIVEN WITH THE PERSON'S OWN TOKEN and gets past the
// check, so what refuses the second request is the kind of the token.
func TestSignInRoutesRefuseAnAssistant(t *testing.T) {
	const badgeId, shell = "04:A3:1B:9C", "https://os.example.test"
	hash := badge.HashBadgeId(badgeId)
	rows := &badgeBesidePasskeys{badges: badgeStubEngine{rows: map[string]map[string]any{
		hash: badgeRow("v1:identity:identity:bdg-1", "v1:identity:user:op-1", true, hash),
	}}}
	s := newPasskeyTestServer(t, &rows.passkeyStubEngine)
	s.Store.Engine = rows
	s.Access = &accessStub{revision: "rev-1"}
	var log bytes.Buffer
	s.Logger = slog.New(slog.NewJSONHandler(&log, nil))
	trail := &recordingAudit{}
	s.Audit = trail
	mounted := http.NewServeMux()
	s.Mount(mounted)
	// An instance that has its owner mounts one more, behind a gate that reads
	// the claim. Its handler is what reads the token, so it is driven by itself.
	s.FirstOwner = &FirstOwner{Origin: shell, Ownership: &Ownership{}}

	for _, route := range []struct {
		method, path, body string
		serve              http.Handler
		own                int // what the person's own token gets
	}{
		{http.MethodGet, StandingPath, "", mounted, http.StatusOK},
		{http.MethodPost, "/auth/badge/grant", `{"badgeId":"` + badgeId + `"}`, mounted, http.StatusOK},
		{http.MethodPost, "/auth/webauthn/register/begin", `{}`, mounted, http.StatusOK},
		{http.MethodPost, "/auth/webauthn/register/finish", `{"challengeId":"none"}`, mounted, http.StatusBadRequest},
		{http.MethodPost, "/auth/ownership", `{"action":"none"}`, http.HandlerFunc(s.ownershipRequest), http.StatusForbidden},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			ask := func(token string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(route.method, passkeyTestBaseURL+route.path, strings.NewReader(route.body))
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", shell)
				rec := httptest.NewRecorder()
				route.serve.ServeHTTP(rec, req)
				return rec
			}

			own := ask(mintPasskeyBearer(t, s, passkeyTestUserId, "developer"))
			require.Equal(t, route.own, own.Code, "the person's own token: %s", own.Body.String())

			log.Reset()
			queries, badges, mutations, audited := len(rows.queries), len(rows.badges.queries), len(rows.mutations), len(trail.snapshot())
			token := assistantToken(t, s.Issuer, passkeyTestUserId, passkeyTestSession)
			rec := ask(token)
			var answer codedErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer), rec.Body.String())
			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			require.Equal(t, codeCallerClassRejected, answer.ErrorCode)
			require.NotEmpty(t, answer.ErrorId)
			setsNoCookie(t, "an assistant's token", rec)
			require.Equal(t, []int{queries, badges, mutations}, []int{len(rows.queries), len(rows.badges.queries), len(rows.mutations)},
				"the refusal read or wrote a row")
			// The line says whose connection it was, and never the token.
			require.Contains(t, log.String(), answer.ErrorId)
			require.Contains(t, log.String(), passkeyTestSession)
			require.NotContains(t, log.String(), token)
			// So does the trail, once.
			require.Equal(t, []identity.AuditEvent{{
				Category: identity.AuditCategoryAuth, Action: "assistant_token_refused", Outcome: identity.AuditOutcomeBlocked,
				FailureReason: "caller_class_assistant", ActorUserId: passkeyTestUserId, TargetType: "session", TargetId: passkeyTestSession,
				Detail: map[string]any{"assistant": "helper", "path": route.path}, SourceIP: "192.0.2.1:1234",
			}}, trail.snapshot()[audited:])
		})
	}
}

// ONLY AN ASSISTANT'S TOKEN IS ANSWERED 401. Every other class that is not a
// person's own session gets a 403, and both name the same code.
func TestEveryOtherClassKeepsItsAnswer(t *testing.T) {
	s, _, _ := standingServer(t)
	trail := &recordingAudit{}
	s.Audit = trail
	for _, other := range otherClassTokens(t, s.Issuer, passkeyTestUserId, passkeyTestSession) {
		rec, body := readStandingOn(t, s, "Bearer "+other.token)
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", other.name, rec.Body.String())
		require.Equal(t, codeCallerClassRejected, body["errorCode"], other.name)
	}
	rec, body := readStandingOn(t, s, "Bearer "+assistantToken(t, s.Issuer, passkeyTestUserId, passkeyTestSession))
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	require.Equal(t, codeCallerClassRejected, body["errorCode"])

	// A forged or expired one learns nothing of its class, and is on nobody's
	// trail: what it says of its person is not known to be true.
	audited := len(trail.snapshot())
	expired, _, err := s.Issuer.IssueAssistantAccessToken(identity.AssistantIssueInput{
		UserId: passkeyTestUserId, SessionId: passkeyTestSession,
		Door: "https://api.example.test/mcp", Assistant: "helper", Account: "a1",
	}, time.Now().Add(-24*time.Hour).UTC())
	require.NoError(t, err)
	stranger := newPasskeyTestServer(t, &passkeyStubEngine{})
	for name, token := range map[string]string{
		"expired":              expired,
		"signed by a stranger": assistantToken(t, stranger.Issuer, passkeyTestUserId, passkeyTestSession),
	} {
		rec, body := readStandingOn(t, s, "Bearer "+token)
		require.Equal(t, http.StatusUnauthorized, rec.Code, name)
		require.Equal(t, "unauthenticated", body["errorCode"], name)
	}
	require.Len(t, trail.snapshot(), audited)
}

// revocations counts the sessions a server revokes.
type revocations struct {
	identity.EngineExecutor
	n int
}

func (e *revocations) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(q, "revokeAuthSession(") {
		e.n++
	}
	return e.EngineExecutor.Execute(ctx, q)
}

// Two routes read the Authorization header for a REFRESH token. An assistant's
// access token is an unknown one there, of a session those routes could have
// refreshed or ended: it mints nothing, ends nothing and is answered as any
// other unknown token is.
func TestAnAssistantTokenIsNoRefreshToken(t *testing.T) {
	for _, path := range []string{"/auth/refresh", "/auth/logout"} {
		t.Run(path, func(t *testing.T) {
			s, engine, live := newRefreshGrantTestServer(t)
			ended := &revocations{EngineExecutor: engine}
			s.Store.Engine = ended
			mux := http.NewServeMux()
			s.Mount(mux)
			ask := func(token string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "https://identity.test"+path, nil)
				req.Header.Set("Authorization", "Bearer "+token)
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				return rec
			}

			unknown := ask("not-a-refresh-token")
			rec := ask(assistantToken(t, s.Rotator.Issuer, engine.userId, engine.sessionId))
			require.Equal(t, unknown.Code, rec.Code, rec.Body.String())
			require.NotContains(t, rec.Body.String(), "access_token")
			require.Equal(t, unknown.Header().Values("Set-Cookie"), rec.Header().Values("Set-Cookie"))
			for _, c := range rec.Result().Cookies() {
				require.Empty(t, c.Value, "%s was set", c.Name)
			}
			require.Zero(t, engine.rotations+ended.n, "the session was refreshed or ended")

			ask(live)
			require.Equal(t, 1, engine.rotations+ended.n, "the session's own refresh token must still work here")
		})
	}
}
