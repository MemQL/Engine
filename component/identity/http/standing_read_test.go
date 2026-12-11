package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
)

// standing_read_test.go -- what GET /auth/standing answers in each state a
// sign-in can be in, with the rows stubbed (passkeyStubEngine) and the
// revision a stub's. standing_read_db_test.go runs it against a real store.

// accessStub stands in for the engine's AccessRevision and records each ask.
type accessStub struct {
	revision string
	err      error
	asked    []accessAsk
}

type accessAsk struct {
	userId string
	role   auth.Role
	epoch  int64
}

func (a *accessStub) AccessRevision(_ context.Context, userId string, role auth.Role, epoch int64) (string, error) {
	a.asked = append(a.asked, accessAsk{userId: userId, role: role, epoch: epoch})
	return a.revision, a.err
}

// readStandingOn asks s's mounted route, as a server holding a sign-in asks it.
func readStandingOn(t *testing.T, s *Server, authorization string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	mux := http.NewServeMux()
	s.Mount(mux)
	req := httptest.NewRequest(http.MethodGet, StandingPath, nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	return rec, body
}

// standingServer is a sign-in node over stubbed rows: the person is an admin
// at counter 2, and the engine's revision for them is "rev-1".
func standingServer(t *testing.T) (*Server, *passkeyStubEngine, *accessStub) {
	t.Helper()
	engine := &passkeyStubEngine{user: map[string]any{"role": "Admin", "revocationEpoch": float64(2)}}
	s := newPasskeyTestServer(t, engine)
	access := &accessStub{revision: "rev-1"}
	s.Access = access
	return s, engine, access
}

func standingBearer(t *testing.T, s *Server, epoch int64) string {
	t.Helper()
	token, _, err := s.Issuer.IssueAccessToken(identity.IssueInput{
		UserId: passkeyTestUserId, SessionId: passkeyTestSession, Role: "admin", RevocationEpoch: epoch,
	}, time.Now().UTC())
	require.NoError(t, err)
	return "Bearer " + token
}

// A SIGN-IN THAT STANDS IS ANSWERED WITH ITS PERSON'S REVISION, computed for
// the person the token names, with the role and the counter on their row. The
// answer is never cached on the way.
func TestASignInThatStandsIsAnsweredWithItsPersonsRevision(t *testing.T) {
	s, _, access := standingServer(t)

	rec, body := readStandingOn(t, s, standingBearer(t, s, 2))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, map[string]any{"signedOut": false, "revision": "rev-1"}, body)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.Equal(t, []accessAsk{{userId: passkeyTestUserId, role: auth.RoleAdmin, epoch: 2}}, access.asked)
}

// A SIGN-IN THAT HAS ENDED IS ANSWERED SIGNED OUT: its session was signed out
// or revoked, no session has its id, or its person is no longer active. These
// are the refusals every node makes of the same token; here they are the
// answer. Nothing about the person's access is read or returned.
func TestASignInThatHasEndedIsAnsweredSignedOut(t *testing.T) {
	cases := map[string]func(*passkeyStubEngine){
		"its session was signed out":     func(e *passkeyStubEngine) { e.sessionRevoked = true },
		"no session has its id":          func(e *passkeyStubEngine) { e.sessionMissing = true },
		"its person is no longer active": func(e *passkeyStubEngine) { e.noPerson = true },
	}
	for name, state := range cases {
		t.Run(name, func(t *testing.T) {
			s, engine, access := standingServer(t)
			state(engine)

			rec, body := readStandingOn(t, s, standingBearer(t, s, 2))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, map[string]any{"signedOut": true}, body)
			require.Empty(t, access.asked, "an ended sign-in's person had their access resolved")
		})
	}
}

// A TOKEN OLDER THAN ITS PERSON'S LAST CHANGE OF ROLE still names a sign-in
// that stands. Every other node refuses it until it is refreshed; here it is
// answered with the revision of the person's access now, from the counter on
// their row and not the one in the token.
func TestATokenOlderThanItsPersonsRoleIsAnsweredWithTheirRevisionNow(t *testing.T) {
	s, _, access := standingServer(t)

	rec, body := readStandingOn(t, s, standingBearer(t, s, 1))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, map[string]any{"signedOut": false, "revision": "rev-1"}, body)
	require.Equal(t, []accessAsk{{userId: passkeyTestUserId, role: auth.RoleAdmin, epoch: 2}}, access.asked)
}

// A READ THAT COULD NOT BE MADE IS AN ERROR, never a sign-out and never a
// revision: the rows could not be read, the access could not be resolved, or
// this node has nothing to resolve it with. The holder keeps what it had and
// asks again.
func TestAReadThatCouldNotBeMadeIsAnErrorNotAnAnswer(t *testing.T) {
	cases := map[string]func(*Server, *passkeyStubEngine, *accessStub){
		"the rows could not be read": func(_ *Server, e *passkeyStubEngine, _ *accessStub) {
			e.standingFailure = errors.New("connection reset")
		},
		"the access could not be resolved": func(_ *Server, _ *passkeyStubEngine, a *accessStub) {
			a.revision, a.err = "", errors.New("access revision: a read failed")
		},
		"nothing resolves access on this node": func(s *Server, _ *passkeyStubEngine, _ *accessStub) {
			s.Access = nil
		},
	}
	for name, state := range cases {
		t.Run(name, func(t *testing.T) {
			s, engine, access := standingServer(t)
			state(s, engine, access)

			rec, body := readStandingOn(t, s, standingBearer(t, s, 2))
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			require.Equal(t, codeSessionCheckUnavailable, body["errorCode"])
			require.Equal(t, "1", rec.Header().Get("Retry-After"))
			require.NotContains(t, body, "signedOut")
			require.NotContains(t, body, "revision")
		})
	}
}

// A TOKEN THAT IS NOT A PERSON'S OWN SESSION IS REFUSED, as on every route
// here that acts for a person: it names no sign-in to answer about.
func TestATokenThatIsNotAPersonsOwnSessionIsRefused(t *testing.T) {
	s, _, access := standingServer(t)
	for _, token := range otherClassTokens(t, s.Issuer, passkeyTestUserId, passkeyTestSession) {
		rec, body := readStandingOn(t, s, "Bearer "+token.token)
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", token.name, rec.Body.String())
		require.Equal(t, codeCallerClassRejected, body["errorCode"], token.name)
	}
	require.Empty(t, access.asked)
}

// A TOKEN THIS NODE DOES NOT ACCEPT IS UNAUTHENTICATED: none, one that is not
// a token, and one that has expired. An expired token is not a sign-out; its
// holder refreshes it and asks again.
func TestATokenThisNodeDoesNotAcceptIsUnauthenticated(t *testing.T) {
	s, _, access := standingServer(t)
	expired, _, err := s.Issuer.IssueAccessToken(identity.IssueInput{
		UserId: passkeyTestUserId, SessionId: passkeyTestSession, Role: "admin", RevocationEpoch: 2,
	}, time.Now().Add(-24*time.Hour).UTC())
	require.NoError(t, err)

	for name, authorization := range map[string]string{
		"no token":       "",
		"not a token":    "Bearer not-a-token",
		"another scheme": "Basic " + expired,
		"an expired one": "Bearer " + expired,
	} {
		rec, body := readStandingOn(t, s, authorization)
		require.Equal(t, http.StatusUnauthorized, rec.Code, "%s: %s", name, rec.Body.String())
		require.Equal(t, "unauthenticated", body["errorCode"], name)
		require.NotContains(t, body, "signedOut", name)
	}
	require.Empty(t, access.asked)
}
