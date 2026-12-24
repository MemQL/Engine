package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/identity/refresh"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/stretchr/testify/require"
)

// Keep both session mints and their later reads connected. A passkey login
// leaves SSO cookies; redeeming its OAuth code replaces only the refresh cookie.
type logoutEngine struct {
	passkeyLoginEngine
	sessions   map[string]map[string]any
	failRevoke bool
}

func (e *logoutEngine) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	switch {
	case strings.HasPrefix(q, "mutation createAuthSession("):
		id := extractField(q, "sessionId")
		row := map[string]any{"id": "v1:identity:authSession:" + id}
		for _, key := range []string{"userId", "subject", "tokenHash", "refreshTokenHash", "source", "expiresAt"} {
			row[key] = extractField(q, key)
		}
		e.sessions[id] = row
		return e.nodes()
	case strings.HasPrefix(q, "mutation rotateAuthSession("):
		row := e.sessions[strings.TrimPrefix(extractField(q, "sessionId"), "v1:identity:authSession:")]
		row["refreshTokenHash"] = extractField(q, "newRefreshTokenHash")
		row["previousRefreshTokenHash"] = extractField(q, "previousRefreshTokenHash")
		return e.nodes()
	case strings.HasPrefix(q, "mutation revokeAuthSession("):
		if e.failRevoke {
			return nil, errors.New("revocation unavailable")
		}
		row := e.sessions[strings.TrimPrefix(extractField(q, "sessionId"), "v1:identity:authSession:")]
		row["revokedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
		return e.nodes()
	case strings.HasPrefix(q, "query authSessionByIdSystem("):
		// The standing check's read: by the id a token carries, in either
		// spelling.
		id := strings.TrimPrefix(extractField(q, "sessionId"), "v1:identity:authSession:")
		if row, ok := e.sessions[id]; ok {
			return e.nodes(row)
		}
		return e.nodes()
	case strings.HasPrefix(q, "query authSessionBy"):
		for _, key := range []string{"tokenHash", "refreshTokenHash", "previousRefreshTokenHash"} {
			if value := extractField(q, key); value != "" {
				for _, row := range e.sessions {
					if row[key] == value {
						return e.nodes(row)
					}
				}
			}
		}
		return e.nodes()
	}
	return e.passkeyLoginEngine.Execute(ctx, q)
}

func requireLogoutCookies(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	// Result snapshots the headers at WriteHeader, just as the network does.
	// Inspecting rec.Header() instead would miss the late-Set-Cookie defect.
	cookies := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		cookies[c.Name] = c
	}
	for _, name := range []string{adminCookieName, refreshCookieName, sessionMarkerCookieName} {
		require.Contains(t, cookies, name)
		require.Equal(t, -1, cookies[name].MaxAge)
		require.Empty(t, cookies[name].Value)
		require.Equal(t, "/", cookies[name].Path)
		require.Empty(t, cookies[name].Domain, "match the host-only sign-in cookies")
		require.True(t, cookies[name].Secure)
	}
}

func TestLogoutClearsCookiesEvenWithoutARefreshToken(t *testing.T) {
	s, _ := newPasskeyLoginServer(t)
	rec := httptest.NewRecorder()
	s.handleLogout(rec, httptest.NewRequest("POST", "https://identity.test/auth/logout", nil))
	require.Equal(t, http.StatusNoContent, rec.Code)
	requireLogoutCookies(t, rec)
}

func TestLogoutRevokesRotatedRefreshAndSurfacesStorageFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "rotated", true: "storage failure"}[fail], func(t *testing.T) {
			s, base := newPasskeyLoginServer(t)
			row := map[string]any{"id": "v1:identity:authSession:session", "userId": passkeyTestUserId, "previousRefreshTokenHash": refresh.HashRefreshToken("previous")}
			e := &logoutEngine{passkeyLoginEngine: *base, sessions: map[string]map[string]any{"session": row}, failRevoke: fail}
			s.Store.Engine = e
			r := httptest.NewRequest("POST", "https://identity.test/auth/logout", nil)
			r.AddCookie(&http.Cookie{Name: refreshCookieName, Value: "previous"})
			r.AddCookie(&http.Cookie{Name: adminCookieName, Value: "forged-cookie"})
			out := httptest.NewRecorder()
			s.handleLogout(out, r)
			requireLogoutCookies(t, out)
			if fail {
				require.Equal(t, http.StatusServiceUnavailable, out.Code)
				require.Empty(t, row["revokedAt"])
			} else {
				require.Equal(t, http.StatusNoContent, out.Code)
				require.NotEmpty(t, row["revokedAt"])
			}
		})
	}
}

// THE TRAIL NAMES THE PERSON, also of a session that names them by its subject alone,
// as an older engine wrote it.
func TestASignOutNamesThePersonOfTheSession(t *testing.T) {
	for _, field := range []string{"userId", "subject"} {
		t.Run(field, func(t *testing.T) {
			s, base := newPasskeyLoginServer(t)
			audit := &recordingAudit{}
			s.Audit = audit
			s.Store.Engine = &logoutEngine{passkeyLoginEngine: *base, sessions: map[string]map[string]any{"session": {
				"id": "v1:identity:authSession:session", field: passkeyTestUserId, "refreshTokenHash": refresh.HashRefreshToken("token")}}}
			r := httptest.NewRequest("POST", "https://identity.test/auth/logout", nil)
			r.AddCookie(&http.Cookie{Name: refreshCookieName, Value: "token"})
			out := httptest.NewRecorder()
			s.handleLogout(out, r)
			require.Equal(t, http.StatusNoContent, out.Code)
			events := audit.snapshot()
			require.Len(t, events, 1)
			require.Equal(t, "session_revoked", events[0].Action)
			require.Equal(t, passkeyTestUserId, events[0].ActorUserId)
		})
	}
}

// A SESSION ENDS ONCE, and it is on the trail as whoever ended it wrote it. Somebody
// else may do so at the very moment that a person signs out. The person gets what
// they asked for, and the trail does not say that it was them.
func TestASignOutIsOnTheTrailOnlyWhenItEndedTheSession(t *testing.T) {
	signsOut := func(e *exchanging, token string) {
		e.t.Helper()
		require.Equal(e.t, http.StatusNoContent, e.browse("/auth/logout", cookie(refreshCookieName, token)).Code)
	}
	for name, tc := range map[string]struct {
		first  func(e *exchanging, token, session string)
		reason string
		events int
	}{
		"nobody else ends it":   {func(*exchanging, string, string) {}, "user_action", 1},
		"another sign-out does": {func(e *exchanging, token, _ string) { signsOut(e, token) }, "user_action", 1},
		"a replay does": {func(e *exchanging, _, session string) {
			endsElsewhere(e.t, e.node, session, "reuse_detected")
		}, "reuse_detected", 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			token := e.signInBrowser()
			session := e.held()[0].ID
			e.node.Store.Engine = &interrupted{e.node.Store.Engine, "mutation revokeAuthSession(", func() { tc.first(e.at(1), token, session) }}
			signsOut(e, token)
			require.Equal(t, tc.reason, e.held()[0].RevokedReason)
			require.Len(t, e.events("session_revoked"), tc.events)
		})
	}
}

// A browser may be closed right after "Sign out". Both of its sessions end all the
// same: the one that is left would sign the person straight in again.
func TestASignOutGoesToItsEndThoughTheBrowserIsClosed(t *testing.T) {
	for _, moment := range []string{"before query authSessionByRefreshTokenHash(", "after mutation revokeAuthSession("} {
		t.Run(strings.TrimSuffix(moment, "("), func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			client := e.givenToThePerson(e.signIn())
			page, err := e.startInBrowser(context.Background())
			require.NoError(t, err)
			rec := e.hangsUp(e.browses("/auth/logout", func(r *http.Request) {
				cookie(refreshCookieName, client)(r)
				cookie(adminCookieName, cookiesOf(page)[adminCookieName])(r)
			}), moment)
			require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
			sessions := e.held()
			require.Len(t, sessions, 2)
			for _, session := range sessions {
				require.Equal(t, "user_action", session.RevokedReason)
			}
			require.Len(t, e.events("session_revoked"), 2)
		})
	}
}
