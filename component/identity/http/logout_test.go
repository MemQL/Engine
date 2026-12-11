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
		for _, key := range []string{"userId", "subject", "tokenHash", "source", "expiresAt"} {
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
