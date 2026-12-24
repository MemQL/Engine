package http

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/refresh"
)

// session_row_db_test.go -- the row of a person's sign-in, as it is stored. The
// refresh, the sign-outs and the person's own list of sessions go by nothing
// else.

// EVERY FIELD, AND NO OTHER. The times are checked against the sign-in and then
// replaced by a word, so that what is left can be compared as a whole.
func TestWhatASignInLeavesOnItsSession(t *testing.T) {
	const passkey = "v1:identity:identity:the-passkey"
	for name, tc := range map[string]struct {
		signIn func(*exchanging, http.ResponseWriter, *http.Request) (access string, err error)
		want   map[string]any
	}{
		"with a client's code": {
			func(e *exchanging, w http.ResponseWriter, r *http.Request) (string, error) {
				out, err := e.node.issueSessionForUser(w, r, sessionMintInput{UserId: e.person, IdentityId: passkey, ClientId: boardClient.ClientId})
				return out.AccessToken, err
			},
			map[string]any{"source": "bff_exchange", "clientId": boardClient.ClientId, "identityId": passkey},
		},
		"with a client's code, under a limit": {
			func(e *exchanging, w http.ResponseWriter, r *http.Request) (string, error) {
				limited := boardClient
				limited.MaxActiveSessions = 1
				e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{limited} })
				out, err := e.node.issueSessionForUser(w, r, sessionMintInput{UserId: e.person, IdentityId: passkey, ClientId: limited.ClientId})
				return out.AccessToken, err
			},
			map[string]any{"source": "bff_exchange", "clientId": boardClient.ClientId, "identityId": passkey},
		},
		"on a device": {
			func(e *exchanging, w http.ResponseWriter, r *http.Request) (string, error) {
				out, err := e.node.issueSessionForUser(w, r, sessionMintInput{UserId: e.person, ClientId: boardClient.ClientId, Source: "device_code"})
				return out.AccessToken, err
			},
			map[string]any{"source": "device_code", "clientId": boardClient.ClientId, "identityId": ""},
		},
		"in the browser": {
			func(e *exchanging, w http.ResponseWriter, r *http.Request) (string, error) {
				err := e.node.startBrowserSession(w, r, browserSessionSubject{
					UserId: e.person,
					lookup: func(context.Context) (*identity.UserRow, error) {
						return e.node.Store.LookupUserById(asNode(), e.person)
					},
				}, "sign_in")
				return cookiesOf(w)[adminCookieName], err
			},
			map[string]any{"source": "oidc_cookie", "clientId": "", "identityId": ""},
		},
		"in the browser, with what it names": {
			func(e *exchanging, w http.ResponseWriter, r *http.Request) (string, error) {
				err := e.node.startBrowserSession(w, r, browserSessionSubject{
					UserId: e.person, IdentityId: passkey,
					lookup: func(context.Context) (*identity.UserRow, error) {
						return e.node.Store.LookupUserById(asNode(), e.person)
					},
				}, "sign_in")
				return cookiesOf(w)[adminCookieName], err
			},
			map[string]any{"source": "oidc_cookie", "clientId": "", "identityId": passkey},
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			rec := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(identity.ContextWithSystemActor(context.Background()), http.MethodPost, instancePage+"/", nil)
			r.Header.Set("User-Agent", "A browser on Linux")
			began := time.Now().Truncate(time.Microsecond)
			access, err := tc.signIn(e, rec, r)
			ended := time.Now()
			require.NoError(t, err)

			stored := e.stored()
			for field, after := range map[string]time.Duration{
				"firstAuthenticatedAt": 0, "lastActivityAt": 0, "previousRotatedAt": 0, "lastRefreshedAt": 0, "expiresAt": refreshLifetime,
			} {
				at, err := time.Parse(time.RFC3339Nano, stored[field].(string))
				require.NoError(t, err, field)
				require.WithinRange(t, at, began.Add(after), ended.Add(after), field)
				stored[field] = after.String() + " after the sign-in"
			}
			want := map[string]any{
				"userId": e.person, "subject": e.person, "clientLabel": "A browser on Linux", "revokedReason": "",
				"tokenHash": hashCode(access), "refreshTokenHash": refresh.HashRefreshToken(cookiesOf(rec)[refreshCookieName]), "previousRefreshTokenHash": "",
				"firstAuthenticatedAt": "0s after the sign-in", "lastActivityAt": "0s after the sign-in",
				"previousRotatedAt": "0s after the sign-in", "lastRefreshedAt": "0s after the sign-in", "expiresAt": "36h0m0s after the sign-in",
			}
			maps.Copy(want, tc.want)
			require.Equal(t, want, stored)
		})
	}
}

// THE SESSION IS WRITTEN ONCE, with its first refresh token on it. So a session is
// never there without the token that goes on with it, and nobody can end it in
// between. An assistant's session is written the same way.
func TestASessionIsWrittenOnceWithItsRefreshToken(t *testing.T) {
	for name, tc := range map[string]struct {
		start   func(*exchanging) (token string)
		refresh func(e *exchanging, token string)
	}{
		"with a client's code": {
			func(e *exchanging) string { return e.givenToThePerson(e.signIn()) },
			func(e *exchanging, token string) {
				e.givenToThePerson(e.renew(token, url.Values{"client_id": {boardClient.ClientId}}))
			},
		},
		"in the browser": {
			(*exchanging).signInBrowser,
			func(e *exchanging, token string) {
				e.givenToThePerson(e.browse("/auth/refresh", cookie(refreshCookieName, token)))
			},
		},
		"of an assistant": {
			func(e *exchanging) string { return e.given(e.exchange(e.code())).RefreshToken },
			func(e *exchanging, token string) { e.given(e.renew(token)) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			engine := e.node.Store.Engine
			e.node.Store.Engine = failing{engine, "rotateAuthSession"}
			token := tc.start(e)
			e.node.Store.Engine = engine

			var writes int
			require.NoError(t, e.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND payload->>'userId'=?`, e.person).
				Scan(context.Background(), &writes))
			require.Equal(t, 1, writes)
			stored := e.stored()
			require.Equal(t, []any{refresh.HashRefreshToken(token), ""}, []any{stored["refreshTokenHash"], stored["previousRefreshTokenHash"]})
			began := stored["firstAuthenticatedAt"]
			require.Equal(t, []any{began, began}, []any{stored["lastRefreshedAt"], stored["previousRotatedAt"]})
			tc.refresh(e, token)
		})
	}
}

// stored is what the row of the person's one session holds, as it is stored.
func (e *exchanging) stored() map[string]any {
	e.t.Helper()
	var payload string
	require.NoError(e.t, e.db.NewRaw(`SELECT payload::text FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND payload->>'userId'=?
		ORDER BY "createdAt" DESC LIMIT 1`, e.person).Scan(context.Background(), &payload))
	fields := map[string]any{}
	require.NoError(e.t, json.Unmarshal([]byte(payload), &fields))
	return fields
}

// cookiesOf is what an answer leaves in the browser.
func cookiesOf(w http.ResponseWriter) map[string]string {
	set := map[string]string{}
	for _, c := range (&http.Response{Header: w.Header()}).Cookies() {
		set[c.Name] = c.Value
	}
	return set
}
