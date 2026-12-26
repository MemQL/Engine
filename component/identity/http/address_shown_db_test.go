package http

// address_shown_db_test.go -- somebody whom the link of an invitation let in, on two sign-in
// nodes over one database. The first sign-in that shows that their address is theirs ends all
// that was before it, on whichever node that was, and also what another request was just
// making of it. component/memql, address_shown_db_test.go, tries what the engine writes.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/oidc"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// cameInByALink gives a person the mark, as the page of an invitation does.
func cameInByALink(t *testing.T, db *bun.DB, person string) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || '{"letInBy": "an-invitation"}' WHERE id = ?`, person)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE
			(concept = 'v1:identity:auditEvent' AND payload->>'targetId' = ?) OR (concept IN ('v1:identity:identity', 'v1:identity:enrolmentToken') AND payload->>'userId' = ?)`,
			memqlengine.BareShortId(person), person)
		require.NoError(t, err)
	})
}

// theirs is the person's row, read on a node that did not write it.
func theirs(t *testing.T, s *Server, person string) *identity.UserRow {
	t.Helper()
	row, err := s.Store.LookupUserById(memqlengine.ContextWithFreshRead(identity.ContextWithSystemActor(context.Background())), person)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row
}

// newestIs says whether the newest version of every row of a concept that a field ties to
// the person has a value.
func newestIs(t *testing.T, db *bun.DB, concept, tie, person, field, want string) (rows, are int) {
	t.Helper()
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT count(*), count(*) FILTER (WHERE coalesce(value, '') = ?) FROM
		(SELECT DISTINCT ON (id) payload->>? AS value FROM "MemoryNodes" WHERE concept = ? AND payload->>? IN (?, ?) ORDER BY id, "createdAt" DESC) newest`,
		want, field, concept, tie, person, memqlengine.BareShortId(person)).Scan(&rows, &are))
	return rows, are
}

// hasEveryWayInThatTheyMay gives somebody whom a link let in as many sessions as the engine
// lets them have, so that not one more is stored for them.
func hasEveryWayInThatTheyMay(t *testing.T, db *bun.DB, s *Server, person string) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept)
		SELECT 'v1:identity:authSession:many-' || ? || '-' || n, now(), 'test-fixture', '{}', ?::jsonb, 'v1:identity:authSession' FROM generate_series(1, 300) n`,
		memqlengine.BareShortId(person), `{"userId": "`+person+`", "subject": "`+person+`", "tokenHash": "many", "source": "oidc_cookie", "expiresAt": "2999-01-01T00:00:00Z"}`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id LIKE ?`, "v1:identity:authSession:many-"+memqlengine.BareShortId(person)+"-%")
		require.NoError(t, err)
	})
	refused := s.Store.CreateClientAuthSession(identity.ContextWithSystemActor(context.Background()), 0, identity.NewAuthSession{
		SessionId: id.NewShortId(), Subject: person, UserId: person, TokenHash: "one more", Source: "oidc_cookie", ExpiresAt: "2999-01-01T00:00:00Z"})
	require.ErrorIs(t, refused, memqlengine.ErrTooManyWaysIn)
}

func liveSessions(t *testing.T, db *bun.DB, person string) int {
	t.Helper()
	_, live := newestIs(t, db, "v1:identity:authSession", "subject", person, "revokedAt", "")
	return live
}

// THE FIRST LETTER THEY FOLLOW ENDS THE ACCESS FROM BEFORE IT: whoever came in with their
// address holds nothing any more, whatever they had set. The letter's own sign-in goes on,
// and its app is told what ended. A later letter ends nothing.
func TestTheFirstLetterEndsTheAccessFromBeforeIt(t *testing.T) {
	for _, way := range []string{"complete", "redeem"} {
		t.Run(way, func(t *testing.T) {
			f, email, box, post, cookie := browserMailFixture(t, 100)
			cameInByALink(t, f.db, f.person)
			ctx := identity.ContextWithSystemCredentialActor(context.Background())
			before := f.signIn(t, f.servers[0])
			device := newHTTPSoftwareAuthenticator(t)
			passkeys := &webauthn.Store{Engine: f.servers[0].Store.Engine}
			require.NoError(t, passkeys.Create(ctx, id.NewShortId(), f.person, "Before", &webauthn.RegisteredCredential{
				CredentialId: device.credentialIdB64(), PublicKey: device.publicKeyB64(), AAGUID: "test"}, f.person))
			require.NoError(t, f.servers[0].Store.SetUserSignInPolicy(ctx, f.person, identity.SignInPolicyPasskeyOnly))
			require.Empty(t, earlierAccessEnded(t, post(0, "/auth/refresh", "{}", &http.Cookie{Name: refreshCookieName, Value: before.RefreshToken}, http.StatusOK)))

			byLetter := func() *httptest.ResponseRecorder {
				bound := cookie(post(0, "/auth/email/request", `{"email":"`+email+`"}`, nil, http.StatusNoContent), emailBinding)
				var proof string
				select {
				case link := <-box:
					proof = `{"token":"` + strings.Split(link, "#signin=")[1] + `"}`
				case <-time.After(5 * time.Second):
					t.Fatal("no letter")
				}
				if way == "redeem" {
					var shown struct{ Code string }
					require.NoError(t, json.Unmarshal(post(1, "/auth/email/generate", proof, nil, http.StatusOK).Body.Bytes(), &shown))
					proof = `{"code":"` + shown.Code + `"}`
				}
				return post(1, "/auth/email/"+way, proof, bound, http.StatusNoContent)
			}
			hasEveryWayInThatTheyMay(t, f.db, f.servers[0], f.person)

			signedIn := byLetter()

			require.True(t, readStanding(t, f.servers[0], before.AccessToken).SignedOut, "a session from before goes on")
			post(0, "/auth/refresh", "{}", &http.Cookie{Name: refreshCookieName, Value: before.RefreshToken}, http.StatusUnauthorized)
			passkey, err := passkeys.LookupByCredentialId(memqlengine.ContextWithFreshRead(ctx), device.credentialIdB64())
			require.NoError(t, err)
			require.False(t, passkey.Active, "a passkey from before is still good")
			person := theirs(t, f.servers[0], f.person)
			require.False(t, person.AddressNotShown())
			require.Equal(t, "an-invitation", person.LetInBy)
			require.Equal(t, 1, liveSessions(t, f.db, f.person))

			refreshed := post(0, "/auth/refresh", "{}", cookie(signedIn, refreshCookieName), http.StatusOK)
			require.Equal(t, person.AddressShownAt.UTC().Format(time.RFC3339), earlierAccessEnded(t, refreshed))
			var tokens tokenResponse
			require.NoError(t, json.Unmarshal(refreshed.Body.Bytes(), &tokens))
			requireStands(t, readStanding(t, f.servers[1], tokens.AccessToken))

			byLetter()
			requireStands(t, readStanding(t, f.servers[0], tokens.AccessToken))
			require.Equal(t, 2, liveSessions(t, f.db, f.person))
			require.True(t, person.AddressShownAt.Equal(theirs(t, f.servers[1], f.person).AddressShownAt))
		})
	}
}

func earlierAccessEnded(t *testing.T, refreshed *httptest.ResponseRecorder) string {
	t.Helper()
	var answer refreshResponse
	require.NoError(t, json.Unmarshal(refreshed.Body.Bytes(), &answer))
	return answer.EarlierAccessEndedAt
}

// THE DIRECTORY SHOWS AN ADDRESS TOO, when it vouches for the one that the person has.
func TestADirectorySignInEndsTheAccessFromBeforeIt(t *testing.T) {
	f := newStandingFixture(t)
	if f == nil {
		return
	}
	cameInByALink(t, f.db, f.person)
	before := f.signIn(t, f.servers[0])
	email := theirs(t, f.servers[0], f.person).PrimaryEmail
	signIn := func(c oidc.Claims, action oidc.LinkAction) {
		c.Issuer, c.Subject = "https://directory.example.test", "s-"+memqlengine.BareShortId(f.person)
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, f.servers[1].Cfg.BaseURL+"/auth/oidc/callback", nil)
		r = r.WithContext(identity.ContextWithSystemActor(r.Context()))
		require.NoError(t, f.servers[1].DefaultOIDCSignIn(rec, r, c, oidc.LinkDecision{Action: action, UserId: f.person}))
	}
	signIn(oidc.Claims{Email: email}, oidc.LinkExisting)
	signIn(oidc.Claims{Email: "other-" + email, EmailVerified: true}, oidc.LinkExisting)
	requireStands(t, readStanding(t, f.servers[0], before.AccessToken))
	require.True(t, theirs(t, f.servers[0], f.person).AddressNotShown(), "an address nobody vouched for, or another one, is not shown")

	hasEveryWayInThatTheyMay(t, f.db, f.servers[0], f.person)
	signIn(oidc.Claims{Email: strings.ToUpper(email[:1]) + email[1:], EmailVerified: true}, oidc.LinkByEmail)
	require.True(t, readStanding(t, f.servers[0], before.AccessToken).SignedOut)
	require.Equal(t, 1, liveSessions(t, f.db, f.person))
}

// A sign-in that could not end what was before it is none: it would tell the person that
// they are alone in their account, or leave them unaware that they are not.
func TestASignInThatCannotEndWhatWasBeforeItIsRefused(t *testing.T) {
	f, email, box, post, cookie := browserMailFixture(t, 100)
	cameInByALink(t, f.db, f.person)
	before := f.signIn(t, f.servers[0])
	for _, s := range f.servers {
		s.Store.Engine = withoutTheStep{s.Store.Engine}
		s.MLVerifier.Store = s.Store
	}
	bound := cookie(post(0, "/auth/email/request", `{"email":"`+email+`"}`, nil, http.StatusNoContent), emailBinding)
	link := <-box
	post(1, "/auth/email/complete", `{"token":"`+strings.Split(link, "#signin=")[1]+`"}`, bound, http.StatusUnauthorized)
	require.Equal(t, 1, liveSessions(t, f.db, f.person), "the one from before")
	requireStands(t, readStanding(t, f.servers[0], before.AccessToken))
	r := httptest.NewRequest(http.MethodGet, "https://identity.test/", nil)
	require.Error(t, f.servers[1].DefaultOIDCSignIn(httptest.NewRecorder(), r.WithContext(identity.ContextWithSystemActor(r.Context())),
		oidc.Claims{Email: email, EmailVerified: true}, oidc.LinkDecision{Action: oidc.LinkByEmail, UserId: f.person}))
	require.Equal(t, 1, liveSessions(t, f.db, f.person))
}

type withoutTheStep struct{ identity.EngineExecutor }

// showsMeanwhile is an engine on which somebody shows the person's address, on another node,
// right before the first statement that has a word in it, or after as many of them as skips says.
type showsMeanwhile struct {
	identity.EngineExecutor
	word  string
	skips int
	show  func()
}

func (e *showsMeanwhile) Execute(ctx context.Context, statement string) (*memqlengine.ExecuteResult, error) {
	if e.show != nil && strings.Contains(statement, e.word) {
		if e.skips--; e.skips < 0 {
			show := e.show
			e.show = nil
			show()
		}
	}
	return e.EngineExecutor.Execute(ctx, statement)
}

// showing makes the address of the person be shown when a node comes to a word, on the
// other node.
func showing(t *testing.T, node, other *Server, person, word string) *showsMeanwhile {
	t.Helper()
	engine := &showsMeanwhile{EngineExecutor: node.Store.Engine, word: word, show: func() {
		ctx := identity.ContextWithSystemActor(context.Background())
		now, err := other.Store.AddressShown(ctx, theirs(t, other, person), memqlengine.AddressShownBy{
			Address: theirs(t, other, person).PrimaryEmail, How: "letter"})
		require.NoError(t, err)
		require.False(t, now.AddressNotShown())
	}}
	node.Store.Engine = engine
	return engine
}

// NOTHING THAT A TOUCH FROM BEFORE BEGAN IS LEFT when the address is shown while the node
// is at it, wherever it is by then: no code, no ticket, no approval, and the passkey stays
// ended.
func TestNothingThatATouchBeganOutlivesTheAddressBeingShown(t *testing.T) {
	board := WebAuthnLoginBeginRequest{ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1",
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"}
	tool := board
	tool.ClientId, tool.RedirectURI = toolClient.ClientId, toolClient.RedirectURIs[0]
	for name, tc := range map[string]struct {
		word     string
		ask      *WebAuthnLoginBeginRequest
		accounts int
	}{
		"a sign-in, before its person is read":       {"query userByIdSystem", &board, 2},
		"a sign-in, before its code":                 {"mutation createAuthCode", &board, 2},
		"a tool's, before its person is read":        {"query userByIdSystem", &tool, 2},
		"a tool's, before its code":                  {"mutation createAuthCode", &tool, 2},
		"an assistant's, before its person is read":  {"query userByIdSystem", nil, 1},
		"an assistant's, before its code":            {"mutation createAssistantAuthCode", nil, 1},
		"an assistant's, before its ticket":          {"mutation createConnectTicket", nil, 2},
		"an assistant's, after its ticket":           {"mutation recordPasskeyAssertion", nil, 2},
		"the connections, before the ticket of them": {"mutation createConnectTicket", &WebAuthnLoginBeginRequest{Purpose: forConnections}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			c, nodes, db := newConnectingOnReplicas(t)
			if nodes == nil {
				return
			}
			cameInByALink(t, db, c.person)
			c.accounts = c.accounts[:tc.accounts]
			c.node = nodes[0]
			c.node.Cfg.RegisteredClients = append([]identity.RegisteredClient{toolClient}, c.node.Cfg.RegisteredClients...)
			if tc.ask != nil {
				c.ask = *tc.ask
			}
			begun := c.begin()
			engine := showing(t, nodes[0], nodes[1], c.person, tc.word)
			c.touch(begun)
			require.Nil(t, engine.show, "the node never came to "+tc.word)
			c.nothingIsLeft(db, nodes[1])
			var touches int
			require.NoError(t, db.QueryRowContext(context.Background(), `SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:identity:identity'
				AND payload->>'userId' = ? AND payload->'credentials'->>'lastUsedAt' <> ''`, c.person).Scan(&touches))
			require.Zero(t, touches, "the ended passkey was written again")
		})
	}
}

// nothingIsLeft requires that the person has no way in from before their address was shown.
func (c *connecting) nothingIsLeft(db *bun.DB, node *Server) {
	c.t.Helper()
	for concept, ended := range map[string][3]string{
		"v1:identity:authCode": {"userId", "consumedAt", ""}, "v1:identity:connectTicket": {"userId", "consumedAt", ""},
		"v1:identity:identity": {"userId", "active", "true"}, "v1:identity:authSession": {"subject", "revokedAt", ""},
		"v1:identity:approvalRequest": {"approvedBy", "state", "approved"},
	} {
		_, good := newestIs(c.t, db, concept, ended[0], c.person, ended[1], ended[2])
		require.Zero(c.t, good, concept)
	}
	require.False(c.t, theirs(c.t, node, c.person).AddressNotShown())
}

// The same for an approval: whoever asked for it does not get it.
func TestATouchFromBeforeTheAddressWasShownApprovesNothing(t *testing.T) {
	for _, word := range []string{"query userByIdSystem", "mutation approveApprovalRequest"} {
		t.Run(word, func(t *testing.T) {
			c := newAtApprovals(t)
			if c == nil {
				return
			}
			cameInByALink(t, c.db, c.person)
			plain, _ := c.asked(ofADevice)
			begun := c.beginsFor(plain)
			engine := showing(t, c.node, c.nodes[1], c.person, word)
			rec := c.touch(begun)
			require.Nil(t, engine.show)
			require.NotEqual(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, identity.ApprovalWaiting, c.is(plain).StateAt(c.clock))
			c.nothingIsLeft(c.db, c.nodes[1])
		})
	}
}

// approvedDevice is a device that the person let in, and returns its next question for the session.
func approvedDevice(t *testing.T, f *limitFixture) (goesOn func() *httptest.ResponseRecorder) {
	t.Helper()
	ctx := auth.ContextWithInternalOrigin(identity.ContextWithSystemActor(context.Background()))
	plain, device := "device-"+id.NewShortId(), id.NewShortId()
	require.NoError(t, f.servers[1].DeviceCodes.Create(ctx, devicecode.CreateInput{Id: device, ClientId: f.client,
		DeviceCodeHash: devicecode.HashDeviceCode(plain), UserCodeHash: "user-" + device, ExpiresAt: time.Now().Add(time.Minute)}))
	_, err := f.db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || jsonb_build_object('status', 'approved', 'approvedByUserId', ?::text) WHERE id = ?`,
		f.person, devicecode.CanonicalId(device))
	require.NoError(t, err)
	return func() *httptest.ResponseRecorder {
		return postMountedToken(t, f.servers[0], url.Values{"client_id": {f.client}, "grant_type": {DeviceGrantType}, "device_code": {plain}})
	}
}

// NO CODE FROM BEFORE GIVES A SESSION, whether it is exchanged for one of the person's own
// or a device waits for it.
func TestNoCodeFromBeforeTheAddressWasShownGivesASession(t *testing.T) {
	for name, words := range map[string][]string{
		"a code":          {"query userByIdSystem", "mutation consumeAuthCode", "mutation createAuthSession"},
		"a device's code": {"query userByIdSystem", "mutation redeemDeviceCode", "mutation createAuthSession"},
	} {
		for _, word := range words {
			t.Run(name+", before "+word, func(t *testing.T) {
				f := newStandingFixture(t)
				if f == nil {
					return
				}
				cameInByALink(t, f.db, f.person)
				goesOn := approvedDevice(t, f)
				if name == "a code" {
					code, verifier := f.code(t)
					goesOn = func() *httptest.ResponseRecorder { return f.redeem(t, f.servers[0], code, verifier) }
				}
				engine := showing(t, f.servers[0], f.servers[1], f.person, word)
				f.servers[0].DeviceCodes = &devicecode.Store{Engine: engine}
				rec := goesOn()
				require.Nil(t, engine.show)
				require.NotEqual(t, http.StatusOK, rec.Code)
				require.Empty(t, rec.Header().Values("Set-Cookie"))
				require.Zero(t, liveSessions(t, f.db, f.person))
			})
		}
	}
}

// The same for an assistant's code.
func TestNoAssistantIsConnectedWithACodeFromBeforeTheAddressWasShown(t *testing.T) {
	for _, word := range []string{"query userByIdSystem", "mutation consumeAuthCode", "mutation createAssistantAuthSession"} {
		t.Run(word, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			cameInByALink(t, e.db, e.person)
			code := e.code()
			engine := showing(t, e.node, e.nodes[1], e.person, word)
			rec := e.exchange(code)
			require.Nil(t, engine.show)
			require.NotEqual(t, http.StatusOK, rec.Code)
			e.nothingIsLeft(e.db, e.nodes[1])
		})
	}
}

// NO PASSKEY IS ADDED WITH WHAT IS FROM BEFORE, a session or the code of an invitation.
func TestNothingFromBeforeTheAddressWasShownAddsAPasskey(t *testing.T) {
	for _, with := range []string{"a session", "the code of an invitation"} {
		for _, word := range []string{"", "query userByIdSystem", "mutation consumeEnrolmentToken", "mutation createPasskeyIdentity"} {
			if with == "a session" && word == "mutation consumeEnrolmentToken" {
				continue
			}
			t.Run(with+", before "+word, func(t *testing.T) {
				f := newStandingFixture(t)
				if f == nil {
					return
				}
				cameInByALink(t, f.db, f.person)
				s := f.servers[0]
				authorization := ""
				if with == "a session" {
					authorization = "Bearer " + f.signIn(t, s).AccessToken
				} else {
					authorization = codeOfTheInvitation(t, f)
				}
				finish := beginsAPasskey(t, s, authorization)
				var engine *showsMeanwhile
				if word != "" {
					engine = showing(t, s, f.servers[1], f.person, word)
				}
				rec := finish()
				_, good := newestIs(t, f.db, "v1:identity:identity", "userId", f.person, "active", "true")
				if word == "" {
					require.Equal(t, http.StatusOK, rec.Code, "precondition: %s", rec.Body.String())
					require.Equal(t, 1, good)
					return
				}
				require.Nil(t, engine.show)
				require.NotEqual(t, http.StatusOK, rec.Code)
				require.Zero(t, good, "a passkey was added")
			})
		}
	}
}

// WHOEVER SHOWED THEIR ADDRESS ADDS THEIR NEW PASSKEY WITH THAT SIGN-IN, on whichever node
// they are. The passkeys from before it are ended, so none of them asks for a touch
// (identity.MayAddAnotherPasskey). From then on it is as for anybody: after a letter another
// one is added for five minutes, and a sign-in through the directory adds the first one alone.
func TestTheSignInThatShowsTheAddressAddsANewPasskey(t *testing.T) {
	for _, way := range []string{"complete", "redeem", "the directory"} {
		t.Run(way, func(t *testing.T) {
			f, signIn := byLetter(t)
			cameInByALink(t, f.db, f.person)
			before := "Bearer " + f.signIn(t, f.servers[0]).AccessToken
			for _, s := range f.servers {
				answered(t, asksForAPasskey(t, s, before, "begin", map[string]any{}), http.StatusForbidden, codedShape, "fresh_sign_in_required", "")
			}

			var access string
			if way == "the directory" {
				rec := httptest.NewRecorder()
				r := httptest.NewRequest(http.MethodGet, f.servers[1].Cfg.BaseURL+"/auth/oidc/callback", nil)
				require.NoError(t, f.servers[1].DefaultOIDCSignIn(rec, r.WithContext(identity.ContextWithSystemActor(r.Context())),
					oidc.Claims{Issuer: "https://directory.example.test", Subject: "s-" + memqlengine.BareShortId(f.person), Email: theirs(t, f.servers[0], f.person).PrimaryEmail, EmailVerified: true},
					oidc.LinkDecision{Action: oidc.LinkByEmail, UserId: f.person}))
				access = refreshedWith(t, f.servers[0], cookiesOf(rec)[refreshCookieName]).AccessToken
			} else {
				access = signIn(way)
			}
			all, good := newestIs(t, f.db, "v1:identity:identity", "userId", f.person, "active", "true")
			kept := 1 // the letter is a way in of its own, and a directory's is written elsewhere
			if way == "the directory" {
				kept = 0
			}
			require.Equal(t, []int{1 + kept, kept}, []int{all, good}, "the passkey from before is ended")

			bearer := "Bearer " + access
			require.Equal(t, http.StatusOK, beginsAPasskey(t, f.servers[0], bearer)().Code)
			_, good = newestIs(t, f.db, "v1:identity:identity", "userId", f.person, "active", "true")
			require.Equal(t, kept+1, good)

			another := asksForAPasskey(t, f.servers[1], bearer, "begin", map[string]any{})
			if way == "the directory" {
				answered(t, another, http.StatusForbidden, codedShape, "fresh_sign_in_required", "")
			} else {
				require.Equal(t, http.StatusOK, another.Code, another.Body.String())
			}
		})
	}
}

// refreshedWith is what a browser is signed in with that has this refresh token.
func refreshedWith(t *testing.T, s *Server, token string) tokenResponse {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, s.Cfg.BaseURL+"/auth/refresh", strings.NewReader("{}"))
	r.Header.Set("Origin", s.BrowserOrigin)
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: refreshCookieName, Value: token})
	mux, rec := http.NewServeMux(), httptest.NewRecorder()
	s.Mount(mux)
	mux.ServeHTTP(rec, r)
	return tokens(t, rec)
}

// codeOfTheInvitation is what the page gets each time the link lets the person in.
func codeOfTheInvitation(t *testing.T, f *limitFixture) (authorization string) {
	t.Helper()
	plain, hash, err := enrolment.Mint()
	require.NoError(t, err)
	require.NoError(t, (&enrolment.Store{Engine: f.servers[1].Store.Engine}).CreateForInvitation(
		identity.ContextWithSystemCredentialActor(context.Background()), id.NewShortId(), f.person, hash, "v1:identity:user:whoever-invited",
		"v1:identity:invitation:an-invitation", time.Now().Add(time.Minute), "203.0.113.7"))
	return "Enrolment " + plain
}

// asksForAPasskey sends one step of adding a passkey to a node.
func asksForAPasskey(t *testing.T, s *Server, authorization, step string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, s.Cfg.BaseURL+"/auth/webauthn/register/"+step, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", authorization)
	mux, rec := http.NewServeMux(), httptest.NewRecorder()
	s.Mount(mux)
	mux.ServeHTTP(rec, r)
	return rec
}

// beginsAPasskey does the first step of adding a new passkey, and returns the second one.
func beginsAPasskey(t *testing.T, s *Server, authorization string) (finish func() *httptest.ResponseRecorder) {
	t.Helper()
	device := newHTTPSoftwareAuthenticator(t)
	device.origin, device.rpID = s.Cfg.BaseURL, "identity.test"
	begun := decodeBegin(t, asksForAPasskey(t, s, authorization, "begin", map[string]any{}))
	made := WebAuthnRegisterFinishRequest{ChallengeId: begun.ChallengeId, Credential: device.create(begun.CreationOptions.Response.Challenge.String())}
	return func() *httptest.ResponseRecorder { return asksForAPasskey(t, s, authorization, "finish", made) }
}

// THE LINK OF AN INVITATION ADDS ONE PASSKEY. Each time that it lets its person in it gives a
// code, and two of them may be in two hands. The first one that is used is theirs, also when
// both are used at the same moment on two nodes.
func TestTheCodesOfOneInvitationAddOnePasskey(t *testing.T) {
	f := newStandingFixture(t)
	if f == nil {
		return
	}
	cameInByALink(t, f.db, f.person)
	first, second := beginsAPasskey(t, f.servers[0], codeOfTheInvitation(t, f)), beginsAPasskey(t, f.servers[1], codeOfTheInvitation(t, f))
	late := codeOfTheInvitation(t, f)
	other := make(chan *httptest.ResponseRecorder, 1)
	f.servers[0].Store.Engine = &showsMeanwhile{EngineExecutor: f.servers[0].Store.Engine, word: "mutation createPasskeyIdentity", show: func() {
		go func() { other <- second() }()
		time.Sleep(500 * time.Millisecond) // it would be done by then
	}}
	require.Equal(t, http.StatusOK, first().Code)
	answered(t, <-other, http.StatusConflict, codedShape, "enrolment_already_used", "")
	answered(t, asksForAPasskey(t, f.servers[1], late, "begin", map[string]any{}), http.StatusConflict, codedShape, "enrolment_already_used", "")
	all, good := newestIs(t, f.db, "v1:identity:identity", "userId", f.person, "active", "true")
	require.Equal(t, []int{1, 1}, []int{all, good})
}

// Whether the address was shown is not known of a person who cannot be read. So their touch
// signs nobody in.
func TestATouchOfSomebodyWhoCannotBeReadSignsNobodyIn(t *testing.T) {
	c := newConnecting(t, acme)
	c.ask = WebAuthnLoginBeginRequest{ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1",
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"}
	begun := c.begin()
	c.rows.failing = "userByIdSystem"
	rec := c.touch(begun)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	require.Zero(t, c.codes())
	setsNoCookie(t, "a failure", rec)
}

// Something else that changes on the person's row ends nothing, and neither does a mark for
// whoever has none.
func TestAnotherChangeOfThePersonEndsNothing(t *testing.T) {
	f := newStandingFixture(t)
	if f == nil {
		return
	}
	cameInByALink(t, f.db, f.person)
	store, ctx := f.servers[0].Store, identity.ContextWithSystemCredentialActor(context.Background())
	person := theirs(t, f.servers[0], f.person)
	require.NoError(t, store.SetUserSignInPolicy(ctx, f.person, "any"))
	tries := 0
	require.NoError(t, store.AsRead(identity.ContextWithPersonAsRead(ctx, person, nil), func(ctx context.Context) error {
		tries++
		return store.SetUserSignInPolicy(ctx, f.person, "any")
	}))
	require.Equal(t, 2, tries, "the person had changed since they were read")

	other := errors.New("another")
	require.ErrorIs(t, store.AsRead(identity.ContextWithPersonAsRead(ctx, person, nil), func(context.Context) error { return other }), other)
	require.ErrorIs(t, store.AsRead(ctx, func(context.Context) error { return other }), other)
	require.ErrorIs(t, store.AsRead(identity.ContextWithPersonAsRead(ctx, nil, other), func(context.Context) error {
		t.Error("something was written for a person who could not be read")
		return nil
	}), other)
}
