package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// fresh_sign_in_db_test.go -- somebody signs in, and adds another passkey right after.
//
// What a sign-in has to look like is tested in component/identity, over sessions that a
// test writes (fresh_sign_in_db_test.go). Here the sign-in is the real one, so this is
// what a touch and a sign-in letter leave on their session. Every step goes to another
// node than the one before it.

// adds registers another passkey as the bearer of this token, and returns the last
// answer: the refusal, or the passkey.
func (e *exchanging) adds(access string) *httptest.ResponseRecorder {
	e.t.Helper()
	send := func(node int, path string, body any) *httptest.ResponseRecorder {
		r := e.request(path, body)
		bearer(access)(r)
		return e.at(node).send(r)
	}
	rec := send(0, "/auth/webauthn/register/begin", WebAuthnRegisterBeginRequest{})
	if rec.Code != http.StatusOK {
		return rec
	}
	begun, another := decodeBegin(e.t, rec), newHTTPSoftwareAuthenticator(e.t)
	another.origin, another.rpID = e.passkey.origin, e.passkey.rpID
	return send(1, "/auth/webauthn/register/finish", WebAuthnRegisterFinishRequest{
		ChallengeId: begun.ChallengeId, Credential: another.create(begun.CreationOptions.Response.Challenge.String()),
	})
}

// tokens requires an answer that signs the person in.
func tokens(t *testing.T, rec *httptest.ResponseRecorder) (out tokenResponse) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotEmpty(t, out.AccessToken)
	return out
}

// signInToTheBoard is what the page asks for when a person signs in to a web app.
var signInToTheBoard = WebAuthnLoginBeginRequest{ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1",
	CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"}

// A TOUCH LASTS FIVE MINUTES. A refresh in between keeps the person signed in and is no
// touch, and neither is a sign-in that says nothing of a passkey or a letter.
func TestSigningInWithAPasskeyAddsAnotherOneForFiveMinutes(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	board := url.Values{"client_id": {boardClient.ClientId}, "redirect_uri": boardClient.RedirectURIs}
	e.ask = signInToTheBoard
	touched := tokens(t, e.exchange(e.code(), board))
	refused := func(access string) {
		t.Helper()
		answered(t, e.adds(access), http.StatusForbidden, codedShape, "fresh_sign_in_required", "")
	}

	e.clock = time.Now().UTC()
	rec := e.adds(touched.AccessToken)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	refused(tokens(t, e.signIn()).AccessToken)

	e.clock = e.clock.Add(6 * time.Minute)
	refused(touched.AccessToken)
	refused(tokens(t, e.renew(touched.RefreshToken, url.Values{"client_id": {boardClient.ClientId}})).AccessToken)

	e.clock = time.Now().UTC()
	again := tokens(t, e.exchange(e.code(), board))
	rec = e.adds(again.AccessToken)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// A TOUCH IN THE BROWSER COUNTS WHEREVER IT SIGNS THE PERSON IN. On the sign-in node's
// own page it leaves a session in the browser, for that page alone or beside the code of
// a web app. For a tool on the person's computer it leaves the code alone, and the
// session is the tool's. Each of these sessions names the passkey.
func TestATouchInTheBrowserAddsAnotherPasskeyForFiveMinutes(t *testing.T) {
	inTheBrowser := func(ask WebAuthnLoginBeginRequest) func(*exchanging) *httptest.ResponseRecorder {
		return func(e *exchanging) *httptest.ResponseRecorder {
			e.ask = ask
			return e.at(1).browse("/auth/refresh", cookie(refreshCookieName, cookiesOf(e.connect())[refreshCookieName]))
		}
	}
	for name, signIn := range map[string]func(*exchanging) *httptest.ResponseRecorder{
		"to the page itself":            inTheBrowser(WebAuthnLoginBeginRequest{FirstParty: true}),
		"to the page, beside a web app": inTheBrowser(signInToTheBoard),
		"to a tool on the person's computer": func(e *exchanging) *httptest.ResponseRecorder {
			e.settings(func(cfg *identity.Config) {
				cfg.RegisteredClients = []identity.RegisteredClient{boardClient, toolClient}
			})
			e.ask = e.toolPage()
			return e.at(1).redeem(e.handedOver(e.connect()).Get("code"), passkeyLoginVerifier)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			access := tokens(t, signIn(e)).AccessToken

			e.clock = time.Now().UTC().Add(time.Minute)
			rec := e.adds(access)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			e.clock = e.clock.Add(5 * time.Minute)
			answered(t, e.adds(access), http.StatusForbidden, codedShape, "fresh_sign_in_required", "")
		})
	}
}

// byLetter is somebody who no longer has the passkey that the instance knows of, and what
// signs them in with a letter to their address: by the link in it ("complete"), or by the
// code that the link shows ("redeem"). The second node opens the letter. signIn returns the
// access token.
func byLetter(t *testing.T) (f *limitFixture, signIn func(way string) (access string)) {
	t.Helper()
	f, email, box, post, cookie := browserMailFixture(t, 100)
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:identity' AND payload->>'userId'=?`, f.person)
	})
	passkey := id.NewShortId()
	require.NoError(t, (&webauthn.Store{Engine: f.servers[0].Store.Engine}).Create(asNode(), passkey, f.person, "A lost phone",
		&webauthn.RegisteredCredential{CredentialId: "credential-" + passkey, PublicKey: "a key"}, f.person))

	return f, func(way string) string {
		t.Helper()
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
		refresh := cookie(post(1, "/auth/email/"+way, proof, bound, http.StatusNoContent), refreshCookieName)
		return tokens(t, post(0, "/auth/refresh", "{}", refresh, http.StatusOK)).AccessToken
	}
}

// waysIn are the kinds of the person's ways in that the instance has written down, each
// way once.
func waysIn(t *testing.T, f *limitFixture) (kinds []string) {
	t.Helper()
	require.NoError(t, f.db.NewRaw(`SELECT payload->>'identityType' FROM "MemoryNodes" WHERE concept='v1:identity:identity' AND payload->>'userId'=?
		GROUP BY id, payload->>'identityType' ORDER BY 1`, f.person).Scan(context.Background(), &kinds))
	return kinds
}

// A SIGN-IN LETTER COUNTS LIKE A TOUCH, also one that ends in the browser's own
// session: the session names the person's address as what it was opened with. So whoever
// no longer has the passkey that the instance knows of adds a new one.
func TestSigningInByLetterAddsAnotherPasskeyForFiveMinutes(t *testing.T) {
	f, signIn := byLetter(t)
	for _, way := range []string{"complete", "redeem"} {
		access := signIn(way)
		for after, status := range map[time.Duration]int{time.Minute: http.StatusOK, 6 * time.Minute: http.StatusForbidden} {
			f.servers[1].Now = func() time.Time { return time.Now().Add(after) }
			rec, _ := drivePasskeyBegin(t, f.servers[1], access)
			require.Equal(t, status, rec.Code, "%s, %s after it: %s", way, after, rec.Body.String())
		}
	}
	// Two letters to one address are one way in, beside the passkey.
	require.Equal(t, []string{"magic_link", "passkey"}, waysIn(t, f))
}

// withoutWaysIn answers for the engine while no way in can be written.
type withoutWaysIn struct{ identity.EngineExecutor }

func (e withoutWaysIn) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(q, "mutation createIdentity(") {
		return nil, errAway
	}
	return e.EngineExecutor.Execute(ctx, q)
}

// A LETTER SIGNS IN THOUGH ITS WAY IN COULD NOT BE WRITTEN, because it has already proved
// who opened it. Their session names a way in that is not there, so it adds no passkey. The
// next letter writes the way in, and its session does.
func TestALetterSignsInThoughItsWayInCouldNotBeWritten(t *testing.T) {
	f, signIn := byLetter(t)
	verifier := f.servers[1].MLVerifier
	store := *verifier.Store

	verifier.Store = &identity.Store{Engine: withoutWaysIn{store.Engine}, DirectDB: store.DirectDB}
	access := signIn("complete")
	require.Equal(t, []string{"passkey"}, waysIn(t, f))
	rec, _ := drivePasskeyBegin(t, f.servers[1], access)
	answered(t, rec, http.StatusForbidden, codedShape, "fresh_sign_in_required", "")

	verifier.Store = &store
	access = signIn("complete")
	require.Equal(t, []string{"magic_link", "passkey"}, waysIn(t, f))
	rec, _ = drivePasskeyBegin(t, f.servers[1], access)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
