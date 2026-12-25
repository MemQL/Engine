package http

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/web"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// local_tool_db_test.go -- a tool on the person's own computer signs in as them: from
// the page that it opens in their browser to the session that it holds.
//
// The page, the ceremony and the token endpoint are those of two sign-in nodes over
// one database, as for an assistant (assistant_connect_db_test.go), and the passkey
// really signs. The test stands in for the page's script, which goes by what the page
// holds and by nothing else, and for the tool, which alone has the verifier.

// toolClient is a made-up tool. The settings name it, and list its callback.
var toolClient = identity.RegisteredClient{ClientId: "example-tool",
	RedirectURIs: []string{"http://127.0.0.1:7421/callback"}, Name: "Example tool"}

// toolState holds what a request may hold: the tool compares it with what comes back.
const toolState = `s=1&"é"\#+ 2`

// opened is the answer to a tool, or to whoever else names client, that opens the
// page in the person's browser.
func (e *exchanging) opened(client string) *httptest.ResponseRecorder {
	e.t.Helper()
	pages, page := http.NewServeMux(), httptest.NewRecorder()
	(&web.Server{Cfg: e.node.Cfg, Doors: e.node.Doors, Logger: e.node.Logger}).Mount(pages)
	pages.ServeHTTP(page, httptest.NewRequest(http.MethodGet, instancePage+"/authorize?"+url.Values{
		"client_id": {client}, "redirect_uri": toolClient.RedirectURIs, "response_type": {"code"}, "response_mode": {"form_post"},
		"state": {toolState}, "code_challenge": {passkeyLoginChallenge}, "code_challenge_method": {"S256"},
	}.Encode(), nil))
	return page
}

var pageData = regexp.MustCompile(`data-([a-z-]+)="([^"]*)"`)

// toolPage opens the page for the tool, and returns what its script asks for.
func (e *exchanging) toolPage() WebAuthnLoginBeginRequest {
	e.t.Helper()
	page := e.opened(toolClient.ClientId)
	require.Equal(e.t, http.StatusOK, page.Code, page.Body.String())
	held := map[string]string{}
	for _, attribute := range pageData.FindAllStringSubmatch(page.Body.String(), -1) {
		held[attribute[1]] = html.UnescapeString(attribute[2])
	}
	return WebAuthnLoginBeginRequest{
		ClientId: held["client-id"], RedirectURI: held["callback"], State: held["state"],
		CodeChallenge: held["code-challenge"], CodeChallengeMethod: held["code-challenge-method"],
	}
}

// handedOver is the form that the page's script makes of the node's answer: the code,
// the tool's state, and who answers where the node says so.
func (e *exchanging) handedOver(rec *httptest.ResponseRecorder) url.Values {
	e.t.Helper()
	require.Equal(e.t, http.StatusOK, rec.Code, rec.Body.String())
	to, back, _ := strings.Cut(decodeLoginFinish(e.t, rec).RedirectTo, "?")
	require.Equal(e.t, toolClient.RedirectURIs[0], to)
	form, err := url.ParseQuery(back)
	require.NoError(e.t, err)
	return form
}

// redeem posts a code as the tool does, with the verifier it is given.
func (e *exchanging) redeem(code, verifier string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.exchange(code, url.Values{"client_id": {toolClient.ClientId}, "redirect_uri": toolClient.RedirectURIs, "code_verifier": {verifier}})
}

// THE TOOL IS SIGNED IN, BY THE ONE THAT ASKED. The person touches their passkey on the
// page, and the code works for whoever has the verifier: the tool, and nobody who saw
// the code on its way. It gives an ordinary session of the person's, as the same touch
// for a web app does. The browser it happened in holds nothing. It is the same with
// assistants and without, but for the issuer, which is named where the metadata says so.
func TestAToolSignsInWithATouchInTheBrowser(t *testing.T) {
	for name, assistants := range map[string][]identity.RegisteredClient{"with assistants": {helperClient}, "without": nil} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			e.settings(func(cfg *identity.Config) {
				cfg.RegisteredClients = append([]identity.RegisteredClient{boardClient, toolClient}, assistants...)
			})
			require.Equal(t, assistants != nil, e.node.Cfg.AssistantsOn())

			e.ask = e.toolPage()
			require.Zero(t, codesOf(t, e.db, e.person), "opening the page makes nothing")
			touched := e.at(1).touch(e.begin())
			form := e.handedOver(touched)
			require.Empty(t, touched.Header().Values("Set-Cookie"), "the browser is not signed in")
			require.Empty(t, e.held(), "and no session waits for it")

			want := url.Values{"code": form["code"], "state": {toolState}}
			if assistants != nil {
				want.Set("iss", issuerOf(t, e.node))
			}
			require.Equal(t, want, form)
			require.NotEmpty(t, form.Get("code"))
			require.Equal(t, 1, codesOf(t, e.db, e.person))

			for _, verifier := range []string{"", strings.Repeat("v", 43), passkeyLoginChallenge} {
				e.denied(e.redeem(form.Get("code"), verifier), "invalid_grant")
				require.Equal(t, "pkce_failed", e.lastEvent().FailureReason)
			}
			require.Empty(t, e.held(), "without the tool's verifier the code gives nothing")

			e.givenToThePerson(e.at(1).redeem(form.Get("code"), passkeyLoginVerifier))
			sessions := e.held()
			require.Len(t, sessions, 1)
			row := sessions[0]
			require.Equal(t, []string{e.person, toolClient.ClientId, "bff_exchange", "", "", ""},
				[]string{row.UserId, row.ClientId, row.Source, row.Assistant, row.Account, row.Resource})
			require.NotEmpty(t, row.IdentityId, "the session names the passkey that was touched")
			require.True(t, row.RevokedAt.IsZero())

			e.denied(e.redeem(form.Get("code"), passkeyLoginVerifier), "invalid_grant")
			require.Len(t, e.held(), 1, "the code works once")
		})
	}
}

// WHOEVER CAME BY THE LINK OF AN INVITATION SIGNS A TOOL IN LIKE ANYBODY. What it gets is a
// session of theirs, held to what they may do until their address was shown (component/memql,
// address_not_shown.go), and it ends with everything else from before that: the session, and
// a code that waits for its tool.
func TestAToolIsSignedOutWhenTheAddressOfItsPersonIsShown(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	e.settings(func(cfg *identity.Config) {
		cfg.RegisteredClients = []identity.RegisteredClient{boardClient, toolClient}
	})
	cameInByALink(t, e.db, e.person)
	e.ask = e.toolPage()
	held := e.givenToThePerson(e.at(1).redeem(e.handedOver(e.connect()).Get("code"), passkeyLoginVerifier))
	ofTheTool := url.Values{"client_id": {toolClient.ClientId}}
	held = e.givenToThePerson(e.renew(held, ofTheTool))
	waits, begun := e.handedOver(e.connect()).Get("code"), e.begin()

	person := theirs(t, e.nodes[1], e.person)
	now, err := e.nodes[1].Store.AddressShown(asNode(), person, memqlengine.AddressShownBy{Address: person.PrimaryEmail, How: "letter"})
	require.NoError(t, err)
	require.False(t, now.AddressNotShown())

	e.denied(e.redeem(waits, passkeyLoginVerifier), "invalid_grant")
	e.denied(e.renew(held, ofTheTool), "invalid_grant")
	require.NotEqual(t, http.StatusOK, e.touch(begun).Code, "their passkey from before signs a tool in")
	e.nothingIsLeft(e.db, e.nodes[0])
}

// A client that registered itself is in the store and not in the settings. The callback
// of a tool, listed there, does not make it one: the person gets a page that says no.
func TestAStoredClientWithAToolsCallbackGetsNoPage(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	const stored = "registered-itself"
	e.settings(func(cfg *identity.Config) {
		cfg.RegisteredClients = []identity.RegisteredClient{boardClient, toolClient}
	})
	require.NoError(t, e.node.Store.CreateOAuthClient(asNode(), stored, toolClient.Name, toolClient.RedirectURIs,
		"authorization_code", "code", "none", e.clock.UTC().Format(time.RFC3339)))
	t.Cleanup(func() {
		_, _ = e.db.ExecContext(asNode(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:oauthClient' AND payload->>'clientId'=?`, stored)
	})
	require.NotNil(t, identity.ResolveClient(asNode(), e.node.Cfg, e.node.Store, stored), "the client is there for the other routes")

	page := e.opened(stored)
	require.Equal(t, http.StatusBadRequest, page.Code, page.Body.String())
	require.Contains(t, page.Body.String(), "This app is not allowed to connect here.")
}
