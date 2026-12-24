package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// assistant_flow_fixture_db_test.go -- what the tests of an assistant's whole way
// stand on (assistant_flow_db_test.go, assistant_sweep_db_test.go): an instance as the
// world sees it, an app that answers at its door, a person with a browser and a
// passkey, and the made-up assistant they connect.

// outside is what the world sees of an instance: its public hosts, each with the
// address of the node behind it. As the proxy in front of a deployment does, it
// ends the TLS of a request and passes it on as it came.
type outside map[string]string

func (o outside) RoundTrip(r *http.Request) (*http.Response, error) {
	node := o[r.URL.Host]
	if node == "" || r.URL.Scheme != "https" {
		return nil, fmt.Errorf("nobody answers at %s://%s", r.URL.Scheme, r.URL.Host)
	}
	inside := r.Clone(r.Context())
	inside.URL.Scheme, inside.URL.Host, inside.Host = "http", node, r.URL.Host
	inside.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultTransport.RoundTrip(inside)
	if err == nil {
		resp.Request = r
	}
	return resp, err
}

// answered is an answer, read to its end. at is the address that gave it, which
// is another than the one asked when that sent the browser on.
type answered struct {
	at     *url.URL
	status int
	header http.Header
	body   []byte
}

// read is the answer's body as JSON, when the answer is a 200.
func read[T any](t *testing.T, a answered) (v T) {
	t.Helper()
	require.Equal(t, http.StatusOK, a.status, "%s: %s", a.at, a.body)
	require.NoError(t, json.Unmarshal(a.body, &v), "%s", a.at)
	return v
}

// send asks one address. On an assistant's whole way nobody is left a cookie.
func (o outside) send(t *testing.T, method, address, contentType, authorization, body string) answered {
	t.Helper()
	req, err := http.NewRequest(method, address, strings.NewReader(body))
	require.NoError(t, err)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := (&http.Client{Transport: o, Timeout: 30 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Empty(t, resp.Header.Values("Set-Cookie"), address)
	return answered{resp.Request.URL, resp.StatusCode, resp.Header, bytes.TrimSpace(answer)}
}

func (o outside) get(t *testing.T, address string) answered {
	t.Helper()
	return o.send(t, http.MethodGet, address, "", "", "")
}

func (o outside) post(t *testing.T, address, authorization string, body any) answered {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	return o.send(t, http.MethodPost, address, "application/json", authorization, string(raw))
}

// noticeboard is an app outside the engine that keeps notices for people. It
// answers at the door, which runs one operation, noticesForMe, and beside it has
// a page for a person who is signed in.
const noticeboard = "noticeboard"

// asksNoticeboard is what the app takes from an assistant: the operations it asks
// for. The app hands each on as it comes, so what does not run is not refused by
// the app. saysNoticeboard is what it answers: whom it was told it answers, the
// rows of what ran, and what did not run with the reason.
type asksNoticeboard struct{ Operations []string }

type saysNoticeboard struct {
	Who     Assistant
	Ran     map[string][]map[string]any
	Refused map[string]string
}

// serveNoticeboard adds the app to the nodes that start after it. What is
// returned pins a notice for somebody.
func serveNoticeboard(t *testing.T) (pin func(ctx context.Context, node *App, forUserID, text string)) {
	t.Helper()
	memqldsl.RegisterTree(noticeboard, fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
		"concepts.memql": {Data: []byte(`/// A notice for one person.
@rowAuthz(owner="forUserId")
concept notice {
  forUserId  string
  text       string
}
`)},
		"shapes.memql": {Data: []byte(`use noticeboard.concepts.{ notice }

@row
shape notice noticeText {
  text
}
`)},
		"queries.memql": {Data: []byte(`use noticeboard.concepts.{ notice }
use noticeboard.shapes.{ noticeText }

/// The notices for whoever asks.
@actor
query notice noticesForMe {
  filter  row => row.forUserId == actor.userId
  sort    "text", "asc"
  shape   noticeText
}
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree(noticeboard) })

	RegisterWiring(noticeboard, func(w *Wiring) error {
		path, _ := w.DoorPath()
		calls, err := w.CallerQuery("noticesForMe")
		if err != nil {
			return err
		}
		err = w.Handle(Route{Pattern: "GET /noticeboard", Surface: SignedIn, Handler: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(rw, "the notices")
		})})
		if err != nil {
			return err
		}
		return w.Handle(Route{Pattern: "POST " + path, Surface: AssistantDoor, Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			var asked asksNoticeboard
			if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
				http.Error(rw, err.Error(), http.StatusBadRequest)
				return
			}
			who, _ := AssistantFrom(r.Context())
			says := saysNoticeboard{Who: who, Ran: map[string][]map[string]any{}, Refused: map[string]string{}}
			for _, operation := range asked.Operations {
				if answer, err := calls.Run(r, operation, nil, ""); err != nil {
					says.Refused[operation] = err.Error()
				} else {
					says.Ran[operation] = answer.Rows
				}
			}
			_ = json.NewEncoder(rw).Encode(says)
		})})
	})
	t.Cleanup(func() { unregisterWiring(noticeboard) })

	return func(ctx context.Context, node *App, forUserID, text string) {
		t.Helper()
		writer, err := memql.ContextAsInstance(ctx, "system:app:"+noticeboard)
		require.NoError(t, err)
		row, err := json.Marshal(map[string]string{"forUserId": "v1:identity:user:" + forUserID, "text": text})
		require.NoError(t, err)
		_, err = node.engine.Execute(auth.ContextWithInternalOrigin(writer), `insert("v1:noticeboard:notice", payload=`+string(row)+`)`)
		require.NoError(t, err)
	}
}

// person is somebody with a browser, and a passkey for each origin they touch one
// at.
type person struct {
	outside
	handle   string
	passkeys map[string]*nodesPasskey
}

// touches has them touch their passkey on a page of the sign-in node. ask is what
// the page's script asks the node's options for.
func (p *person) touches(t *testing.T, page *url.URL, ask any) answered {
	t.Helper()
	origin := page.Scheme + "://" + page.Host
	passkey := p.passkeys[origin]
	require.NotNil(t, passkey, "the person has no passkey for %s", origin)
	begun := read[identityhttp.WebAuthnLoginBeginResponse](t, p.post(t, origin+"/auth/webauthn/login/begin", "", ask))
	return p.post(t, origin+"/auth/webauthn/login/finish", "", identityhttp.WebAuthnLoginFinishRequest{
		ChallengeId: begun.ChallengeId,
		Credential:  passkey.assert(t, begun.RequestOptions.Response.Challenge.String(), p.handle),
	})
}

// addPasskey has them add a passkey at another sign-in host of the instance, with
// their own session.
func (p *person) addPasskey(t *testing.T, origin, session string) {
	t.Helper()
	begun := read[identityhttp.WebAuthnRegisterBeginResponse](t, p.post(t, origin+"/auth/webauthn/register/begin", "Bearer "+session, struct{}{}))
	passkey := newPasskeyAt(t, begun.RelyingPartyId, origin)
	read[identityhttp.WebAuthnRegisterFinishResponse](t, p.post(t, origin+"/auth/webauthn/register/finish", "Bearer "+session, identityhttp.WebAuthnRegisterFinishRequest{
		ChallengeId: begun.ChallengeId,
		Credential:  passkey.create(t, begun.CreationOptions.Response.Challenge.String()),
	}))
	p.passkeys[origin] = passkey
}

// connections opens the page of a sign-in host on which they see what their
// assistants hold, and touches the passkey there.
func (p *person) connections(t *testing.T, origin string) identityhttp.WebAuthnLoginFinishResponse {
	t.Helper()
	page := p.get(t, origin+"/connections")
	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	require.Contains(t, string(page.body), "Show my connections with your passkey")
	return read[identityhttp.WebAuthnLoginFinishResponse](t, p.touches(t, page.at, map[string]string{"purpose": "connections"}))
}

// helper is the made-up assistant at one door, and what it holds there.
type helper struct {
	outside
	door          string
	pointer       string // what the door answers with while it does not let it in
	tokenEndpoint string
	signedInTokens
}

// helperState is what it wants back with its code. It has the characters that an
// address, a page and a body each write in another way.
const helperState = `s1/+&=%20"<é>'`

// connectPageData are the attributes of the connect page that its script reads.
var connectPageData = regexp.MustCompile(`\sdata-([a-z-]+)="([^"]*)"`)

// asksToConnect is the address an assistant sends the person's browser to.
func asksToConnect(authorizationEndpoint, clientID, callback, door string) string {
	return authorizationEndpoint + "?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {callback},
		"state":                 {helperState},
		"code_challenge":        {helperChallenge},
		"code_challenge_method": {"S256"},
		"resource":              {door},
	}.Encode()
}

// findsTheWayIn is what an assistant learns with the address of a door alone: how
// the door refuses it, and who gives out what opens it.
func (o outside) findsTheWayIn(t *testing.T, door string) (pointer string, server identity.OAuthServerMetadata) {
	t.Helper()
	// 1. The door refuses it, and says where to read how to get in.
	refused := o.post(t, door, "", asksNoticeboard{})
	require.Equal(t, http.StatusUnauthorized, refused.status, "%s", refused.body)
	pointers := refused.header.Values("WWW-Authenticate")
	require.Len(t, pointers, 1)
	where := regexp.MustCompile(`^Bearer resource_metadata="([^"]+)"$`).FindStringSubmatch(pointers[0])
	require.NotNil(t, where, pointers[0])

	// 2. The document there is about this very address, and names who issues.
	document := read[protectedResource](t, o.get(t, where[1]))
	require.Equal(t, door, document.Resource)
	require.Equal(t, []string{nodesIdentityOrigin}, document.AuthorizationServers)
	require.Equal(t, []string{"header"}, document.BearerMethodsSupported)

	// 3. The issuer calls itself by the name the document gave it, which a client
	// has to hold it to (RFC 8414, section 3.3), says that each answer to a callback
	// will have that name in it (RFC 9207), and takes an address for a client's id.
	issuer := document.AuthorizationServers[0]
	server = read[identity.OAuthServerMetadata](t, o.get(t, issuer+"/.well-known/oauth-authorization-server"))
	require.Equal(t, issuer, server.Issuer)
	require.True(t, server.AuthorizationResponseIssParameterSupported)
	require.True(t, server.ClientIDMetadataDocumentSupported)
	require.Equal(t, []string{"S256"}, server.CodeChallengeMethodsSupported)
	require.Equal(t, []string{"none"}, server.TokenEndpointAuthMethodsSupported)
	require.Equal(t, []string{"code"}, server.ResponseTypesSupported)
	require.Subset(t, server.GrantTypesSupported, []string{"authorization_code", "refresh_token"})
	return pointers[0], server
}

// connects is the assistant's way in at a door, with the person's yes on the way.
func (p *person) connects(t *testing.T, door string) *helper {
	t.Helper()
	pointer, server := p.findsTheWayIn(t, door)
	h := &helper{outside: p.outside, door: door, pointer: pointer, tokenEndpoint: server.TokenEndpoint}

	// 4. The person's browser opens the page. For the front door of an account it
	// is sent on to that door's own sign-in host.
	page := p.get(t, asksToConnect(server.AuthorizationEndpoint, "https://assistant.example/client.json", "https://assistant.example/callback", door))
	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	require.Contains(t, string(page.body), "<bdi>Helper</bdi> wants to connect to <bdi>Example Organization</bdi> and act as you.")
	asked := map[string]string{}
	for _, found := range connectPageData.FindAllStringSubmatch(string(page.body), -1) {
		asked[found[1]] = html.UnescapeString(found[2])
	}

	// 5. They touch their passkey, and the page sends the browser back with a code.
	finished := read[identityhttp.WebAuthnLoginFinishResponse](t, p.touches(t, page.at, identityhttp.WebAuthnLoginBeginRequest{
		ClientId: asked["client-id"], RedirectURI: asked["callback"], State: asked["state"],
		CodeChallenge: asked["code-challenge"], CodeChallengeMethod: asked["code-challenge-method"], Resource: asked["resource"],
	}))
	back, err := url.Parse(finished.RedirectTo)
	require.NoError(t, err)
	sent := back.Query()
	require.Equal(t, "https://assistant.example/callback", strings.TrimSuffix(finished.RedirectTo, "?"+back.RawQuery))
	require.Equal(t, []string{"code", "iss", "state"}, slices.Sorted(maps.Keys(sent)))
	require.Equal(t, helperState, sent.Get("state"))
	require.Equal(t, server.Issuer, sent.Get("iss"))
	require.NotEmpty(t, sent.Get("code"))

	// 6. The code is good for tokens, and no cookie comes with them (send).
	h.gets(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {sent.Get("code")}, "code_verifier": {helperVerifier}, "resource": {door},
		"client_id": {"https://assistant.example/client.json"}, "redirect_uri": {"https://assistant.example/callback"},
	})
	return h
}

// asksForTokens is the token endpoint's answer to the assistant.
func (h *helper) asksForTokens(t *testing.T, form url.Values) answered {
	t.Helper()
	answer := h.send(t, http.MethodPost, h.tokenEndpoint, "application/x-www-form-urlencoded", "", form.Encode())
	require.Equal(t, []string{"no-store"}, answer.header.Values("Cache-Control"))
	return answer
}

// gets asks for tokens and keeps them.
func (h *helper) gets(t *testing.T, form url.Values) {
	t.Helper()
	before := h.signedInTokens
	h.signedInTokens = read[signedInTokens](t, h.asksForTokens(t, form))
	require.Equal(t, "Bearer", h.TokenType)
	for _, token := range []string{h.AccessToken, h.RefreshToken} {
		require.NotEmpty(t, token)
	}
	require.NotEqual(t, before.AccessToken, h.AccessToken)
	require.NotEqual(t, before.RefreshToken, h.RefreshToken)
}

// refreshing is what it asks with once its access token is no longer good. It
// names the door each time, as when it exchanged its code (RFC 8707).
func (h *helper) refreshing() url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {h.RefreshToken}, "resource": {h.door},
		"client_id": {"https://assistant.example/client.json"}}
}

// calls has the assistant ask for its person's notices at a door, with the access
// token it holds.
func (h *helper) calls(t *testing.T, door string) answered {
	t.Helper()
	return h.post(t, door, "Bearer "+h.AccessToken, asksNoticeboard{Operations: []string{"noticesForMe"}})
}

// requireLetIn is what the app says when the assistant is let in at its door.
func (h *helper) requireLetIn(t *testing.T) saysNoticeboard {
	t.Helper()
	says := read[saysNoticeboard](t, h.calls(t, h.door))
	require.Empty(t, says.Refused)
	require.Equal(t, h.door, says.Who.Door)
	return says
}

// requireShutOut is that a door refuses it and points it to where it reads how to
// get in.
func (h *helper) requireShutOut(t *testing.T, door, pointer string) {
	t.Helper()
	refused := h.calls(t, door)
	require.Equal(t, http.StatusUnauthorized, refused.status, "%s", refused.body)
	require.Equal(t, []string{pointer}, refused.header.Values("WWW-Authenticate"))
}

// signInRows is how many rows an instance has of each kind that sign-ins are made
// of, wherever it keeps them, with what a person reads of their own sign-ins. The
// audit trail is left out.
func signInRows(t *testing.T, ctx context.Context, instance *freshInstance) map[string]int {
	t.Helper()
	db, rows := instance.signIn.BunDB(), map[string]int{}
	var concepts, tables []string
	require.NoError(t, db.NewRaw(`SELECT concept FROM "MemoryNodes" WHERE concept LIKE 'v1:identity:%' AND concept <> 'v1:identity:auditEvent'`).Scan(ctx, &concepts))
	for _, concept := range concepts {
		rows[concept]++
	}
	require.NoError(t, db.NewRaw(`SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE 'identity%'`).Scan(ctx, &tables))
	for _, table := range tables {
		var n int
		require.NoError(t, db.NewRaw(`SELECT count(*) FROM ?`, bun.Ident(table)).Scan(ctx, &n))
		rows[table] = n
	}
	return rows
}
