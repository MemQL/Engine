package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// helperClient is a made-up assistant, as an instance's settings name it, and
// helperDoor the address it works at. helperVerifier is the secret it keeps while
// a person approves it, and shows with its code.
const (
	helperClient = `{"clientId":"https://assistant.example/client.json",` +
		`"redirectURIs":["https://assistant.example/callback"],"name":"Helper","assistant":"helper"}`
	helperDoor     = "https://api.test/mcp"
	helperVerifier = "a-made-up-verifier-of-the-helper-assistant-43"
)

// helperChallenge is what it shows of that secret until then.
var helperChallenge = func() string {
	sum := sha256.Sum256([]byte(helperVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}()

// toolAsks is the address, on a sign-in node, at which a tool on the person's own
// computer opens the page. client is what it calls itself.
func toolAsks(client string) string {
	return "/authorize?" + url.Values{
		"client_id":             {client},
		"redirect_uri":          {nodesRedirectURI},
		"response_type":         {"code"},
		"response_mode":         {"form_post"},
		"state":                 {"s1"},
		"code_challenge":        {strings.Repeat("c", 43)},
		"code_challenge_method": {"S256"},
	}.Encode()
}

// declareFrontDoors declares which front doors the accounts of an instance have,
// as an app outside the engine does. The engine has no concept of its own for
// them: it asks accountFrontDoorsOpen, and without one no front door is live.
//
// A node that starts after this knows the query. What is returned writes the row
// of one live front door. It has to be there before anybody asks for its host: a
// node reads the live doors at most once a minute.
func declareFrontDoors(t *testing.T) (open func(ctx context.Context, node *App, reservedName, account string)) {
	t.Helper()
	const domain = "standinfrontdoors"
	memqldsl.RegisterTree(domain, fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
		"concepts.memql": {Data: []byte(`@rowAuthz(clusterOwner)
concept frontDoor {
  reservedName  string
  accountId     string
  status        string
}
`)},
		"shapes.memql": {Data: []byte(`use standinfrontdoors.concepts.{ frontDoor }

@row
shape frontDoor frontDoorFull {
  row.id
  reservedName
  accountId
  status
}
`)},
		"queries.memql": {Data: []byte(`use standinfrontdoors.concepts.{ frontDoor }
use standinfrontdoors.shapes.{ frontDoorFull }

query frontDoor accountFrontDoorsOpen {
  filter  row => row.status != "removed"
  shape   frontDoorFull
}
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })
	return func(ctx context.Context, node *App, reservedName, account string) {
		t.Helper()
		writer, err := memql.ContextAsInstance(ctx, "system:app:"+domain)
		require.NoError(t, err)
		row, err := json.Marshal(map[string]string{"reservedName": reservedName, "accountId": account, "status": "live"})
		require.NoError(t, err)
		_, err = node.engine.Execute(auth.ContextWithInternalOrigin(writer),
			`insert("v1:`+domain+`:frontDoor", id="d1", payload=`+string(row)+`)`)
		require.NoError(t, err)
	}
}

// THE SIGN-IN NODE SERVES THE CONNECT PAGE FOR AN ASSISTANT ITS SETTINGS NAME.
//
// The node is built and run as its program runs it, on a brand-new database,
// and asked through its HTTP server as the proxy in front of it asks. The page
// comes with its own headers, not the ones the node gives every other answer,
// and with its scripts and styles. The page for the live front door of an
// account is drawn on that door's host, and so is the page of a person's
// connections, which it names. A host that is no live front door of this
// instance gets nothing, and a client that registered itself gets no page.
//
// The same holds for a tool on the person's own computer. Its page is on the host of
// the issuer alone, and may send a form to the tool.
func TestTheSignInNodeServesTheConnectPage(t *testing.T) {
	keepProcessState(t)
	openFrontDoor := declareFrontDoors(t)
	dsn := dbtest.EmptyDatabase(t, "the connect page of a started sign-in node")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":                "memql",
		"MEMQL_DATABASE_DSN":                dsn,
		"MEMQL_DEPLOY_PROVIDER":             "docker-local",
		"MEMQL_IDENTITY_ENABLED":            "true",
		"MEMQL_IDENTITY_BASE_URL":           nodesIdentityOrigin,
		"MEMQL_IDENTITY_SIGNING_KEY_B64":    base64.StdEncoding.EncodeToString(seed),
		"MEMQL_IDENTITY_BRAND_NAME":         "Example Organization",
		"MEMQL_IDENTITY_BOOTSTRAP_DOMAIN":   "test",
		"MEMQL_ASSISTANT_DOOR_URL":          helperDoor,
		"MEMQL_ASSISTANT_CLIENTS":           "[" + helperClient + "]",
		"MEMQL_IDENTITY_REGISTERED_CLIENTS": `[{"clientId":"example-tool","redirectURIs":["` + nodesRedirectURI + `"],"name":"Example tool"}]`,
	} {
		t.Setenv(name, value)
	}
	address := loopbackAddress(t)
	nodeEnv(t, "identity", address)
	signIn := startNode(t, ctx, "sign-in", buildSignInNode)
	openFrontDoor(ctx, signIn, "memql.acme.test", "v1:accounts:account:a2")

	// An answer that sends the person on is an answer to look at, not to follow.
	httpClient := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	get := func(host, path string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+path, nil)
		require.NoError(t, err)
		asBehindTheProxy(req)
		req.Host = host
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp, string(body)
	}
	authorize := "/authorize?" + url.Values{
		"client_id":             {"https://assistant.example/client.json"},
		"redirect_uri":          {"https://assistant.example/callback"},
		"response_type":         {"code"},
		"state":                 {"s1"},
		"code_challenge":        {strings.Repeat("c", 43)},
		"code_challenge_method": {"S256"},
		"resource":              {helperDoor},
	}.Encode()

	resp, page := get("identity.test", authorize)
	require.Equal(t, http.StatusOK, resp.StatusCode, page)
	require.Contains(t, page, "<bdi>Helper</bdi> wants to connect to <bdi>Example Organization</bdi> and act as you.")
	require.Contains(t, page, "You can end this at any time at identity.test/connections.")
	hasItsOwnHeaders := func(resp *http.Response, forms string) {
		t.Helper()
		require.Equal(t, []string{"no-referrer"}, resp.Header.Values("Referrer-Policy"))
		require.Equal(t, []string{"no-store"}, resp.Header.Values("Cache-Control"))
		require.Equal(t, []string{"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
			"frame-ancestors 'none'; base-uri 'none'; form-action " + forms}, resp.Header.Values("Content-Security-Policy"))
	}
	hasItsOwnHeaders(resp, "'none'")
	require.NotContains(t, page, "Sign in by email", "this node sends no letters")
	resp, _ = get("identity.test", "/authorize/letter")
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	resp, toolPage := get("identity.test", toolAsks("example-tool"))
	require.Equal(t, http.StatusOK, resp.StatusCode, toolPage)
	require.Contains(t, toolPage, "<h1>Example Organization</h1>")
	require.Contains(t, toolPage, "<bdi>Example tool</bdi> on this computer wants to sign in as you.")
	hasItsOwnHeaders(resp, "http://127.0.0.1:7421")
	resp, body := get("id.memql.acme.test", toolAsks("example-tool"))
	require.Equal(t, http.StatusFound, resp.StatusCode, body)
	require.Equal(t, nodesIdentityOrigin+toolAsks("example-tool"), resp.Header.Get("Location"))

	for _, host := range []string{"identity.test", "id.memql.acme.test"} {
		resp, connections := get(host, "/connections")
		require.Equal(t, http.StatusOK, resp.StatusCode, host)
		hasItsOwnHeaders(resp, "'none'")
		require.Contains(t, connections, "Agent providers that can act as you here.")
		resp, passkeys := get(host, "/passkeys")
		require.Equal(t, http.StatusOK, resp.StatusCode, host)
		hasItsOwnHeaders(resp, "'none'")
		require.Contains(t, passkeys, "Passkeys that let you in here.")
		for file, on := range map[string]string{
			"connect.js": page, "tool.js": toolPage, "connections.js": connections, "passkeys.js": passkeys, "pages.css": page + connections, "page.js": "",
		} {
			resp, _ := get(host, "/assistant/static/"+file)
			require.Equal(t, http.StatusOK, resp.StatusCode, file)
			if on != "" {
				require.Contains(t, on, `"/assistant/static/`+file+`"`)
			}
		}
	}

	resp, recovers := get("identity.test", "/recover")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	hasItsOwnHeaders(resp, "'none'")
	require.Contains(t, recovers, "Come back in with your recovery key.")
	require.Contains(t, recovers, `"/assistant/static/recover.js"`)
	resp, _ = get("identity.test", "/assistant/static/recover.js")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp, _ = get("id.memql.acme.test", "/recover")
	require.Equal(t, http.StatusNotFound, resp.StatusCode, "the passkey that it adds belongs to the issuer's host")

	forFrontDoor := strings.Replace(authorize, url.QueryEscape(helperDoor), url.QueryEscape("https://api.memql.acme.test/mcp"), 1)
	resp, page = get("id.memql.acme.test", forFrontDoor)
	require.Equal(t, http.StatusOK, resp.StatusCode, page)
	require.Contains(t, page, "<bdi>Helper</bdi> wants to connect to <bdi>Example Organization</bdi> and act as you.")
	require.Contains(t, page, "You can end this at any time at id.memql.acme.test/connections.")
	resp, page = get("identity.test", forFrontDoor)
	require.Equal(t, http.StatusFound, resp.StatusCode, page)
	require.Equal(t, "https://id.memql.acme.test"+forFrontDoor, resp.Header.Get("Location"))
	resp, page = get("id.memql.acme.test", strings.Replace(forFrontDoor, "response_type=code", "response_type=token", 1))
	require.Equal(t, http.StatusFound, resp.StatusCode, page)
	back, err := resp.Location()
	require.NoError(t, err)
	require.Equal(t, "assistant.example", back.Host)
	require.Equal(t, issuerOf(t, address), back.Query().Get("iss"), "a front door's host is not who answered")
	for _, path := range []string{authorize, "/connections"} {
		resp, _ = get("id.memql.ghost.test", path)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, "a host that is no live front door")
	}

	// It has the assistant's name and the callback of either, and the node knows it for
	// every other sign-in.
	system, store := identity.ContextWithSystemActor(ctx), &identity.Store{Engine: signIn.engine}
	callbacks := []string{"https://assistant.example/callback", nodesRedirectURI}
	require.NoError(t, store.CreateOAuthClient(system, "registered-itself", "Helper", callbacks,
		"authorization_code", "code", "none", time.Now().UTC().Format(time.RFC3339)))
	for _, callback := range callbacks {
		require.True(t, identity.ClientAllowsRedirectURI(system, identity.Config{}, store, "registered-itself", callback))
	}
	for _, asks := range []string{
		strings.Replace(authorize, url.QueryEscape("https://assistant.example/client.json"), "registered-itself", 1),
		toolAsks("registered-itself"),
	} {
		resp, page = get("identity.test", asks)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, page)
		require.Contains(t, page, "This app is not allowed to connect here.")
	}
}

// A SIGN-IN NODE THAT SENDS LETTERS OFFERS ONE ON THE CONNECT PAGE, takes the request for it,
// and serves the page that it opens. The origin of the page is not the one of the shell, which
// its settings name.
func TestTheConnectPageOffersALetterWhereTheNodeSendsThem(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":                   "memql",
		"MEMQL_DATABASE_DSN":                   dbtest.EmptyDatabase(t, "the letters of a started sign-in node"),
		"MEMQL_DEPLOY_PROVIDER":                "",
		"MEMQL_IDENTITY_ENABLED":               "true",
		"MEMQL_IDENTITY_BASE_URL":              nodesIdentityOrigin,
		"MEMQL_IDENTITY_SIGNING_KEY_B64":       base64.StdEncoding.EncodeToString(seed),
		"MEMQL_IDENTITY_BOOTSTRAP_DOMAIN":      "test",
		"MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS":  nodesShellOrigin,
		"MEMQL_IDENTITY_MX_VALIDATION_ENABLED": "false", // it would ask the internet
		"MEMQL_ASSISTANT_DOOR_URL":             helperDoor,
		"MEMQL_ASSISTANT_CLIENTS":              "[" + helperClient + "]",
	} {
		t.Setenv(name, value)
	}
	signInSender(t, "signInMailer")
	address := loopbackAddress(t)
	nodeEnv(t, "identity", address)
	startNode(t, ctx, "sign-in", buildSignInNode)

	world := outside{"identity.test": address}
	asked := asksToConnect(nodesIdentityOrigin+"/authorize", "https://assistant.example/client.json", "https://assistant.example/callback", helperDoor)
	page := world.get(t, asked)
	require.Equal(t, http.StatusOK, page.status, string(page.body))
	require.Contains(t, string(page.body), "Sign in by email</button>")
	require.Equal(t, http.StatusOK, world.get(t, nodesIdentityOrigin+"/authorize/letter").status)

	about, err := url.Parse(asked)
	require.NoError(t, err)
	q := about.Query()
	letter, err := json.Marshal(identityhttp.ConnectLetterRequest{Email: "nobody@example.test", ClientId: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"),
		State: q.Get("state"), CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: q.Get("code_challenge_method"), Resource: q.Get("resource")})
	require.NoError(t, err)
	for origin, status := range map[string]int{nodesIdentityOrigin: http.StatusOK, nodesShellOrigin: http.StatusForbidden} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+address+"/authorize/letter/request", strings.NewReader(string(letter)))
		require.NoError(t, err)
		asBehindTheProxy(req)
		req.Host = "identity.test"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		answer, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		body, _ := io.ReadAll(answer.Body)
		require.NoError(t, answer.Body.Close())
		require.Equal(t, status, answer.StatusCode, string(body))
	}
}

// issuerOf is what a sign-in node that accepts assistants calls itself. A client
// reads it in the node's metadata before it sends anybody, and reads too that every
// answer will name it.
func issuerOf(t *testing.T, signInHTTP string) string {
	t.Helper()
	issuer, named := namesItself(t, signInHTTP)
	require.True(t, named, "the metadata does not say that an answer names its issuer")
	return issuer
}

// namesItself is what a sign-in node's own metadata calls it, and whether the
// metadata says that every answer to a callback names it.
func namesItself(t *testing.T, signInHTTP string) (issuer string, named bool) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+signInHTTP+"/.well-known/oauth-authorization-server", nil)
	require.NoError(t, err)
	asBehindTheProxy(req)
	status, body := sendToNode(t, req)
	require.Equal(t, http.StatusOK, status, string(body))
	var says struct {
		Issuer string `json:"issuer"`
		Named  bool   `json:"authorization_response_iss_parameter_supported"`
	}
	require.NoError(t, json.Unmarshal(body, &says))
	require.NotEmpty(t, says.Issuer)
	return says.Issuer, says.Named
}

// connectHelper has a person in one account approve the assistant, and returns
// the code that its callback gets.
func connectHelper(t *testing.T, signInHTTP string, passkey *nodesPasskey, handle string) (code string) {
	t.Helper()
	status, body := touchForHelper(t, signInHTTP, passkey, handle)
	require.Equal(t, http.StatusOK, status, string(body))
	var finished identityhttp.WebAuthnLoginFinishResponse
	require.NoError(t, json.Unmarshal(body, &finished))
	back, err := url.Parse(finished.RedirectTo)
	require.NoError(t, err)
	require.Equal(t, "assistant.example", back.Host, string(body))
	require.Equal(t, "s1", back.Query().Get("state"))
	require.Equal(t, issuerOf(t, signInHTTP), back.Query().Get("iss"))
	return back.Query().Get("code")
}

// touchForHelper has a person touch their passkey for the assistant, as on the
// connect page, and returns the node's answer.
func touchForHelper(t *testing.T, signInHTTP string, passkey *nodesPasskey, handle string) (status int, body []byte) {
	t.Helper()
	return touchFor(t, signInHTTP, passkey, handle, identityhttp.WebAuthnLoginBeginRequest{
		ClientId: "https://assistant.example/client.json", RedirectURI: "https://assistant.example/callback", State: "s1",
		CodeChallenge: helperChallenge, CodeChallengeMethod: "S256", Resource: helperDoor,
	})
}

// touchFor has a person touch their passkey for what a page of the sign-in node
// asks, with the requests the page sends, and returns the node's answer.
func touchFor(t *testing.T, signInHTTP string, passkey *nodesPasskey, handle string, ask identityhttp.WebAuthnLoginBeginRequest) (status int, body []byte) {
	t.Helper()
	status, body = postToNode(t, signInHTTP, "/auth/webauthn/login/begin", "", ask)
	require.Equal(t, http.StatusOK, status, string(body))
	var begun identityhttp.WebAuthnLoginBeginResponse
	require.NoError(t, json.Unmarshal(body, &begun))
	return postToNode(t, signInHTTP, "/auth/webauthn/login/finish", "", identityhttp.WebAuthnLoginFinishRequest{
		ChallengeId: begun.ChallengeId,
		Credential:  passkey.assert(t, begun.RequestOptions.Response.Challenge.String(), handle),
	})
}

// helperExchanges and helperRefreshes are what the assistant sends to the token
// endpoint, with the code its callback got and later with its refresh token.
func helperExchanges(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {helperVerifier},
		"client_id": {"https://assistant.example/client.json"}, "redirect_uri": {"https://assistant.example/callback"}, "resource": {helperDoor}}
}

func helperRefreshes(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {"https://assistant.example/client.json"}}
}

// answerToHelper is the token endpoint's answer to the assistant. No cache keeps
// it, and it leaves no cookie, whatever it is.
func answerToHelper(t *testing.T, ctx context.Context, signInHTTP string, form url.Values) (status int, body []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+signInHTTP+"/oauth/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	asBehindTheProxy(req)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, []string{"no-store"}, resp.Header.Values("Cache-Control"))
	require.Empty(t, resp.Header.Values("Set-Cookie"))
	return resp.StatusCode, body
}

// tokensForHelper is that answer when it has to be tokens.
func tokensForHelper(t *testing.T, ctx context.Context, signInHTTP string, form url.Values) (tokens signedInTokens) {
	t.Helper()
	status, body := answerToHelper(t, ctx, signInHTTP, form)
	require.Equal(t, http.StatusOK, status, string(body))
	require.NoError(t, json.Unmarshal(body, &tokens))
	require.Equal(t, "Bearer", tokens.TokenType)
	return tokens
}
