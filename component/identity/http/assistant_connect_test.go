package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/oidc"
	"github.com/MemQL/Engine/component/identity/web"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// assistant_connect_test.go -- a person connects an assistant with their
// passkey: what the connect page's requests answer, what they keep, and to whom
// they give nothing.
//
// The routes are driven as a browser drives them, through Mount and on the host
// of the page, and the passkey really signs. The graph is a stand-in that keeps
// what a connection writes. Two replicas over one database are in
// assistant_connect_db_test.go.

const (
	instancePage  = "https://identity.example.test" // where the instance's people sign in
	instanceShell = "https://os.example.test"       // the instance's shell, which is no connect page
	instanceDoor  = "https://api.example.test/mcp"  // the door an assistant works at
	// The same of the live front door that the account a2 has.
	accountPage  = "https://id.memql.acme.test"
	accountShell = "https://app.memql.acme.test"
	accountDoor  = "https://api.memql.acme.test/mcp"
)

var (
	// helperClient is a made-up assistant, and boardClient an ordinary client
	// of the same instance.
	helperClient = identity.RegisteredClient{ClientId: "https://assistant.example/client.json",
		RedirectURIs: []string{"https://assistant.example/callback"}, Name: "Helper", Assistant: "helper"}
	boardClient = identity.RegisteredClient{ClientId: "board",
		RedirectURIs: []string{"https://board.example.test/callback"}}

	acme = identity.AccountChoice{ID: "a1", Name: "Acme"}
	bolt = identity.AccountChoice{ID: "a2", Name: "Bolt"}
)

// accountFrontDoor stands one live front door in, memql.acme.test of a2.
type accountFrontDoor struct{}

func (accountFrontDoor) Execute(context.Context, string) (*memqlengine.ExecuteResult, error) {
	return memqlengine.NewResultWithOutput([]any{
		map[string]any{"reservedName": "memql.acme.test", "status": "live", "accountId": "v1:accounts:account:a2"},
	}), nil
}

// connectRows is the graph behind a connection: the person and their passkey,
// every statement that wrote something, and the codes and tickets among them,
// which it reads back.
type connectRows struct {
	passkeyStubEngine
	failing string // a statement that names this fails
}

func (e *connectRows) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if e.failing != "" && strings.Contains(query, e.failing) {
		return nil, errors.New("stub engine: the statement failed")
	}
	for _, read := range []struct {
		query, by, id string
		written       []string
	}{
		{"query connectTicketByHash(", "ticketHash", "ticketId", []string{"createConnectTicket"}},
		{"query connectTicketById(", "ticketId", "ticketId", []string{"createConnectTicket"}},
		{"query authCodeByCodeHash(", "codeHash", "codeId", []string{"createAssistantAuthCode", "createAuthCode"}},
	} {
		if !strings.HasPrefix(query, read.query) {
			continue
		}
		for _, row := range e.stored(read.written...) {
			if row[read.by] != extractField(query, read.by) {
				continue
			}
			row["id"] = row[read.id]
			row["createdAt"] = "2026-12-01T00:00:00Z" // the version that the use of a ticket is fenced on
			for _, used := range e.stored("consumeConnectTicket") {
				if used["ticketId"] == row["id"] {
					row["consumedAt"] = "2026-12-01T00:00:01Z"
				}
			}
			return e.nodes(row)
		}
		return e.nodes()
	}
	return e.passkeyStubEngine.Execute(ctx, query)
}

var writtenField = regexp.MustCompile(`(\w+): "([^"]*)"`)

// stored is what each statement of these mutations wrote, field by field.
func (e *connectRows) stored(mutations ...string) []map[string]any {
	var rows []map[string]any
	for _, statement := range e.mutations {
		if !slices.ContainsFunc(mutations, func(name string) bool { return strings.HasPrefix(statement, "mutation "+name+"(") }) {
			continue
		}
		row := map[string]any{}
		for _, field := range writtenField.FindAllStringSubmatch(statement, -1) {
			row[field[1]] = field[2]
		}
		rows = append(rows, row)
	}
	return rows
}

// connecting is a person at the connect page of an instance that accepts one
// assistant.
type connecting struct {
	t        *testing.T
	node     *Server
	rows     *connectRows
	audit    *recordingAudit
	log      *logLines
	passkey  *httpSoftwareAuthenticator
	person   string
	accounts []identity.AccountChoice  // the person's, now
	clock    time.Time                 // the node's
	page     string                    // whose origin the page's requests go to
	ask      WebAuthnLoginBeginRequest // what the page was drawn for
}

func newConnecting(t *testing.T, accounts ...identity.AccountChoice) *connecting {
	t.Helper()
	if !teamIsRead {
		authtest.EverybodyStandsAt(t, auth.PlaceMember)
	}
	c := &connecting{
		t: t, rows: &connectRows{}, audit: &recordingAudit{}, log: &logLines{},
		passkey: newHTTPSoftwareAuthenticator(t), person: passkeyTestUserId, accounts: accounts, clock: time.Now().UTC(),
		ask: WebAuthnLoginBeginRequest{
			ClientId: helperClient.ClientId, RedirectURI: helperClient.RedirectURIs[0], State: "s1",
			CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256", Resource: instanceDoor,
		},
	}
	c.rows.user = map[string]any{"id": passkeyTestUserId, "displayName": "Ana", "primaryEmail": "ana@example.test", "role": "writer"}
	c.rows.byCredentialId = map[string]map[string]any{
		c.passkey.credentialIdB64(): loginPasskeyRow(c.passkey, passkeyTestUserId, 0, true),
	}
	c.node = newPasskeyTestServer(t, &c.rows.passkeyStubEngine)
	c.node.Store.Engine = c.rows
	c.node.Cfg.BaseURL = instancePage
	c.node.Cfg.Bootstrap.Domain = "example.test"
	c.node.Cfg.AssistantDoorURL = instanceDoor
	c.node.Cfg.RegisteredClients = []identity.RegisteredClient{boardClient, helperClient}
	c.node.Doors = identity.NewDoorResolver(accountFrontDoor{})
	c.node.Audit, c.node.Logger = c.audit, c.log.logger()
	c.node.Now = func() time.Time { return c.clock }
	c.node.Accounts = func(_ context.Context, person string) ([]identity.AccountChoice, error) {
		require.Equal(t, c.person, person)
		return c.accounts, nil
	}
	c.standAt(instancePage, "identity.example.test")
	return c
}

// standAt moves the person to the page at origin, where passkeys are scoped to
// rpID.
func (c *connecting) standAt(origin, rpID string) {
	c.page, c.passkey.origin, c.passkey.rpID = origin, origin, rpID
}

func (c *connecting) request(path string, body any) *http.Request {
	c.t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(c.t, err)
	r := httptest.NewRequest(http.MethodPost, c.page+path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func (c *connecting) send(r *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	c.node.Mount(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	return rec
}

func (c *connecting) post(path string, body any) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.send(c.request(path, body))
}

// begin asks for the challenge the passkey is to answer.
func (c *connecting) begin() WebAuthnLoginBeginResponse {
	c.t.Helper()
	rec := c.post("/auth/webauthn/login/begin", c.ask)
	require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
	return decodeLoginBegin(c.t, rec)
}

// touch answers a challenge with the person's passkey.
func (c *connecting) touch(begun WebAuthnLoginBeginResponse) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.send(c.touching(begun))
}

// touching is the request that touch sends.
func (c *connecting) touching(begun WebAuthnLoginBeginResponse) *http.Request {
	c.t.Helper()
	return c.request("/auth/webauthn/login/finish", WebAuthnLoginFinishRequest{
		ChallengeId: begun.ChallengeId,
		Credential:  c.passkey.assert(begun.RequestOptions.Response.Challenge.String(), c.person),
	})
}

func (c *connecting) connect() *httptest.ResponseRecorder {
	c.t.Helper()
	return c.touch(c.begin())
}

func (c *connecting) approve(ticket, account string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/authorize/approve", map[string]string{"ticket": ticket, "accountId": account})
}

// issued requires an answer that sends the browser back to the assistant with a
// code, and returns the code and the row that keeps it.
func (c *connecting) issued(rec *httptest.ResponseRecorder) (code string, row map[string]any) {
	c.t.Helper()
	require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
	var answer map[string]any
	require.NoError(c.t, json.Unmarshal(rec.Body.Bytes(), &answer))
	target, _ := answer["redirectTo"].(string)
	callback, err := url.Parse(target)
	require.NoError(c.t, err)
	code = callback.Query().Get("code")
	require.NotEmpty(c.t, code)
	require.Equal(c.t, map[string]any{
		"success": true, "redirectTo": helperClient.RedirectURIs[0] + "?code=" + code + "&iss=" + url.QueryEscape(issuerOf(c.t, c.node)) + "&state=s1",
	}, answer)
	for _, row := range c.rows.stored("createAssistantAuthCode") {
		if row["codeHash"] == hashCode(code) {
			return code, row
		}
	}
	c.t.Fatalf("no row keeps the code: %v", c.rows.mutations)
	return "", nil
}

// ticket requires an answer that leaves the account to the person, and returns
// its ticket.
func (c *connecting) ticket(rec *httptest.ResponseRecorder) string {
	c.t.Helper()
	require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
	var answer WebAuthnLoginFinishResponse
	require.NoError(c.t, json.Unmarshal(rec.Body.Bytes(), &answer))
	require.True(c.t, answer.Success)
	require.NotEmpty(c.t, answer.Ticket)
	return answer.Ticket
}

// refused requires a refusal of an approval, and the event that says why.
func (c *connecting) refused(rec *httptest.ResponseRecorder, status int, code, reason string) identity.AuditEvent {
	c.t.Helper()
	return c.refusedAs("assistant_connect_refused", rec, status, code, reason)
}

// refusedAs requires a refusal, and that the last event on the trail is this one
// and says why.
func (c *connecting) refusedAs(action string, rec *httptest.ResponseRecorder, status int, code, reason string) identity.AuditEvent {
	c.t.Helper()
	loggedOnce(c.t, c.log, answered(c.t, rec, status, codedShape, code, ""), code)
	setsNoCookie(c.t, code, rec)
	events := c.audit.snapshot()
	require.NotEmpty(c.t, events)
	last := events[len(events)-1]
	require.Equal(c.t, action, last.Action)
	require.Equal(c.t, reason, last.FailureReason)
	return last
}

// codes is how many codes there are, of any kind.
func (c *connecting) codes() int {
	return len(c.rows.stored("createAssistantAuthCode")) + len(c.rows.stored("createAuthCode"))
}

// sessions is how many sessions there are, of any kind.
func (c *connecting) sessions() int {
	return len(c.rows.stored("createAuthSession")) + len(c.rows.stored("createAssistantAuthSession"))
}

func TestAssistantBeginNeedsTheChallengeAndAResource(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*WebAuthnLoginBeginRequest)
		code   string
	}{
		"no challenge":                  {func(r *WebAuthnLoginBeginRequest) { r.CodeChallenge = "" }, "challenge_required"},
		"no method":                     {func(r *WebAuthnLoginBeginRequest) { r.CodeChallengeMethod = "" }, "challenge_required"},
		"a challenge in clear":          {func(r *WebAuthnLoginBeginRequest) { r.CodeChallengeMethod = "plain" }, "challenge_required"},
		"no resource":                   {func(r *WebAuthnLoginBeginRequest) { r.Resource = "" }, "invalid_target"},
		"another instance's resource":   {func(r *WebAuthnLoginBeginRequest) { r.Resource = "https://api.other.test/mcp" }, "invalid_target"},
		"a front door that is not live": {func(r *WebAuthnLoginBeginRequest) { r.Resource = "https://api.memql.ghost.test/mcp" }, "invalid_target"},
		"a callback that is not listed": {func(r *WebAuthnLoginBeginRequest) { r.RedirectURI = "https://assistant.example/else" }, "invalid_client"},
		"no callback":                   {func(r *WebAuthnLoginBeginRequest) { r.RedirectURI = "" }, "invalid_client"},
		"a sign-in for no client":       {func(r *WebAuthnLoginBeginRequest) { r.FirstParty = true }, "ambiguous_ceremony"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConnecting(t, acme)
			tc.change(&c.ask)
			event := c.refused(c.post("/auth/webauthn/login/begin", c.ask), http.StatusBadRequest, tc.code, tc.code)
			require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
			require.Equal(t, helperClient.ClientId, event.TargetId)
		})
	}
}

// A purpose the node does not know is refused, whoever asks: a request that
// wants something else than a sign-in must not get a sign-in.
func TestAssistantBeginRefusesAnotherPurpose(t *testing.T) {
	for _, purpose := range []string{"else", "connect", "Connections", " connections"} {
		c := newConnecting(t, acme)
		c.ask.Purpose = purpose
		for _, ask := range []WebAuthnLoginBeginRequest{c.ask, {Purpose: purpose}, {Purpose: purpose, FirstParty: true}} {
			answered(t, c.post("/auth/webauthn/login/begin", ask), http.StatusBadRequest, codedShape, "unknown_purpose", "")
		}
	}
}

// A node of another release may have begun a touch for a purpose that this one
// does not know. It is not taken for one that this node does know, and not for a
// sign-in: nothing is shown, and nothing is made.
func TestATouchForAnotherPurposeIsRefused(t *testing.T) {
	for name, begun := range map[string]webauthn.OAuthContext{
		"alone":               {Purpose: "later"},
		"nearly one it knows": {Purpose: "Connections"},
		"for a client":        {Purpose: "later", ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0]},
		"for an assistant": {Purpose: "later", ClientId: helperClient.ClientId, RedirectURI: helperClient.RedirectURIs[0],
			CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256", Resource: instanceDoor},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConnecting(t, acme)
			ceremony, err := c.node.webauthnCeremonyFor(c.request("/auth/webauthn/login/begin", nil))
			require.NoError(t, err)
			challenge, err := ceremony.BeginLogin(begun)
			require.NoError(t, err)
			rec := c.touch(WebAuthnLoginBeginResponse{ChallengeId: challenge.ChallengeId, RequestOptions: challenge.Options})
			event := c.refusedAs("passkey_login_denied", rec, http.StatusBadRequest, "unknown_purpose", "unknown_purpose")
			require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
			require.Equal(t, passkeyTestUserId, event.ActorUserId)
			require.Equal(t, begun.Purpose, event.Detail["purpose"])
			require.Zero(t, c.codes())
			require.Zero(t, c.sessions())
			require.Empty(t, c.rows.stored("createConnectTicket"))
		})
	}
}

// keptChallenges shows what the node kept of a touch last.
type keptChallenges struct {
	webauthn.ChallengeBackend
	last *webauthn.ChallengeEntry
}

func (k *keptChallenges) Put(key string, entry *webauthn.ChallengeEntry, now time.Time) error {
	k.last = entry
	return k.ChallengeBackend.Put(key, entry, now)
}

// EVERY PURPOSE HAS A CHALLENGE OF ITS OWN. A node that does not know a purpose then
// finds no sign-in to finish, and nobody is signed in by a touch that their page began
// for something else. The purposes are looked for and not listed here: each string in
// the code of the sign-in side is asked for as one, and begin says which it takes.
func TestEveryPurposeHasAChallengeOfItsOwn(t *testing.T) {
	t.Setenv(envPasskeyLoginPerHour, "1000000")
	c := newConnecting(t, acme)
	kept := &keptChallenges{ChallengeBackend: webauthn.NewMemoryChallengeBackend()}
	c.node.ChallengeBackend = kept
	begins := func(ask WebAuthnLoginBeginRequest) (keptAs string, ok bool) {
		kept.last = nil
		rec := c.post("/auth/webauthn/login/begin", ask)
		require.Equal(t, rec.Code == http.StatusOK, kept.last != nil, "%+v: %s", ask, rec.Body.String())
		if kept.last == nil {
			return "", false
		}
		return kept.last.Ceremony, true
	}

	for name, signIn := range map[string]WebAuthnLoginBeginRequest{
		"for a client":                       {ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1"},
		"for a client that names an address": {ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], Resource: instanceDoor},
		"for no client":                      {FirstParty: true},
	} {
		keptAs, ok := begins(signIn)
		require.True(t, ok, name)
		require.Equal(t, webauthn.CeremonyLogin, keptAs, name)
	}
	approval, ok := begins(c.ask)
	require.True(t, ok)
	touches := map[string]string{webauthn.CeremonyLogin: "a sign-in", webauthn.CeremonyRegister: "a registration"}
	require.NotContains(t, touches, approval)
	touches[approval] = "an approval"

	var purposes []string
	for _, text := range stringsOfTheSignInSide(t) {
		if text == "" {
			continue // no purpose, and no client either
		}
		keptAs, ok := begins(WebAuthnLoginBeginRequest{Purpose: text})
		if !ok {
			continue
		}
		require.NotContains(t, touches, keptAs, "a touch for %q is kept under the name of another", text)
		touches[keptAs] = text
		purposes = append(purposes, text)
	}
	require.Contains(t, purposes, forConnections)
}

// stringsOfTheSignInSide is every string that the code of component/identity holds,
// each once.
func stringsOfTheSignInSide(t *testing.T) []string {
	t.Helper()
	found := map[string]bool{}
	require.NoError(t, filepath.WalkDir("..", func(path string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if text, ok := n.(*ast.BasicLit); ok && text.Kind == token.STRING {
				value, err := strconv.Unquote(text.Value)
				require.NoError(t, err)
				found[value] = true
			}
			return true
		})
		return nil
	}))
	return slices.Sorted(maps.Keys(found))
}

func TestOneAccountIssuesTheCodeForIt(t *testing.T) {
	c := newConnecting(t, acme)
	code, row := c.issued(c.connect())

	passkey := c.rows.byCredentialId[c.passkey.credentialIdB64()]["id"]
	require.Equal(t, map[string]any{
		"codeId": row["codeId"], "codeHash": hashCode(code), "state": "s1",
		"clientId": helperClient.ClientId, "redirectURI": helperClient.RedirectURIs[0],
		"codeChallenge": passkeyLoginChallenge, "codeChallengeMethod": "S256",
		"userId": passkeyTestUserId, "identityId": passkey,
		"account": "a1", "resource": instanceDoor,
		"expiresAt": c.clock.Add(time.Minute).Format(time.RFC3339Nano),
	}, row)
	require.Equal(t, 1, c.codes())

	events := c.audit.snapshot()
	approved := events[len(events)-1]
	require.Equal(t, "assistant_connect_approved", approved.Action)
	require.Equal(t, identity.AuditOutcomeSuccess, approved.Outcome)
	require.Equal(t, passkeyTestUserId, approved.ActorUserId)
	require.Equal(t, passkey, approved.ActorIdentity)
	require.Equal(t, row["codeId"], approved.TargetId)
	require.Equal(t, map[string]any{
		"clientId": helperClient.ClientId, "assistant": "helper", "account": "a1", "resource": instanceDoor,
	}, approved.Detail)
}

// The assistant compares the state it gets back with the one it sent.
func TestAnAssistantGetsItsStateBackAsItCame(t *testing.T) {
	c := newConnecting(t, acme)
	c.ask.State = ` s=1&"é"\#+ `
	callback, err := url.Parse(decodeLoginFinish(t, c.connect()).RedirectTo)
	require.NoError(t, err)
	require.Equal(t, c.ask.State, callback.Query().Get("state"))
}

// A person's own sign-in for a client goes back the same way, on whichever page of
// the sign-in node they touched their passkey. With assistants on, the answer names
// the issuer letter by letter as well. With assistants off, the client gets its code
// and its state alone: it may be a program that takes those two and nothing else.
// The whole answer is compared, so that no other value joins them unnoticed.
func TestASignInForAClientNamesTheIssuerWithAssistantsOn(t *testing.T) {
	for page, rpID := range map[string]string{instancePage: "identity.example.test", accountPage: "memql.acme.test"} {
		for name, tc := range map[string]struct {
			door    string
			clients []identity.RegisteredClient
			named   bool
		}{
			"assistants on":  {instanceDoor, []identity.RegisteredClient{boardClient, helperClient}, true},
			"assistants off": {"", []identity.RegisteredClient{boardClient}, false},
			"no assistant":   {instanceDoor, []identity.RegisteredClient{boardClient}, false},
			"no door":        {"", []identity.RegisteredClient{boardClient, helperClient}, false},
		} {
			t.Run(name+" at "+page, func(t *testing.T) {
				c := newConnecting(t, acme)
				c.node.Cfg.BaseURL = instancePage + "/"
				c.node.Cfg.AssistantDoorURL, c.node.Cfg.RegisteredClients = tc.door, tc.clients
				c.standAt(page, rpID)
				c.ask.ClientId, c.ask.RedirectURI, c.ask.Resource = boardClient.ClientId, boardClient.RedirectURIs[0], ""
				rec := c.connect()
				require.Equal(t, http.StatusOK, rec.Code, rec.Body)
				var answer map[string]any
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
				target, _ := answer["redirectTo"].(string)
				callback, err := url.Parse(target)
				require.NoError(t, err)
				code, iss := callback.Query().Get("code"), ""
				require.Equal(t, hashCode(code), c.rows.stored("createAuthCode")[0]["codeHash"])
				if tc.named {
					iss = "&iss=" + url.QueryEscape(issuerOf(t, c.node))
				}
				require.Equal(t, map[string]any{
					"success": true, "redirectTo": boardClient.RedirectURIs[0] + "?code=" + code + iss + "&state=s1",
				}, answer)
			})
		}
	}
}

// An approval is a use of the passkey like any other, and is recorded on it: the
// next touch is held to the counter of this one (webauthn.ErrSignCountRegression).
func TestConnectingRecordsTheUseOfThePasskey(t *testing.T) {
	c := newConnecting(t, acme)
	c.issued(c.connect())
	require.Len(t, c.rows.stored("recordPasskeyAssertion"), 1)
	c.accounts = []identity.AccountChoice{acme, bolt}
	c.ticket(c.connect())
	require.Len(t, c.rows.stored("recordPasskeyAssertion"), 2)
}

// The page is somebody's own browser, but what the person approves is the
// assistant's work, not a sign-in of theirs: nobody is signed in on it after.
func TestConnectingStartsNoBrowserSession(t *testing.T) {
	c := newConnecting(t, acme)
	one := c.connect()
	c.issued(one)
	c.accounts = []identity.AccountChoice{acme, bolt}
	several := c.connect()
	approved := c.approve(c.ticket(several), "a2")
	c.issued(approved)

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"finish with one account": one, "finish with several": several, "approve": approved,
	} {
		require.Empty(t, rec.Header().Values("Set-Cookie"), name)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"), name)
	}
	require.Zero(t, c.sessions())
}

// The passkey has to be touched on the page that says what is approved: the
// sign-in node's own, on the host of the door the assistant asked for. The
// shell may prompt for the same passkey and draws no such page.
func TestATouchElsewhereIsRefused(t *testing.T) {
	for name, tc := range map[string]struct{ page, rpID, touched, resource string }{
		"the shell":                                {instancePage, "identity.example.test", instanceShell, instanceDoor},
		"the instance's page, for a front door":    {instancePage, "identity.example.test", instancePage, accountDoor},
		"a front door's page, for the instance":    {accountPage, "memql.acme.test", accountPage, instanceDoor},
		"the shell of a front door, for that door": {accountPage, "memql.acme.test", accountShell, accountDoor},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConnecting(t, acme, bolt)
			c.standAt(tc.page, tc.rpID)
			c.passkey.origin = tc.touched
			c.ask.Resource = tc.resource
			event := c.refused(c.connect(), http.StatusForbidden, "assistant_elsewhere", "assistant_elsewhere")
			require.Equal(t, passkeyTestUserId, event.ActorUserId)
			require.Equal(t, tc.touched, event.Detail["page"])
			require.Zero(t, c.codes())
			require.Empty(t, c.rows.stored("createConnectTicket"))
		})
	}
}

// The id. host of a front door may be the host of the issuer. The page for either
// door is drawn there then, however the settings write that host, and a request
// for one of them is not sent on to the host it came to. So a touch on that page
// approves what the page said.
func TestADoorOnTheIssuersOwnHostIsAnsweredThere(t *testing.T) {
	for _, issuer := range []string{accountPage, accountPage + "/", accountPage + ":8443", "https://ID.memql.acme.test", "http://id.memql.acme.test"} {
		for _, resource := range []string{instanceDoor, accountDoor} {
			t.Run(issuer+" for "+resource, func(t *testing.T) {
				c := newConnecting(t, bolt)
				c.node.Cfg.BaseURL = issuer
				c.standAt(accountPage, "memql.acme.test")
				c.ask.Resource = resource

				pages, page := http.NewServeMux(), httptest.NewRecorder()
				(&web.Server{Cfg: c.node.Cfg, Doors: c.node.Doors, Logger: c.node.Logger}).Mount(pages)
				pages.ServeHTTP(page, httptest.NewRequest(http.MethodGet, accountPage+"/authorize?"+url.Values{
					"client_id": {c.ask.ClientId}, "redirect_uri": {c.ask.RedirectURI}, "response_type": {"code"}, "state": {c.ask.State},
					"code_challenge": {c.ask.CodeChallenge}, "code_challenge_method": {c.ask.CodeChallengeMethod}, "resource": {resource},
				}.Encode(), nil))
				require.Equal(t, http.StatusOK, page.Code, "sent to %q", page.Header().Get("Location"))
				_, shown, _ := strings.Cut(strings.TrimSuffix(issuer, "/"), "://")
				require.Contains(t, page.Body.String(), " "+shown+"/connections")

				_, row := c.issued(c.connect())
				require.Equal(t, resource, row["resource"])
				require.Equal(t, "a2", row["account"])

				// The shell of that front door may prompt there too, and says nothing of
				// what this approves.
				c.passkey.origin = accountShell
				c.refused(c.connect(), http.StatusForbidden, "assistant_elsewhere", "assistant_elsewhere")
				require.Equal(t, 1, c.codes())
			})
		}
	}
}

func TestSeveralAccountsGiveATicketAndNoCode(t *testing.T) {
	c := newConnecting(t, acme, bolt)
	rec := c.connect()
	ticket := c.ticket(rec)
	require.JSONEq(t, `{"success": true, "ticket": "`+ticket+`", "person": "Ana",
		"accounts": [{"id": "a1", "name": "Acme"}, {"id": "a2", "name": "Bolt"}]}`, rec.Body.String())
	require.Zero(t, c.codes())

	kept := c.rows.stored("createConnectTicket")
	require.Len(t, kept, 1)
	require.Equal(t, map[string]any{
		"ticketId": kept[0]["ticketId"], "ticketHash": identity.HashSessionToken(ticket), "purpose": "connect", "state": "s1",
		"clientId": helperClient.ClientId, "redirectURI": helperClient.RedirectURIs[0],
		"codeChallenge": passkeyLoginChallenge, "codeChallengeMethod": "S256", "resource": instanceDoor,
		"userId": passkeyTestUserId, "identityId": c.rows.byCredentialId[c.passkey.credentialIdB64()]["id"],
		"expiresAt": c.clock.Add(5 * time.Minute).Format(time.RFC3339Nano),
	}, kept[0])
}

// Names are not unique, and one can be made to look like another. Each account
// comes with its id, and two that a person could not tell apart by their names
// are marked, so that the page shows the ids of those. The one that was picked is
// the one approved.
func TestAccountsThatLookTheSameComeMarked(t *testing.T) {
	c := newConnecting(t, acme, identity.AccountChoice{ID: "a7", Name: " Ac\u200bme\u202e"}, bolt)
	rec := c.connect()
	var answer struct{ Accounts []map[string]any }
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
	require.Equal(t, []map[string]any{
		{"id": "a1", "name": "Acme", "alike": true}, {"id": "a7", "name": "Ac\u200bme", "alike": true}, {"id": "a2", "name": "Bolt"},
	}, answer.Accounts)
	_, row := c.issued(c.approve(c.ticket(rec), "a7"))
	require.Equal(t, "a7", row["account"])
}

// The page greets the person by the best name their row has. One that would show
// nothing is no name.
func TestThePickerGreetsThePersonByName(t *testing.T) {
	for _, tc := range []struct {
		row  map[string]any
		want string
	}{
		{map[string]any{"displayName": " Ana \u202e", "firstName": "Anna"}, "Ana"},
		{map[string]any{"displayName": "\u3164", "firstName": "Anna", "lastName": "Example"}, "Anna Example"},
		{map[string]any{"lastName": "Example"}, "Example"},
		{map[string]any{}, "ana@example.test"},
	} {
		c := newConnecting(t, acme, bolt)
		tc.row["id"], tc.row["primaryEmail"] = passkeyTestUserId, "ana@example.test"
		c.rows.user = tc.row
		require.Equal(t, tc.want, decodeLoginFinish(t, c.connect()).Person)
	}
}

// A ticket works to the last second of its five minutes, and the code it is
// exchanged for lives a minute from then.
func TestApproveIssuesTheCodeForThePickedAccount(t *testing.T) {
	c := newConnecting(t, acme, bolt)
	ticket := c.ticket(c.connect())
	c.clock = c.clock.Add(5*time.Minute - time.Second)
	code, row := c.issued(c.approve(ticket, "a2"))

	require.Equal(t, map[string]any{
		"codeId": row["codeId"], "codeHash": hashCode(code), "state": "s1",
		"clientId": helperClient.ClientId, "redirectURI": helperClient.RedirectURIs[0],
		"codeChallenge": passkeyLoginChallenge, "codeChallengeMethod": "S256",
		"userId": passkeyTestUserId, "identityId": c.rows.byCredentialId[c.passkey.credentialIdB64()]["id"],
		"account": "a2", "resource": instanceDoor,
		"expiresAt": c.clock.Add(time.Minute).Format(time.RFC3339Nano),
	}, row)

	events := c.audit.snapshot()
	approved := events[len(events)-1]
	require.Equal(t, "assistant_connect_approved", approved.Action)
	require.Equal(t, passkeyTestUserId, approved.ActorUserId)
	require.Equal(t, "a2", approved.Detail["account"])
}

// The accounts are asked for again when one is picked: the person may have left
// one since. A refused pick costs nothing, so another one can still be picked.
func TestApproveRefusesAnAccountThePersonIsNotIn(t *testing.T) {
	c := newConnecting(t, acme, bolt)
	ticket := c.ticket(c.connect())
	for _, account := range []string{"a9", ""} {
		event := c.refused(c.approve(ticket, account), http.StatusForbidden, "not_in_account", "not_in_account")
		require.Equal(t, passkeyTestUserId, event.ActorUserId)
	}
	c.accounts = []identity.AccountChoice{acme}
	c.refused(c.approve(ticket, "a2"), http.StatusForbidden, "not_in_account", "not_in_account")
	require.Zero(t, c.codes())

	_, row := c.issued(c.approve(ticket, "a1"))
	require.Equal(t, "a1", row["account"])
}

// A used ticket is refused for what it is, whatever account comes with it. It
// says nothing more about which ones the person is in.
func TestATicketWorksOnce(t *testing.T) {
	c := newConnecting(t, acme, bolt)
	ticket := c.ticket(c.connect())
	c.issued(c.approve(ticket, "a2"))
	for _, account := range []string{"a2", "a1", "a9"} {
		c.refused(c.approve(ticket, account), http.StatusBadRequest, "invalid_ticket", "ticket_used")
	}
	require.Equal(t, 1, c.codes())
}

func TestAnAbandonedPickerLeavesNothing(t *testing.T) {
	c := newConnecting(t, acme, bolt)
	ticket := c.ticket(c.connect())
	require.Zero(t, c.codes())
	require.Zero(t, c.sessions())

	c.clock = c.clock.Add(5*time.Minute + time.Second)
	c.refused(c.approve(ticket, "a2"), http.StatusBadRequest, "invalid_ticket", "ticket_expired")
	require.Zero(t, c.codes())
	require.Zero(t, c.sessions())
}

// Approve takes only a ticket that a finished touch gave for this. One word
// answers for all the others, and the event tells them apart.
func TestApproveTakesOnlyATicketOfAConnection(t *testing.T) {
	c := newConnecting(t, acme, bolt)
	c.refused(c.approve("made-up", "a2"), http.StatusBadRequest, "invalid_ticket", "ticket_unknown")
	c.refused(c.approve("", "a2"), http.StatusBadRequest, "invalid_ticket", "ticket_unknown")

	require.NoError(t, c.node.Store.CreateConnectTicket(context.Background(), identity.ConnectTicketRow{
		ID: "t1", TicketHash: identity.HashSessionToken("another-page's"), Purpose: "connections",
		UserId: passkeyTestUserId, IdentityId: "v1:identity:identity:pk", ExpiresAt: c.clock.Add(identity.ConnectTicketTTL),
	}))
	c.refused(c.approve("another-page's", "a2"), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_page")

	malformed := httptest.NewRequest(http.MethodPost, instancePage+"/authorize/approve", strings.NewReader("{not json"))
	answered(t, c.send(malformed), http.StatusBadRequest, codedShape, "bad_request", "invalid character")
	require.Zero(t, c.codes())
}

// Approve is held to what the passkey's own requests are held to: TLS, the
// limit on sign-ins from one address, and an instance that has its owner.
func TestApproveIsGuardedAsTheSignInIs(t *testing.T) {
	t.Setenv(envPasskeyLoginPerHour, "3")
	c := newConnecting(t, acme, bolt)
	ticket := c.ticket(c.connect())

	c.page = "http://identity.example.test"
	answered(t, c.approve(ticket, "a2"), http.StatusForbidden, codedShape, "insecure_transport", "")
	c.page = instancePage
	c.node.FirstOwner = &FirstOwner{Origin: instanceShell}
	require.Equal(t, http.StatusForbidden, c.approve(ticket, "a2").Code, "an instance without its owner")
	c.node.FirstOwner = nil
	c.refused(c.approve(ticket, "a9"), http.StatusForbidden, "not_in_account", "not_in_account")
	limited := c.approve(ticket, "a2")
	answered(t, limited, http.StatusTooManyRequests, codedShape, "rate_limited", "")
	require.NotEmpty(t, limited.Header().Get("Retry-After"))
	require.Zero(t, c.codes())
}

// A front door is one account's, so a connection through it is in that account:
// nothing is left to pick, and a person who is not in it has nothing to approve.
func TestADoorsConnectionWorksInTheDoorsAccount(t *testing.T) {
	atTheDoor := func(accounts ...identity.AccountChoice) *connecting {
		c := newConnecting(t, accounts...)
		c.standAt(accountPage, "memql.acme.test")
		c.ask.Resource = accountDoor
		return c
	}
	c := atTheDoor(acme, bolt)
	_, row := c.issued(c.connect())
	require.Equal(t, "a2", row["account"])
	require.Equal(t, accountDoor, row["resource"])
	require.Empty(t, c.rows.stored("createConnectTicket"))

	for name, accounts := range map[string][]identity.AccountChoice{"in another account": {acme}, "in no account": nil} {
		c := atTheDoor(accounts...)
		c.refused(c.connect(), http.StatusForbidden, "not_in_account", "not_in_account")
		require.Zero(t, c.codes(), name)
		require.Empty(t, c.rows.stored("createConnectTicket"), name)
	}
}

// A person whom the instance's accounts do not know is in no account
// (PersonAccounts), so there is nowhere for an assistant to work.
func TestAPersonInNoAccountConnectsNothing(t *testing.T) {
	c := newConnecting(t)
	event := c.refused(c.connect(), http.StatusForbidden, "no_account", "no_account")
	require.Equal(t, passkeyTestUserId, event.ActorUserId)
	require.Zero(t, c.codes())
	require.Empty(t, c.rows.stored("createConnectTicket"))
}

// Somebody who was switched off is in no account either, and is told what is so:
// that they are no longer active, and not that they are in none. It is asked before
// their accounts are, at the touch and again when they pick one, and at a front
// door as at the instance's own.
func TestAPersonWhoWasSwitchedOffConnectsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		door, page, rpID string
		accounts         []identity.AccountChoice // what the accounts still say of them
	}{
		"at the instance's own door":                    {instanceDoor, instancePage, "identity.example.test", nil},
		"at the instance's own door, still in accounts": {instanceDoor, instancePage, "identity.example.test", []identity.AccountChoice{acme, bolt}},
		"at a front door":                               {accountDoor, accountPage, "memql.acme.test", nil},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConnecting(t, tc.accounts...)
			c.standAt(tc.page, tc.rpID)
			c.ask.Resource = tc.door
			c.rows.noPerson = true
			event := c.refused(c.connect(), http.StatusForbidden, "person_inactive", "person_inactive")
			require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
			require.Equal(t, passkeyTestUserId, event.ActorUserId)
			require.Zero(t, c.codes())
			require.Empty(t, c.rows.stored("createConnectTicket"))
		})
	}

	// They were switched off while the page asked them for an account.
	c := newConnecting(t, acme, bolt)
	ticket := c.ticket(c.connect())
	c.rows.noPerson, c.accounts = true, nil
	event := c.refused(c.approve(ticket, "a2"), http.StatusForbidden, "person_inactive", "person_inactive")
	require.Equal(t, passkeyTestUserId, event.ActorUserId)
	require.Zero(t, c.codes())
	require.Empty(t, c.rows.stored("consumeConnectTicket"))
}

// What stops a passkey from signing its person in to an ordinary client stops
// it here, with the same answer.
func TestAnAssistantIsRefusedWhereAnyClientIs(t *testing.T) {
	reference := regexp.MustCompile(`ERR-[0-9a-f]{32}`)
	for name, hinder := range map[string]func(c *connecting, passkey map[string]any){
		"a passkey that was revoked":       func(_ *connecting, passkey map[string]any) { passkey["active"] = false },
		"a passkey that nobody registered": func(c *connecting, _ map[string]any) { c.rows.byCredentialId = nil },
		"a passkey of somebody else":       func(_ *connecting, passkey map[string]any) { passkey["userId"] = "v1:identity:user:op-2" },
		"a passkey that names nobody":      func(_ *connecting, passkey map[string]any) { passkey["userId"] = "" },
		"a passkey that was copied": func(_ *connecting, passkey map[string]any) {
			passkey["credentials"].(map[string]any)["signCount"] = 9.0
		},
		"an instance that has not its owner":  func(c *connecting, _ map[string]any) { c.node.FirstOwner = &FirstOwner{Origin: instanceShell} },
		"a node that cannot read the passkey": func(c *connecting, _ map[string]any) { c.rows.failing = "passkeyByCredentialId" },
	} {
		t.Run(name, func(t *testing.T) {
			answers := map[string]string{}
			for _, client := range []identity.RegisteredClient{boardClient, helperClient} {
				c := newConnecting(t, acme)
				c.ask.ClientId, c.ask.RedirectURI = client.ClientId, client.RedirectURIs[0]
				begun := c.begin()
				hinder(c, c.rows.byCredentialId[c.passkey.credentialIdB64()])
				rec := c.touch(begun)
				require.NotEqual(t, http.StatusOK, rec.Code)
				answers[client.ClientId] = http.StatusText(rec.Code) + " " + reference.ReplaceAllString(rec.Body.String(), "")
				setsNoCookie(t, client.ClientId, rec)
				require.Zero(t, c.codes())
				require.Zero(t, c.sessions())
			}
			require.Equal(t, answers[boardClient.ClientId], answers[helperClient.ClientId])
		})
	}
}

// The settings are asked again at each step, which may be on another node than
// the step before: what they say there and then counts. What was begun for an
// assistant never ends as a person's own sign-in.
func TestAConnectionIsHeldToTheSettingsOfNow(t *testing.T) {
	other := identity.RegisteredClient{ClientId: "https://other.example/client.json",
		RedirectURIs: []string{"https://other.example/callback"}, Assistant: "other"}
	ordinary, moved := helperClient, helperClient
	ordinary.Assistant = ""
	moved.RedirectURIs = []string{"https://assistant.example/moved"}
	for name, tc := range map[string]struct {
		clients []identity.RegisteredClient
		door    string
		code    string
	}{
		"the assistant was removed":        {[]identity.RegisteredClient{other}, instanceDoor, "invalid_client"},
		"the client is no assistant":       {[]identity.RegisteredClient{other, ordinary}, instanceDoor, "invalid_client"},
		"the callback is no longer listed": {[]identity.RegisteredClient{moved}, instanceDoor, "invalid_client"},
		"the door has moved":               {[]identity.RegisteredClient{helperClient}, "https://api.example.test/else", "invalid_target"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConnecting(t, acme, bolt)
			begun, ticket := c.begin(), c.ticket(c.connect())
			c.node.Cfg.RegisteredClients, c.node.Cfg.AssistantDoorURL = tc.clients, tc.door
			c.refused(c.touch(begun), http.StatusBadRequest, tc.code, tc.code)
			c.refused(c.approve(ticket, "a2"), http.StatusBadRequest, tc.code, tc.code)
			require.Zero(t, c.codes())
			require.Zero(t, c.sessions())
		})
	}

	// An instance that accepts no assistant has no route to approve one.
	c := newConnecting(t, acme, bolt)
	begun, ticket := c.begin(), c.ticket(c.connect())
	c.node.Cfg.AssistantDoorURL = ""
	c.refused(c.touch(begun), http.StatusBadRequest, "invalid_target", "invalid_target")
	require.Equal(t, http.StatusNotFound, c.approve(ticket, "a2").Code)
	require.Zero(t, c.codes())
	require.Zero(t, c.sessions())

	// The other way round: a sign-in that was begun for an ordinary client named
	// no address, so it gives an assistant nothing.
	c = newConnecting(t, acme)
	c.node.Cfg.RegisteredClients = []identity.RegisteredClient{ordinary}
	begun = c.begin()
	c.node.Cfg.RegisteredClients = []identity.RegisteredClient{helperClient}
	c.refused(c.touch(begun), http.StatusBadRequest, "invalid_target", "invalid_target")
	require.Zero(t, c.codes())
	require.Zero(t, c.sessions())
}

// A read or a write that fails is the node's failure: it is answered as one,
// never as "you are in no account", and leaves nothing behind that works.
func TestAFailureConnectsNothing(t *testing.T) {
	unreadable := func(context.Context, string) ([]identity.AccountChoice, error) {
		return []identity.AccountChoice{acme, bolt}, errors.New("sentinel: the accounts cannot be read")
	}
	// The person is found active, then their accounts are read and, for the picker, their name.
	beforeTheName := func(happens func(*connecting)) func(*connecting) {
		return func(c *connecting) {
			c.node.Accounts = func(context.Context, string) ([]identity.AccountChoice, error) {
				happens(c)
				return c.accounts, nil
			}
		}
	}
	for name, tc := range map[string]struct {
		accounts []identity.AccountChoice
		fail     func(*connecting)
		code     string
	}{
		"the accounts cannot be read": {[]identity.AccountChoice{acme}, func(c *connecting) { c.node.Accounts = unreadable }, "lookup_failed"},
		"no account list is wired":    {[]identity.AccountChoice{acme}, func(c *connecting) { c.node.Accounts = nil }, "lookup_failed"},
		"the person cannot be read":   {[]identity.AccountChoice{acme}, func(c *connecting) { c.rows.failing = "userByIdSystem" }, "lookup_failed"},
		"their name cannot be read":   {[]identity.AccountChoice{acme, bolt}, beforeTheName(func(c *connecting) { c.rows.failing = "userByIdSystem" }), "lookup_failed"},
		"the person is gone by then":  {[]identity.AccountChoice{acme, bolt}, beforeTheName(func(c *connecting) { c.rows.noPerson = true }), "lookup_failed"},
		"the code cannot be written":  {[]identity.AccountChoice{acme}, func(c *connecting) { c.rows.failing = "createAssistantAuthCode" }, "persist_failed"},
		"the ticket cannot be written": {[]identity.AccountChoice{acme, bolt}, func(c *connecting) { c.rows.failing = "createConnectTicket" },
			"persist_failed"},
	} {
		t.Run("finish: "+name, func(t *testing.T) {
			c := newConnecting(t, tc.accounts...)
			begun := c.begin()
			tc.fail(c)
			event := c.refused(c.touch(begun), http.StatusInternalServerError, tc.code, tc.code)
			require.Equal(t, identity.AuditOutcomeFailure, event.Outcome)
			require.Zero(t, c.codes())
			require.Empty(t, c.rows.stored("createConnectTicket"))
		})
	}
	for name, tc := range map[string]struct {
		fail func(*connecting)
		code string
	}{
		"the ticket cannot be read":   {func(c *connecting) { c.rows.failing = "connectTicketByHash" }, "lookup_failed"},
		"the person cannot be read":   {func(c *connecting) { c.rows.failing = "userByIdSystem" }, "lookup_failed"},
		"the accounts cannot be read": {func(c *connecting) { c.node.Accounts = unreadable }, "lookup_failed"},
		"the ticket cannot be used":   {func(c *connecting) { c.rows.failing = "consumeConnectTicket" }, "persist_failed"},
		"the code cannot be written":  {func(c *connecting) { c.rows.failing = "createAssistantAuthCode" }, "persist_failed"},
	} {
		t.Run("approve: "+name, func(t *testing.T) {
			c := newConnecting(t, acme, bolt)
			ticket := c.ticket(c.connect())
			tc.fail(c)
			event := c.refused(c.approve(ticket, "a2"), http.StatusInternalServerError, tc.code, tc.code)
			require.Equal(t, identity.AuditOutcomeFailure, event.Outcome)
			require.Zero(t, c.codes())
		})
	}
}

// unreadableDoors is what a node knows of the front doors that has just started and
// cannot read which are live.
func unreadableDoors() *identity.DoorResolver {
	return identity.NewDoorResolver(failing{nil, "accountFrontDoorsOpen"})
}

// NOT READ IS NOT "NO SUCH DOOR". While a node cannot read the front doors, an approval
// for one fails, when it begins and when the passkey was touched. It is not refused as
// one for an address that is no door, and nothing is made. One for the instance's own
// door needs no list, and goes on, also where the instance's sign-in host is named as
// a front door's would be.
func TestAnUnreadableListOfFrontDoorsConnectsNothingAndRefusesNobody(t *testing.T) {
	failed := func(t *testing.T, c *connecting, rec *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, identity.AuditOutcomeFailure, c.refused(rec, http.StatusInternalServerError, "lookup_failed", "lookup_failed").Outcome)
		require.Empty(t, decodeLoginBegin(t, rec).ChallengeId)
		require.Zero(t, c.codes())
		require.Empty(t, c.rows.stored("createConnectTicket"))
	}
	for _, page := range []string{accountPage, instancePage} {
		t.Run("begin at "+page, func(t *testing.T) {
			c := newConnecting(t, bolt)
			c.page, c.ask.Resource, c.node.Doors = page, accountDoor, unreadableDoors()
			failed(t, c, c.post("/auth/webauthn/login/begin", c.ask))
		})
	}
	t.Run("finish", func(t *testing.T) {
		c := newConnecting(t, bolt)
		c.ask.Resource = accountDoor
		begun := c.begin()
		c.node.Doors = unreadableDoors()
		failed(t, c, c.touch(begun))
	})
	for page, domain := range map[string]string{instancePage: "identity.example.test", "https://id.example.test": "id.example.test"} {
		t.Run("the instance's own door at "+page, func(t *testing.T) {
			c := newConnecting(t, acme, bolt)
			c.node.Cfg.BaseURL, c.node.Doors = page, unreadableDoors()
			c.standAt(page, domain)
			_, row := c.issued(c.approve(c.ticket(c.connect()), "a2"))
			require.Equal(t, instanceDoor, row["resource"])
		})
	}
}

// What opens something, and what is the assistant's own, is in the answer and
// nowhere else: no line of the log, no event and no row holds it. A row keeps a
// digest.
func TestConnectingKeepsItsSecretsToItself(t *testing.T) {
	c := newConnecting(t, acme, bolt)
	c.ask.State = "kept-back"
	ticket := c.ticket(c.connect())
	c.approve(ticket, "a9")
	approved := decodeLoginFinish(t, c.approve(ticket, "a2"))
	c.approve(ticket, "a2")
	c.approve("made-up-ticket", "a2")
	callback, err := url.Parse(approved.RedirectTo)
	require.NoError(t, err)
	code := callback.Query().Get("code")
	require.NotEmpty(t, code)

	events, err := json.Marshal(c.audit.snapshot())
	require.NoError(t, err)
	for _, told := range []string{c.log.buf.String(), string(events)} {
		for _, secret := range []string{ticket, code, "made-up-ticket", "kept-back", passkeyLoginChallenge} {
			require.NotContains(t, told, secret)
		}
	}
	written := strings.Join(c.rows.mutations, "\n")
	require.NotContains(t, written, ticket)
	require.NotContains(t, written, code)
}

// signInMail is the mail a sign-in would send.
type signInMail struct{ links []string }

func (m *signInMail) SendMagicLink(_ context.Context, in magiclink.SendInput) error {
	m.links = append(m.links, in.Email)
	return nil
}

func (m *signInMail) SendSignInDisabledNotice(context.Context, magiclink.NoticeInput) error {
	return nil
}

// EVERY OTHER WAY INTO A SIGN-IN IS SHUT TO AN ASSISTANT. Each route is asked
// for the assistant first and then for an ordinary client, which it serves: so
// what refuses the first request is who it is for.
func TestThePasskeyIsTheOnlyWayInForAnAssistant(t *testing.T) {
	c := newConnecting(t, acme)
	mail := &signInMail{}
	directory := newStandInProvider(t)
	c.node.oidcHTTP = directory.srv.Client()
	c.node.Cfg.OIDC = oidc.Config{Enabled: true, Issuer: directory.srv.URL, ClientID: "memql-client"}
	c.node.Cfg.RegistrationMode = identity.RegistrationModeOpen
	c.node.MLIssuer = &magiclink.Issuer{Cfg: c.node.Cfg, Store: c.node.Store, Sender: mail, Logger: c.node.Logger}
	c.node.DeviceCodes = &devicecode.Store{Engine: c.rows}
	bearer := mintPasskeyBearer(t, c.node, passkeyTestUserId, "writer")

	asJSON := func(path string, body any) *http.Request {
		r := c.request(path, body)
		r.Header.Set("Authorization", "Bearer "+bearer)
		return r
	}
	asForm := func(path string, body url.Values) *http.Request {
		r := httptest.NewRequest(http.MethodPost, instancePage+path, strings.NewReader(body.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	enrolling := newHTTPSoftwareAuthenticator(t)
	enrolling.origin, enrolling.rpID = instancePage, "identity.example.test"
	enrolment := decodeBegin(t, c.send(asJSON("/auth/webauthn/register/begin", WebAuthnRegisterBeginRequest{})))
	attested := enrolling.create(enrolment.CreationOptions.Response.Challenge.String())

	ways := []struct {
		route  string
		ask    func(client identity.RegisteredClient) *http.Request
		shape  shape
		served int
	}{
		{"POST /auth/magic-link", func(client identity.RegisteredClient) *http.Request {
			return asJSON("/auth/magic-link", magicLinkRequest{Email: "ana@example.test", ClientId: client.ClientId, RedirectURI: client.RedirectURIs[0]})
		}, jsonErrorShape, http.StatusOK},
		{"GET /auth/oidc/start", func(client identity.RegisteredClient) *http.Request {
			return httptest.NewRequest(http.MethodGet, instancePage+"/auth/oidc/start?client_id="+url.QueryEscape(client.ClientId), nil)
		}, jsonErrorShape, http.StatusSeeOther},
		{"POST /device/code", func(client identity.RegisteredClient) *http.Request {
			return asForm("/device/code", url.Values{"client_id": {client.ClientId}})
		}, jsonErrorShape, http.StatusOK},
		{"POST /oauth/token", func(client identity.RegisteredClient) *http.Request {
			return asForm("/oauth/token", url.Values{"grant_type": {DeviceGrantType}, "device_code": {"d1"}, "client_id": {client.ClientId}})
		}, deviceShape, http.StatusBadRequest}, // no such device code
		{"POST /auth/webauthn/register/begin", func(client identity.RegisteredClient) *http.Request {
			return asJSON("/auth/webauthn/register/begin", WebAuthnRegisterBeginRequest{ClientId: client.ClientId})
		}, codedShape, http.StatusOK},
		{"POST /auth/webauthn/register/finish", func(client identity.RegisteredClient) *http.Request {
			return asJSON("/auth/webauthn/register/finish", WebAuthnRegisterFinishRequest{
				ClientId: client.ClientId, ChallengeId: enrolment.ChallengeId, Credential: attested,
			})
		}, codedShape, http.StatusOK},
	}
	c.rows.mutations = nil
	for _, way := range ways {
		rec := c.send(way.ask(helperClient))
		loggedOnce(t, c.log, answered(t, rec, http.StatusBadRequest, way.shape, "unauthorized_client", ""), "")
		setsNoCookie(t, way.route, rec)
		events := c.audit.snapshot()
		last := events[len(events)-1]
		require.Equal(t, "assistant_connect_refused", last.Action, way.route)
		require.Equal(t, "passkey_only", last.FailureReason, way.route)
		require.Equal(t, helperClient.ClientId, last.TargetId, way.route)
		require.Equal(t, way.route, last.Detail["route"])
	}
	require.Empty(t, c.rows.mutations, "a refused request wrote something")
	require.Empty(t, mail.links, "a refused request sent a sign-in link")

	for _, way := range ways {
		rec := c.send(way.ask(boardClient))
		require.Equal(t, way.served, rec.Code, "%s for an ordinary client: %s", way.route, rec.Body.String())
		require.NotContains(t, rec.Body.String(), "unauthorized_client", way.route)
	}
	require.Equal(t, []string{"ana@example.test"}, mail.links)
}

// The code of a connection is for an assistant. Whoever presents it, it is never
// the sign-in of its person: no session of theirs, and no cookie. That is so too
// when the settings have stopped calling its client an assistant since.
func TestAnAssistantsCodeIsNoSignInOfItsPerson(t *testing.T) {
	ordinary := helperClient
	ordinary.Assistant = ""
	for _, client := range []identity.RegisteredClient{helperClient, ordinary} {
		c := newConnecting(t, acme)
		code, _ := c.issued(c.connect())
		c.node.Cfg.RegisteredClients = []identity.RegisteredClient{client}
		r := httptest.NewRequest(http.MethodPost, instancePage+"/oauth/token", strings.NewReader(url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {passkeyLoginVerifier},
			"client_id": {client.ClientId}, "redirect_uri": {client.RedirectURIs[0]},
		}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := c.send(r)
		require.Empty(t, c.rows.stored("createAuthSession"), rec.Body.String())
		require.Empty(t, rec.Header().Values("Set-Cookie"))
	}
}

// A code that was made for a sign-in, of a client that has become an assistant
// since, is refused, and so is one made for an assistant whose client is none any
// more. The settings and the code's own row are each reason enough: going by one
// of them alone would hand an assistant the session of a person.
func TestACodeAndItsClientMustAgreeOnTheAssistant(t *testing.T) {
	ordinary := helperClient
	ordinary.Assistant = ""
	for name, tc := range map[string]struct {
		made, now identity.RegisteredClient
		writtenBy string
	}{
		"made for a sign-in, and the client is an assistant now": {ordinary, helperClient, "createAuthCode"},
		"made for an assistant, and the client is none any more": {helperClient, ordinary, "createAssistantAuthCode"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConnecting(t, acme)
			c.node.Cfg.RegisteredClients = []identity.RegisteredClient{tc.made}
			callback, err := url.Parse(decodeLoginFinish(t, c.connect()).RedirectTo)
			require.NoError(t, err)
			written := c.rows.stored(tc.writtenBy)
			require.Len(t, written, 1)
			require.Equal(t, hashCode(callback.Query().Get("code")), written[0]["codeHash"])
			before := c.sessions()

			c.node.Cfg.RegisteredClients = []identity.RegisteredClient{tc.now}
			r := httptest.NewRequest(http.MethodPost, instancePage+"/oauth/token", strings.NewReader(url.Values{
				"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")}, "code_verifier": {passkeyLoginVerifier},
				"client_id": {tc.now.ClientId}, "redirect_uri": {tc.now.RedirectURIs[0]},
			}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := c.send(r)
			answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_grant", "")
			setsNoCookie(t, name, rec)
			require.Equal(t, before, c.sessions(), "the exchange made a session")
		})
	}
}
