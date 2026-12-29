package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/component/server"
	"github.com/MemQL/Engine/core/dslfs"
	"github.com/MemQL/Engine/core/id"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// assistant_door_db_test.go -- whom a door lets in, on an API node over a real
// engine and database, with an app that serves the door.

// The pointers a 401 carries: at the instance's own door, and at the live
// front door the tests stand in.
const (
	examplePointer = `Bearer resource_metadata="https://api.example.test/.well-known/oauth-protected-resource/mcp"`
	clientDoor     = "https://api.memql.acme.test/mcp"
	clientPointer  = `Bearer resource_metadata="https://api.memql.acme.test/.well-known/oauth-protected-resource/mcp"`
)

// doorNode is an API node with a door, and an app that serves it.
type doorNode struct {
	*standingNode
	cluster *standingCluster
	log     *lockedBuffer
	user    string // the person of the session "s1"
	// admitted is whom the app was told each request it answered is for.
	admitted []Assistant
}

func newDoorNode(t *testing.T) *doorNode {
	t.Helper()
	cluster := newStandingCluster(t)
	n := &doorNode{standingNode: newStandingNode(t, cluster), cluster: cluster, log: &lockedBuffer{}}
	n.app.Logger = slog.New(slog.NewJSONHandler(n.log, nil))
	n.app.mux, n.app.nodeType = http.NewServeMux(), node.NodeTypeBFF
	n.app.openAssistantDoor(exampleDoor)
	w := &Wiring{app: n.app, name: "notices"}
	require.NoError(t, w.Handle(Route{Pattern: "POST /mcp", Surface: AssistantDoor, Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		who, ok := AssistantFrom(r.Context())
		vc, verified := verifier.VerifiedFromContext(r.Context())
		if !ok || !verified || vc.UserId != who.UserID {
			rw.WriteHeader(http.StatusTeapot)
			return
		}
		n.admitted = append(n.admitted, who)
	})}))

	n.user = "v1:identity:user:" + id.NewShortId()
	t.Cleanup(func() {
		_, _ = n.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:user' AND id=?`, n.user)
	})
	require.NoError(t, authtest.FromBefore(func() error {
		return n.store.CreateUserOnFirstLogin(standingWriter(), n.user, "Ana", "ana-"+id.NewShortId()+"@example.test", "admin", false, identity.UserProfileSeed{})
	}))
	n.connect(t, "s1", n.user)
	return n
}

// connect writes the session of one connection, as the sign-in node does.
func (n *doorNode) connect(t *testing.T, sid, user string) {
	t.Helper()
	forget := func() {
		_, _ = n.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id IN (?, ?)`,
			sid, "v1:identity:authSession:"+sid)
	}
	forget()
	t.Cleanup(forget)
	require.NoError(t, n.store.CreateAuthSession(identity.ContextWithSystemActor(context.Background()), sid, user,
		identity.HashSessionToken("first-"+sid), "bff_exchange", user, "", "test", time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)))
}

// token is the access token of the connection "s1", minted from the person's
// row as it is now, with what change makes different.
func (n *doorNode) token(t *testing.T, change func(*identity.AssistantIssueInput)) string {
	t.Helper()
	return n.tokenAt(t, nowUTC(), change)
}

func (n *doorNode) tokenAt(t *testing.T, at time.Time, change func(*identity.AssistantIssueInput)) string {
	t.Helper()
	row, err := n.store.LookupUserById(context.Background(), n.user)
	require.NoError(t, err)
	require.NotNil(t, row)
	in := identity.AssistantIssueInput{
		UserId: n.user, SessionId: "s1", Email: row.PrimaryEmail, Name: row.DisplayName, Role: row.Role, RevocationEpoch: row.RevocationEpoch,
		Door: exampleDoor, Assistant: "helper", Account: "a1", AccountName: "Acme",
	}
	if change != nil {
		change(&in)
	}
	token, _, err := n.cluster.issuer.IssueAssistantAccessToken(in, at)
	require.NoError(t, err)
	return token
}

// knock sends one request to the door at host and reports whom it was
// answered for, nil when it did not reach the app.
func (n *doorNode) knock(host, token string, carry func(*http.Request, string)) (*httptest.ResponseRecorder, *Assistant) {
	n.admitted = nil
	rec := askNode(n.app, http.MethodPost, host, "/mcp", func(r *http.Request) {
		if carry != nil {
			carry(r, token)
		}
	})
	if len(n.admitted) == 0 {
		return rec, nil
	}
	return rec, &n.admitted[0]
}

// requireRefused checks a 401 with its pointer, and returns the one line of
// the node's log under its reference.
func (n *doorNode) requireRefused(t *testing.T, rec *httptest.ResponseRecorder, who *Assistant, pointer string) map[string]any {
	t.Helper()
	require.Nil(t, who, "a refused request reached the app")
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body)
	require.Equal(t, []string{pointer}, rec.Header().Values("WWW-Authenticate"))
	var body map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, "unauthenticated", body["code"], "the answer says why")
	lines := n.log.linesWith(body["error_id"])
	require.Len(t, lines, 1, "the lines under the reference")
	var line map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &line))
	return line
}

func TestDoorAdmitsOnlyItsOwnAssistantSession(t *testing.T) {
	n := newDoorNode(t)
	person, _, err := n.cluster.issuer.IssueAccessToken(identity.IssueInput{UserId: n.user, SessionId: "s1", Role: "admin"}, nowUTC())
	require.NoError(t, err)
	machine, _, err := n.cluster.issuer.IssueServiceAccountAccessToken(identityServiceAccount("deploy-gate"), nowUTC())
	require.NoError(t, err)
	good := n.token(t, nil)

	type knock struct {
		token string
		carry func(*http.Request, string)
		says  string // on the log line: each is refused for a reason of its own
	}
	const nothing, notOne = "authorization header empty", "not an assistant's token"
	refused := map[string]knock{
		"no Authorization":              {"", nil, nothing},
		"a person's token":              {person, carryInHeader, notOne},
		"a service account's token":     {machine, carryInHeader, notOne},
		"a token issued for other door": {n.token(t, func(in *identity.AssistantIssueInput) { in.Door = "https://api.other.test/mcp" }), carryInHeader, "issued for another door"},
		"an expired token":              {n.tokenAt(t, nowUTC().Add(-24*time.Hour), nil), carryInHeader, "expired"},
	}
	for _, carrier := range carriers {
		if carrier.name != "authorization header" {
			refused["the right token in the "+carrier.name] = knock{good, carrier.carry, nothing}
		}
	}
	require.Len(t, refused, 9)
	for name, k := range refused {
		t.Run(name, func(t *testing.T) {
			rec, who := n.knock("api.example.test", k.token, k.carry)
			line := n.requireRefused(t, rec, who, examplePointer)
			require.Contains(t, line["error"], k.says)
		})
	}

	rec, who := n.knock("api.example.test", good, carryInHeader)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body)
	require.Equal(t, &Assistant{
		UserID: n.user, SessionID: "s1", Name: "Ana", Label: "helper", Account: "a1", AccountName: "Acme", Door: "https://api.example.test/mcp",
	}, who)
	require.Empty(t, n.log.linesWith(good), "the token was written to the log")
}

func TestDoorRefusesAnEndedConnectionWithThePointer(t *testing.T) {
	n := newDoorNode(t)
	knocks := func(t *testing.T, token, reason string) {
		t.Helper()
		rec, who := n.knock("api.example.test", token, carryInHeader)
		line := n.requireRefused(t, rec, who, examplePointer)
		require.Equal(t, reason, line["reason"])
		require.Equal(t, "s1", line["session_id"])
		require.Equal(t, n.user, line["subject"])
		require.Empty(t, n.log.linesWith(token), "the token was written to the log")
	}

	// A change of the person's role ends what was handed out before it, and a
	// new token of the same connection works.
	before := n.token(t, nil)
	n.change(t, n.user, map[string]any{"role": "reader"})
	knocks(t, before, "token revoked")
	now := n.token(t, nil)
	rec, who := n.knock("api.example.test", now, carryInHeader)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body)
	require.NotNil(t, who)

	// Rows that cannot be read say nothing about the connection: a client told
	// 401 would throw it away.
	engine := n.app.engine
	n.app.engine = nil
	rec, who = n.knock("api.example.test", now, carryInHeader)
	n.app.engine = engine
	require.Nil(t, who)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.Empty(t, rec.Header().Values("WWW-Authenticate"))

	n.revoke(t, "s1")
	knocks(t, now, "session revoked")
}

func TestDoorOnAnUnknownHostIsNotFound(t *testing.T) {
	n := newDoorNode(t)
	good := n.token(t, nil)
	n.reads.take()
	for _, host := range []string{"api.ghost.test", "app.memql.acme.test", ""} {
		rec, who := n.knock(host, good, carryInHeader)
		require.Nil(t, who, "%q", host)
		require.Equal(t, http.StatusNotFound, rec.Code, "%q: %s", host, rec.Body)
		require.Empty(t, rec.Header().Values("WWW-Authenticate"), "%q", host)
	}
	require.Zero(t, n.reads.take(), "the session of a token nobody can use here was read")
}

// A node may lose its database before it has read which front doors are live once.
// Then it cannot say that a host is none of them, and says that. One that has read the
// list knows.
func TestANodeThatNeverReadTheFrontDoorsSaysSo(t *testing.T) {
	keepProcessState(t)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", exampleSignIn)
	declareFrontDoors(t)
	n := newDoorNode(t)
	good := n.token(t, nil)
	asked := func(code int, retryAfter string) {
		t.Helper()
		rec, who := n.knock("api.memql.acme.test", good, carryInHeader)
		require.Nil(t, who)
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"the door":     rec,
			"the document": askNode(n.app, http.MethodGet, "api.memql.acme.test", "/.well-known/oauth-protected-resource/mcp"),
		} {
			require.Equal(t, code, rec.Code, "%s: %s", name, rec.Body)
			require.Equal(t, retryAfter, rec.Header().Get("Retry-After"), name)
		}
	}
	asked(http.StatusNotFound, "")

	started, db := testEngineAndDB(t)
	require.NoError(t, db.Close())
	n.app.engine = started
	asked(http.StatusServiceUnavailable, "1")
}

func TestALiveDoorsHostHonoursOnlyTokensIssuedForIt(t *testing.T) {
	n := newDoorNode(t)
	standInLiveDoor(n.app, "memql.acme.test", "a2")
	forDoor := func(account string) string {
		return n.token(t, func(in *identity.AssistantIssueInput) { in.Door, in.Account = clientDoor, account })
	}
	const host = "api.memql.acme.test"

	// The account in a token may be spelled as its row's full id.
	for _, account := range []string{"a2", "v1:accounts:account:a2"} {
		for _, spelling := range []string{host, "API.memql.ACME.test.:443"} {
			rec, who := n.knock(spelling, forDoor(account), carryInHeader)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body)
			require.Equal(t, clientDoor, who.Door)
			require.Equal(t, account, who.Account)
		}
	}

	t.Run("the instance's token on the live door's host", func(t *testing.T) {
		rec, who := n.knock(host, n.token(t, func(in *identity.AssistantIssueInput) { in.Account = "a2" }), carryInHeader)
		n.requireRefused(t, rec, who, clientPointer)
	})
	t.Run("the live door's token on the instance's host", func(t *testing.T) {
		rec, who := n.knock("api.example.test", forDoor("a2"), carryInHeader)
		n.requireRefused(t, rec, who, examplePointer)
	})
	t.Run("the live door's token for another account", func(t *testing.T) {
		counted := metrics.AuthRejectValue(metrics.SurfaceHTTP, metrics.ReasonInvalidToken, metrics.CodeUnauthenticated)
		token := forDoor("a1")
		rec, who := n.knock(host, token, carryInHeader)
		line := n.requireRefused(t, rec, who, clientPointer)
		require.Equal(t, "a1", line["account"])
		require.Equal(t, "a2", line["door_account"])
		require.Equal(t, "s1", line["session_id"])
		require.Equal(t, n.user, line["subject"])
		require.Empty(t, n.log.linesWith(token))
		require.Equal(t, counted+1, metrics.AuthRejectValue(metrics.SurfaceHTTP, metrics.ReasonInvalidToken, metrics.CodeUnauthenticated))
	})
	// The instance's own door has no account of its own: the person chose one.
	t.Run("any account at the instance's own door", func(t *testing.T) {
		rec, who := n.knock("api.example.test", n.token(t, func(in *identity.AssistantIssueInput) { in.Account = "a9" }), carryInHeader)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body)
		require.Equal(t, "a9", who.Account)
	})
	t.Run("a live door that was closed", func(t *testing.T) {
		standInLiveDoor(n.app, "memql.other.test", "a2")
		rec, who := n.knock(host, forDoor("a2"), carryInHeader)
		require.Nil(t, who)
		require.Equal(t, http.StatusNotFound, rec.Code, rec.Body)
		require.Empty(t, rec.Header().Values("WWW-Authenticate"))
	})
}

// AN ASSISTANT'S SESSION OPENS THE DOOR'S ROUTE AND NO OTHER.
//
// The router picks another app's signed-in route for each request here, though
// most ask for the door's address, or for one that reads like it. It goes by the
// path as it is escaped, and by the host and the method, and the door's path
// alone tells none of these. The route it picks is the one whose check decides:
// the person's own token gets there, which shows that the router does pick it,
// and the assistant's does not. That check leaves no path open: the last three
// are at or under the paths of the node's probes, and are refused all the same.
func TestAnAssistantTokenOpensTheDoorsRouteAndNoOther(t *testing.T) {
	n := newDoorNode(t)
	person := n.mint(t, n.cluster, n.user, "s1")
	const host, connect = "api.example.test", http.MethodConnect
	for _, tc := range []struct {
		name, door string // the door's path; an app serves it for POST
		other      string // the other app's route
		method     string
		host, path string
		redirects  bool // the router answers with a redirect to the other route
	}{
		{name: "an escaped slash", door: "/assist/mcp", other: "/{page}", method: "POST", host: host, path: "/assist%2Fmcp"},
		{name: "an escaped slash in small letters", door: "/assist/mcp", other: "/{page}", method: "GET", host: host, path: "/assist%2fmcp"},
		{name: "one escaped slash of two", door: "/assist/v1/mcp", other: "/{app}/{page}", method: "POST", host: host, path: "/assist%2Fv1/mcp"},
		{name: "an escaped slash, and a route for all that is left", door: "/assist/mcp", other: "/{page...}", method: "POST", host: host, path: "/assist%2Fmcp"},
		{name: "an escaped slash, and a route on one host", door: "/assist/mcp", other: "api.example.test/{page}", method: "POST", host: host, path: "/assist%2Fmcp"},
		{name: "a route on one host", door: "/mcp", other: "api.example.test/mcp", method: "POST", host: host, path: "/mcp"},
		{name: "a route on one host and port", door: "/mcp", other: "api.example.test:8080/mcp", method: connect, host: host + ":8080", path: "/mcp"},
		{name: "a route for another method", door: "/mcp", other: "DELETE /mcp", method: "DELETE", host: host, path: "/mcp"},
		{name: "a route for the methods left", door: "/mcp", other: "/{page}", method: "GET", host: host, path: "/mcp"},
		{name: "a slash behind", door: "/mcp", other: "/mcp/", method: "POST", host: host, path: "/mcp/"},
		{name: "a slash behind that the router adds", door: "/mcp", other: "/mcp/", method: "GET", host: host, path: "/mcp", redirects: true},
		{name: "a dot segment that the router takes out", door: "/assist/mcp", other: "/{page}", method: "POST", host: host, path: "/x/../assist%2Fmcp", redirects: true},
		{name: "a dot segment that the router leaves", door: "/assist/mcp", other: "CONNECT /{a}/{b}/{c}", method: connect, host: host, path: "/assist/./mcp"},
		{name: "a probe's path", door: "/assist/mcp", other: "/{page}", method: "GET", host: host, path: "/health"},
		{name: "a path under a probe's", door: "/mcp", other: "/{page...}", method: "GET", host: host, path: "/healthz/mcp"},
		{name: "an escaped slash after a probe's path", door: "/assist/mcp", other: "/{page}", method: "POST", host: host, path: "/readyz%2F..%2Fassist%2Fmcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := "https://api.example.test" + tc.door
			n.app.mux, n.app.appRoutes, n.app.registeredRoutes = http.NewServeMux(), nil, nil
			n.app.openAssistantDoor(address)
			var reached []string
			serve := func(pattern string, surface Surface) {
				require.NoError(t, (&Wiring{app: n.app, name: "notices"}).Handle(Route{Pattern: pattern, Surface: surface, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					reached = append(reached, pattern)
				})}))
			}
			serve("POST "+tc.door, AssistantDoor)
			serve(tc.other, SignedIn)
			send := func(method, path, token string) (int, string) {
				reached = nil
				rec := askNode(n.app, method, tc.host, path, func(r *http.Request) {
					if token != "" {
						carryInHeader(r, token)
					}
				})
				return rec.Code, rec.Body.String()
			}

			code, body := send(tc.method, tc.path, n.token(t, func(in *identity.AssistantIssueInput) { in.Door = address }))
			require.Empty(t, reached, "the assistant's token opened another app's route")
			require.Equal(t, http.StatusUnauthorized, code, body)
			require.Contains(t, body, `"code":"caller_class_rejected"`)

			code, body = send(tc.method, tc.path, "")
			require.Empty(t, reached)
			require.Equal(t, http.StatusUnauthorized, code, body)

			code, body = send(tc.method, tc.path, person)
			if tc.redirects {
				require.Equal(t, http.StatusTemporaryRedirect, code, body)
				return
			}
			require.Equal(t, []string{tc.other}, reached, "the router does not pick this route: %d %s", code, body)
		})
	}
}

// THE WHOLE NODE, AS ITS PROGRAM STARTS IT: the address comes from the setting,
// an app outside the engine mounts the door where the node says it is, and
// every request goes over loopback. The live front door is a row the engine's
// own lookup finds; the concept it is a row of is an app's, so this declares a
// small one of that name.
func TestAnAPINodeServesTheDoorItsSettingNames(t *testing.T) {
	const domain = "doorstest"
	memqldsl.RegisterTree(domain, fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
		"concepts.memql": {Data: []byte(`@rowAuthz(clusterOwner)
concept frontDoor {
  reservedName  string
  accountId     string
  status        string
}
`)},
		"shapes.memql": {Data: []byte(`use doorstest.concepts.{ frontDoor }

@row
shape frontDoor frontDoorFull {
  row.id
  reservedName
  accountId
  status
}
`)},
		"queries.memql": {Data: []byte(`use doorstest.concepts.{ frontDoor }
use doorstest.shapes.{ frontDoorFull }

query frontDoor accountFrontDoorsOpen {
  filter  row => row.status != "removed"
  shape   frontDoorFull
}
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })

	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cluster := newStandingCluster(t)
	const page = "https://app.example.test"
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":               "memql",
		"MEMQL_SERVER_ALLOWED_ORIGINS":     page,
		"MEMQL_DATABASE_DSN":               dbtest.EmptyDatabase(t, "an API node with a door"),
		"MEMQL_DEPLOY_PROVIDER":            "docker-local",
		"MEMQL_IDENTITY_ENABLED":           "true",
		"MEMQL_IDENTITY_BASE_URL":          "",
		"MEMQL_IDENTITY_VERIFIER_BASE_URL": cluster.feedURL,
		"MEMQL_IDENTITY_VERIFIER_AUDIENCE": "memql",
		"MEMQL_ASSISTANT_DOOR_URL":         exampleDoor,
	} {
		t.Setenv(name, value)
	}
	nodeEnv(t, "bff", loopbackAddress(t))

	RegisterWiring("assistant-door", func(w *Wiring) error {
		path, on := w.DoorPath()
		if !on {
			return nil
		}
		if err := w.Handle(Route{Pattern: "GET /notices/{id}", Surface: SignedIn, Handler: answersOK}); err != nil {
			return err
		}
		return w.Handle(Route{Pattern: "POST " + path, Surface: AssistantDoor, Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			// A call that takes longer than the server's write deadline moves it.
			if err := http.NewResponseController(rw).SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
				http.Error(rw, err.Error(), http.StatusTeapot)
				return
			}
			who, _ := AssistantFrom(r.Context())
			_ = json.NewEncoder(rw).Encode(who)
		})})
	})
	t.Cleanup(func() { unregisterWiring("assistant-door") })

	api, log := startNodeLogging(t, ctx, "API", buildAPINode)
	require.NoError(t, api.engine.ReloadCapabilityCatalog(ctx))
	n := &doorNode{standingNode: &standingNode{app: api, db: api.BunDB(), store: &identity.Store{Engine: api.engine, Logger: api.Logger}}, cluster: cluster}
	n.user = n.person(t, "admin")
	n.connect(t, "s1", n.user)

	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	send := func(t *testing.T, method, host, path, token string, origin ...string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, "http://"+api.httpServer.Address()+path, strings.NewReader("{}"))
		require.NoError(t, err)
		req.Host = host
		if token != "" {
			carryInHeader(req, token)
		}
		if len(origin) > 0 {
			req.Header["Origin"] = origin
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, resp.Header, string(body)
	}
	const document = "/.well-known/oauth-protected-resource/mcp"

	t.Run("the document, once the node knows where people sign in", func(t *testing.T) {
		code, _, body := send(t, http.MethodGet, "api.example.test", document, "")
		require.Equal(t, http.StatusServiceUnavailable, code, body)
		// Nothing is set in the environment, so it comes from the settings the
		// owner saved, and a caller with no credential is told it.
		require.NoError(t, n.store.PersistClusterSettings(standingWriter(), identity.ClusterSettingsRow{ClusterDomain: "example.test"}))
		code, header, body := send(t, http.MethodGet, "api.example.test", document, "")
		require.Equal(t, http.StatusOK, code, body)
		require.Equal(t, "application/json", header.Get("Content-Type"))
		require.JSONEq(t, `{"resource":"https://api.example.test/mcp","authorization_servers":["https://identity.example.test"],"bearer_methods_supported":["header"]}`, body)
	})

	good := n.token(t, nil)
	t.Run("the door", func(t *testing.T) {
		code, header, body := send(t, http.MethodPost, "api.example.test", "/mcp", "")
		require.Equal(t, http.StatusUnauthorized, code, body)
		require.Equal(t, examplePointer, header.Get("WWW-Authenticate"))
		code, _, body = send(t, http.MethodPost, "api.example.test:8443", "/mcp", good)
		require.Equal(t, http.StatusOK, code, body)
		var who Assistant
		require.NoError(t, json.Unmarshal([]byte(body), &who))
		require.Equal(t, n.user, who.UserID)
		require.Equal(t, "helper", who.Label)
		// Inside, the app's own routes decide: it takes no other method.
		code, _, _ = send(t, http.MethodGet, "api.example.test", "/mcp", good)
		require.Equal(t, http.StatusMethodNotAllowed, code)
		// A browser's preflight is answered by the server, on every route, and
		// reaches neither the check nor the app.
		code, _, body = send(t, http.MethodOptions, "api.example.test", "/mcp", "")
		require.Equal(t, http.StatusNoContent, code)
		require.Empty(t, body)
	})

	// Which pages may ask is what the node's server tells their browsers. The
	// right token does not help another page.
	t.Run("a page from elsewhere", func(t *testing.T) {
		for origin, want := range map[string]int{
			"https://api.example.test": http.StatusOK,
			page:                       http.StatusOK,
			"https://elsewhere.test":   http.StatusForbidden,
			"null":                     http.StatusForbidden,
		} {
			code, header, body := send(t, http.MethodPost, "api.example.test", "/mcp", good, origin)
			require.Equal(t, want, code, "%s: %s", origin, body)
			require.Equal(t, origin == page, header.Get("Access-Control-Allow-Origin") != "", origin)
		}
	})

	t.Run("a live front door is a row", func(t *testing.T) {
		// Written before anybody asks for the host: the engine reads the live
		// ones at most once a minute.
		const host = "api.memql.acme.test"
		writer, err := memql.ContextAsInstance(ctx, "system:app:assistant-door")
		require.NoError(t, err)
		_, err = api.engine.Execute(auth.ContextWithInternalOrigin(writer),
			`insert("v1:doorstest:frontDoor", id="d1", payload={"reservedName":"memql.acme.test","accountId":"v1:accounts:account:a2","status":"live"})`)
		require.NoError(t, err)
		code, _, body := send(t, http.MethodGet, host, document, "")
		require.Equal(t, http.StatusOK, code, body)
		require.Contains(t, body, clientDoor)
		code, header, _ := send(t, http.MethodPost, host, "/mcp", good)
		require.Equal(t, http.StatusUnauthorized, code)
		require.Equal(t, clientPointer, header.Get("WWW-Authenticate"))
		code, _, body = send(t, http.MethodPost, host, "/mcp", n.token(t, func(in *identity.AssistantIssueInput) { in.Door, in.Account = clientDoor, "a2" }))
		require.Equal(t, http.StatusOK, code, body)
		for _, other := range []string{"api.ghost.test", "app.memql.acme.test", host + ":9999:1", host + ".."} {
			code, header, _ := send(t, http.MethodPost, other, "/mcp", good)
			require.Equal(t, http.StatusNotFound, code, "%s: %s", other, header.Get("WWW-Authenticate"))
			require.Empty(t, header.Get("WWW-Authenticate"), other)
			code, _, body := send(t, http.MethodGet, other, document, "")
			require.Equal(t, http.StatusNotFound, code, "%s: %s", other, body)
		}
	})

	// The one route this adds to what the node answers with no credential is
	// the document's, and the door's token opens no other route.
	t.Run("nothing else is open", func(t *testing.T) {
		declared := verifier.MiddlewareOptions{PublicPaths: server.PublicPaths(), SelfAuthenticatedPaths: server.SelfAuthenticatedPaths()}.OpenPaths()
		wildcard := regexp.MustCompile(`\{[^}]+\}`)
		open := map[string]bool{}
		gated := 0
		for _, pattern := range slices.Concat(api.registeredRoutes, api.middlewareRoutes) {
			method, host, path := splitPattern(pattern)
			if method == "" {
				method = http.MethodPost
			}
			require.Empty(t, host, pattern)
			path = wildcard.ReplaceAllString(path, "x")
			if slices.ContainsFunc(declared, func(p string) bool { return path == p || strings.HasPrefix(path, p+"/") }) {
				continue
			}
			if code, _, _ := send(t, method, "api.example.test", path, ""); code != http.StatusUnauthorized {
				open[pattern] = true
				continue
			}
			gated++
			if path == "/mcp" {
				continue
			}
			code, _, body := send(t, method, "api.example.test", path, good)
			require.Equal(t, http.StatusUnauthorized, code, "%s: %s", pattern, body)
			require.Contains(t, body, `"code":"caller_class_rejected"`, pattern)
		}
		require.Equal(t, []string{"GET /.well-known/oauth-protected-resource/"}, slices.Collect(maps.Keys(open)))
		require.GreaterOrEqual(t, gated, 4, "the door, the app's own route, the gateway and the WebSocket bridge")
	})
	require.Empty(t, log.linesWith(good), "the token was written to the node's log")
}
