package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/frontdoor"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/component/server"
	"github.com/MemQL/Engine/core/publicerror"
)

// assistant_door_test.go -- where a node's door is, what may be served there,
// and the document that tells an assistant how to get in. Who gets in is
// tested over real rows, in assistant_door_db_test.go.

// exampleDoor is the address of the made-up instance's door, and
// exampleSignIn its sign-in node's.
const (
	exampleDoor   = "https://api.example.test/mcp"
	exampleSignIn = "https://identity.example.test"
)

var answersOK = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

// apiNodeWithDoor is an API node whose door is at address, "" for none, with
// no database.
func apiNodeWithDoor(t *testing.T, address string) (*App, *Wiring) {
	t.Helper()
	a, w := wiringOn(t, node.NodeTypeBFF)
	a.openAssistantDoor(address)
	return a, w
}

// standInLiveDoor makes reserved the name of account's live front door. It
// answers as the engine's own lookup does: for the app. host of the name as
// well as its api. host.
func standInLiveDoor(a *App, reserved, account string) {
	a.assistantDoor.accountAt = func(_ context.Context, host string) (string, error) {
		for _, role := range []frontdoor.AccountRole{frontdoor.AccountRoleAPI, frontdoor.AccountRoleApp} {
			if name, ok := frontdoor.AccountReservedNameFromHost(host, role); ok && name == reserved {
				return account, nil
			}
		}
		return "", nil
	}
}

// askNode sends one request to host through the node's sign-in check and its
// routes, as its HTTP server does.
func askNode(a *App, method, host, path string, dress ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Host = host
	for _, fn := range dress {
		fn(req)
	}
	rec := httptest.NewRecorder()
	a.identityHTTPMiddleware()(a.mux).ServeHTTP(rec, req)
	return rec
}

func TestHandleTakesADoorOnlyAtTheDoorPath(t *testing.T) {
	_, w := apiNodeWithDoor(t, exampleDoor)
	path, on := w.DoorPath()
	require.True(t, on)
	require.Equal(t, "/mcp", path)
	require.NoError(t, w.Handle(Route{Pattern: "/mcp", Surface: AssistantDoor, Handler: answersOK}))

	a, w := apiNodeWithDoor(t, exampleDoor)
	require.NoError(t, w.Handle(Route{Pattern: "POST /mcp", Surface: AssistantDoor, Handler: answersOK}))
	require.NoError(t, w.Handle(Route{Pattern: "GET /mcp", Surface: AssistantDoor, Handler: answersOK}))
	mounted := len(a.registeredRoutes)
	for _, pattern := range []string{
		"/other", "/memql/query", "POST /other", "/mcp/", "/mcp/{id}", "/mcp/{$}", "/{any}", "/{any...}", "/",
		"/%6dcp", "/MCP", "api.example.test/mcp", "DELETE api.example.test/mcp", "DELETE HEAD /mcp", "mcp",
	} {
		err := w.Handle(Route{Pattern: pattern, Surface: AssistantDoor, Handler: answersOK})
		require.ErrorContains(t, err, pattern, "a door was mounted there")
		require.ErrorContains(t, err, "/mcp and nowhere else")
	}
	require.Len(t, a.registeredRoutes, mounted, "a refused route was recorded")

	for name, tc := range map[string]struct {
		w    *Wiring
		says string
	}{
		"an app's own node": {func() *Wiring { _, w := wiringOn(t, "notices"); return w }(), "the API node"},
		"assistants off":    {func() *Wiring { _, w := apiNodeWithDoor(t, ""); return w }(), "MEMQL_ASSISTANT_DOOR_URL"},
	} {
		t.Run(name, func(t *testing.T) {
			path, on := tc.w.DoorPath()
			require.False(t, on)
			require.Empty(t, path)
			require.ErrorContains(t, tc.w.Handle(Route{Pattern: "/mcp", Surface: AssistantDoor, Handler: answersOK}), tc.says)
		})
	}
}

func TestProtectedResourceDocument(t *testing.T) {
	t.Setenv("MEMQL_IDENTITY_BASE_URL", exampleSignIn)
	a, _ := apiNodeWithDoor(t, exampleDoor)
	standInLiveDoor(a, "memql.acme.test", "a2")
	const document = "/.well-known/oauth-protected-resource/mcp"
	of := func(resource string) string {
		return `{"resource":"` + resource + `","authorization_servers":["https://identity.example.test"],"bearer_methods_supported":["header"]}` + "\n"
	}

	for host, resource := range map[string]string{
		"api.example.test":         "https://api.example.test/mcp",
		"API.Example.TEST.:8443":   "https://api.example.test/mcp",
		"api.memql.acme.test":      "https://api.memql.acme.test/mcp",
		"API.memql.ACME.test.:443": "https://api.memql.acme.test/mcp",
	} {
		rec := askNode(a, http.MethodGet, host, document)
		require.Equal(t, http.StatusOK, rec.Code, "%s: %s", host, rec.Body)
		require.Equal(t, "application/json", rec.Header().Get("Content-Type"), host)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"), host)
		require.Equal(t, of(resource), rec.Body.String(), host)
	}

	for _, tc := range []struct{ name, host, path string }{
		{"a host with no door", "api.ghost.test", document},
		{"the app. host of a live front door", "app.memql.acme.test", document},
		{"the name of a live front door alone", "memql.acme.test", document},
		{"no host", "", document},
		{"another path", "api.example.test", "/.well-known/oauth-protected-resource/other"},
		{"a path under the door's", "api.example.test", document + "/deeper"},
		{"no path", "api.example.test", "/.well-known/oauth-protected-resource/"},
		{"a live front door's host with two ports", "api.memql.acme.test:9999:1", document},
		{"a live front door's host with two dots", "api.memql.acme.test..", document},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := askNode(a, http.MethodGet, tc.host, tc.path)
			require.Equal(t, http.StatusNotFound, rec.Code, rec.Body)
			require.NotContains(t, rec.Body.String(), "resource")
		})
	}

	// A node without a door says nothing of doors. These addresses are to it what
	// every address is that it does not know.
	t.Run("assistants off", func(t *testing.T) {
		off, _ := apiNodeWithDoor(t, "")
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			for _, path := range []string{"/nowhere", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/", document} {
				rec := askNode(off, method, "api.example.test", path)
				require.Equal(t, http.StatusUnauthorized, rec.Code, "%s %s", method, path)
				require.Equal(t, http.Header{"Content-Type": {"application/json"}}, rec.Header(), "%s %s", method, path)
				require.Contains(t, rec.Body.String(), `"code":"unauthenticated"`, "%s %s", method, path)
			}
		}
	})

	// An address of a sign-in node nobody configured is not made up, and not
	// left empty for a client to resolve against something.
	t.Run("no sign-in address", func(t *testing.T) {
		t.Setenv("MEMQL_IDENTITY_BASE_URL", "")
		var log strings.Builder
		a, _ := apiNodeWithDoor(t, exampleDoor)
		a.Logger = slog.New(slog.NewTextHandler(&log, nil))
		rec := askNode(a, http.MethodGet, "api.example.test", document)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body)
		require.NotContains(t, rec.Body.String(), "authorization_servers")
		require.Contains(t, log.String(), "MEMQL_IDENTITY_BASE_URL")
	})
}

// EVERY REQUEST TO THE DOOR'S PATH MEETS THE DOOR'S CHECK: whatever its method,
// however the path is spelled, and whether or not an app is there to answer.
// These have no credential, so what each gets is the 401 and its pointer.
func TestTheDoorsPathIsGuardedHoweverItIsAsked(t *testing.T) {
	empty, _ := apiNodeWithDoor(t, exampleDoor)
	mounted, w := apiNodeWithDoor(t, exampleDoor)
	require.NoError(t, w.Handle(Route{Pattern: "POST /mcp", Surface: AssistantDoor, Handler: answersOK}))
	const pointer = `Bearer resource_metadata="https://api.example.test/.well-known/oauth-protected-resource/mcp"`

	for _, tc := range []struct {
		name string
		a    *App
	}{{"with an app that answers POST", mounted}, {"with no app", empty}} {
		for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodHead, http.MethodDelete, "BREW"} {
			for _, path := range []string{"/mcp", "/%6dcp", "/mcp?token=x"} {
				rec := askNode(tc.a, method, "api.example.test", path)
				require.Equal(t, http.StatusUnauthorized, rec.Code, "%s: %s %s", tc.name, method, path)
				require.Equal(t, []string{pointer}, rec.Header().Values("WWW-Authenticate"), "%s: %s %s", tc.name, method, path)
			}
		}
	}
	// A spelling the routes redirect to the door is asked for a token first.
	rec := askNode(mounted, http.MethodPost, "api.example.test", "//mcp")
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, pointer, rec.Header().Get("WWW-Authenticate"))

	// The answer is the server's own envelope and says no more than that.
	var body map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, "unauthenticated", body["code"])
	require.Equal(t, publicerror.Message, body["message"])
	require.True(t, publicerror.IsRef(body["error_id"]), body["error_id"])
}

// A HOST THE REQUEST NAMES IS LOOKED UP, NEVER REPEATED. What a 401 points to
// is the configured address, or the live front door's own name. One port and
// one trailing dot are read off a host; one with more names no door.
func TestThePointerIsNeverBuiltFromTheRequest(t *testing.T) {
	a, _ := apiNodeWithDoor(t, exampleDoor)
	standInLiveDoor(a, "memql.acme.test", "a2")
	for host, pointer := range map[string]string{
		"API.EXAMPLE.TEST:9999":     `Bearer resource_metadata="https://api.example.test/.well-known/oauth-protected-resource/mcp"`,
		"api.example.test.":         `Bearer resource_metadata="https://api.example.test/.well-known/oauth-protected-resource/mcp"`,
		"API.MEMQL.ACME.TEST.:9999": `Bearer resource_metadata="https://api.memql.acme.test/.well-known/oauth-protected-resource/mcp"`,
	} {
		rec := askNode(a, http.MethodPost, host, "/mcp", func(r *http.Request) {
			r.Header.Set("X-Forwarded-Host", "api.other.test")
			r.Header.Set("Forwarded", "host=api.other.test")
		})
		require.Equal(t, http.StatusUnauthorized, rec.Code, host)
		require.Equal(t, pointer, rec.Header().Get("WWW-Authenticate"), host)
	}
	for _, host := range []string{
		"", "api.ghost.test", "app.memql.acme.test", "id.memql.acme.test", "memql.acme.test", "example.test", "api.example.test.other.test", "xapi.example.test",
		"api.memql.acme.test:9999:1", "api.memql.acme.test:other.test:1", "api.memql.acme.test..", "api.memql.acme.test.:9999:1",
		"api.example.test:9999:1", "api.example.test..",
	} {
		rec := askNode(a, http.MethodPost, host, "/mcp")
		require.Equal(t, http.StatusNotFound, rec.Code, "%q", host)
		require.Empty(t, rec.Header().Values("WWW-Authenticate"), "%q", host)
	}
}

// NOT READ IS NOT "NO DOOR". While the node cannot read which front doors are live, a
// host that would be one's is answered with a 503 and when to ask again, at the door and
// for its document: a client may take a 404 for gone. The instance's own door is the
// node's to know, and so is a host that could be no door.
func TestAFrontDoorThatCannotBeLookedUpIsNotSaidToBeGone(t *testing.T) {
	t.Setenv("MEMQL_IDENTITY_BASE_URL", exampleSignIn)
	const document = "/.well-known/oauth-protected-resource/mcp"
	a, _ := apiNodeWithDoor(t, exampleDoor)
	a.assistantDoor.accountAt = func(context.Context, string) (string, error) { return "", errors.New("the list is locked") }
	for _, asked := range []struct{ method, path string }{{http.MethodPost, "/mcp"}, {http.MethodGet, document}} {
		var log strings.Builder
		a.Logger = slog.New(slog.NewTextHandler(&log, nil))
		rec := askNode(a, asked.method, "api.memql.acme.test", asked.path)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s: %s", asked.path, rec.Body)
		require.Equal(t, "1", rec.Header().Get("Retry-After"), asked.path)
		require.Empty(t, rec.Header().Values("WWW-Authenticate"), asked.path)
		var body map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		require.Equal(t, "door_check_unavailable", body["code"], asked.path)
		require.Equal(t, 1, strings.Count(log.String(), "\n"), log.String())
		for _, part := range []string{body["error_id"], "the list is locked", "api.memql.acme.test"} {
			require.Contains(t, log.String(), part)
		}

		require.Equal(t, http.StatusNotFound, askNode(a, asked.method, "app.memql.acme.test", asked.path).Code, asked.path)
	}
	require.Equal(t, http.StatusUnauthorized, askNode(a, http.MethodPost, "api.example.test", "/mcp").Code)
	require.Equal(t, http.StatusOK, askNode(a, http.MethodGet, "api.example.test", document).Code)
}

// A BROWSER NAMES THE PAGE A REQUEST IS FROM, and a program names none. A page
// may ask at the door when it is of the door's own origin, or of one that the
// node's CORS rule allows. Any other is refused before its token is looked at,
// so these, which have none, get a 401 only where the page may ask.
func TestTheDoorRefusesAPageFromElsewhere(t *testing.T) {
	const page, elsewhere = "https://app.example.test", "https://elsewhere.test"
	nodeAllowing := func(origins ...string) *App {
		a, _ := apiNodeWithDoor(t, exampleDoor)
		standInLiveDoor(a, "memql.acme.test", "a2")
		httpServer, err := server.NewServer(server.WithAllowedOrigins(origins...))
		require.NoError(t, err)
		a.httpServer = httpServer
		return a
	}
	// A node whose settings list no origin allows every one.
	listing, open := nodeAllowing(page), nodeAllowing()

	const own, client, nowhere = "api.example.test", "api.memql.acme.test", "api.ghost.test"
	const asked, refused, noDoor = http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound
	for _, tc := range []struct {
		name, host    string
		origins       []string
		listing, open int
	}{
		{"no origin", own, nil, asked, asked},
		{"the door's own", own, []string{"https://api.example.test"}, asked, asked},
		{"one the node lists", own, []string{page}, asked, asked},
		{"a front door's own", client, []string{"https://api.memql.acme.test"}, asked, asked},
		{"one the node lists, at a front door", client, []string{page}, asked, asked},
		{"another", own, []string{elsewhere}, refused, asked},
		{"another, at a front door", client, []string{elsewhere}, refused, asked},
		{"one the browser keeps to itself", own, []string{"null"}, refused, asked},
		{"the door's host without encryption", own, []string{"http://api.example.test"}, refused, asked},
		{"the door's host at another port", own, []string{"https://api.example.test:8443"}, refused, asked},
		{"a front door's, at the instance's own", own, []string{"https://api.memql.acme.test"}, refused, asked},
		{"the instance's own, at a front door", client, []string{"https://api.example.test"}, refused, asked},
		{"two, and the second is another", own, []string{page, elsewhere}, refused, asked},
		{"two, and the first is another", own, []string{elsewhere, page}, refused, asked},
		{"an empty one", own, []string{""}, refused, refused},
		{"another, where there is no door", nowhere, []string{elsewhere}, noDoor, noDoor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, node := range []struct {
				a    *App
				code int
			}{{listing, tc.listing}, {open, tc.open}} {
				var log strings.Builder
				node.a.Logger = slog.New(slog.NewTextHandler(&log, nil))
				rec := askNode(node.a, http.MethodPost, tc.host, "/mcp", func(r *http.Request) { r.Header["Origin"] = tc.origins })
				require.Equal(t, node.code, rec.Code, rec.Body)
				if node.code != refused {
					continue
				}
				require.Empty(t, rec.Header().Values("WWW-Authenticate"), "a token does not help a page from elsewhere")
				require.Contains(t, rec.Body.String(), `"code":"origin_not_allowed"`)
				require.Contains(t, log.String(), "origin=")
			}
		})
	}
}

// A door on one machine, for whoever is building such an app: the address
// keeps its scheme and its port, and the request's port is not compared.
func TestADoorOnLoopbackKeepsItsPort(t *testing.T) {
	t.Setenv("MEMQL_IDENTITY_BASE_URL", exampleSignIn)
	for _, origin := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"} {
		a, _ := apiNodeWithDoor(t, origin+"/mcp")
		for _, host := range []string{strings.TrimPrefix(origin, "http://"), strings.TrimSuffix(strings.TrimPrefix(origin, "http://"), ":8080")} {
			rec := askNode(a, http.MethodPost, host, "/mcp")
			require.Equal(t, http.StatusUnauthorized, rec.Code, "%s at %s", origin, host)
			require.Equal(t, `Bearer resource_metadata="`+origin+`/.well-known/oauth-protected-resource/mcp"`, rec.Header().Get("WWW-Authenticate"))
		}
	}
}

// hostName reads a host as component/frontdoor does, whose rule for a live
// front door's host is the one the door's own address is compared by.
func TestAHostIsReadAsTheFrontDoorsRead(t *testing.T) {
	for _, host := range []string{
		"api.example.test", "API.Example.Test", "api.example.test.", "api.example.test:443", "api.example.test.:443",
		" api.example.test ", "api.example.test..", "api.example.test:", "api.example.test:1:2", "xapi.example.test", "example.test",
	} {
		name, ok := frontdoor.AccountReservedNameFromHost(host, frontdoor.AccountRoleAPI)
		require.Equal(t, ok, strings.HasPrefix(hostName(host), "api."), "%q", host)
		if ok {
			require.Equal(t, frontdoor.AccountRoleHost(frontdoor.AccountRoleAPI, name), hostName(host), "%q", host)
		}
	}
	require.Equal(t, "[::1]", hostName("[::1]:8080"))
	require.Equal(t, "[::1]", hostName("[::1]"))
	require.Empty(t, hostName(""))
}

// A DOOR IS SERVED ONLY WHERE NOTHING ELSE IS. The door's own check lets
// nobody round it, but a path the node leaves open, or one another route
// answers, is a wrong address: the node says so and does not start.
func TestADoorPathInUseStopsTheNode(t *testing.T) {
	route := func(pattern string) Route { return Route{Pattern: pattern, Surface: SignedIn, Handler: answersOK} }
	for _, tc := range []struct {
		name, path string
		others     []Route  // another app's routes on the node
		doors      []string // the patterns an app serves the door with, none for no app
		says       string
	}{
		{name: "a public path", path: "/auth/login", says: "/auth/login"},
		{name: "under a public path", path: "/auth/login/mcp", doors: []string{"/auth/login/mcp"}, says: "/auth/login"},
		{name: "deep under a public path", path: "/api/concepts/a/b/mcp", says: "/api/concepts"},
		{name: "the health probe", path: "/health", doors: []string{"POST /health"}, says: "/health"},
		{name: "under the liveness probe", path: "/healthz/mcp", says: "/healthz"},
		{name: "the readiness probe", path: "/readyz", says: "/readyz"},
		{name: "a self-authenticated path", path: "/inbound/mcp", doors: []string{"/inbound/mcp"}, says: "/inbound"},
		{name: "deep under a self-authenticated path", path: "/inbound/a/mcp", says: "/inbound"},
		{name: "a path the gateway takes", path: "/assistants/memql/query", doors: []string{"POST /assistants/memql/query"}, says: memqlgrpc.GatewayPath},
		{name: "the document's own path", path: "/.well-known/oauth-protected-resource/mcp", doors: []string{"POST /.well-known/oauth-protected-resource/mcp"}, says: "GET /.well-known/oauth-protected-resource/"},
		{name: "an engine route", path: "/engine-only", says: "GET /engine-only"},
		{name: "another app's route for one method", path: "/mcp", others: []Route{route("GET /mcp")}, doors: []string{"/mcp"}, says: "GET /mcp"},
		{name: "another app's route on one host", path: "/mcp", others: []Route{route("api.memql.acme.test/mcp")}, doors: []string{"/mcp"}, says: "api.memql.acme.test/mcp"},
		{name: "another app's wildcard, for the methods the door leaves", path: "/mcp", others: []Route{route("/{page}")}, doors: []string{"POST /mcp"}, says: "/{page}"},
		{name: "another app's wildcard, for a method no route names", path: "/mcp", others: []Route{route("/{page}")}, doors: []string{"GET /mcp", "POST /mcp"}, says: "/{page}"},
		{name: "another app's route where no app serves the door", path: "/mcp", others: []Route{route("/mcp")}, says: "/mcp"},

		{name: "a path of its own", path: "/mcp", doors: []string{"/mcp"}},
		{name: "a path of its own, for one method", path: "/mcp", doors: []string{"POST /mcp"}},
		{name: "a path of its own that no app serves", path: "/mcp"},
		{name: "beside other routes", path: "/mcp", others: []Route{route("GET /notices/{id}"), route("/mcp/{id}"), route("/mcp2")}, doors: []string{"/mcp"}},
		{name: "a wildcard the door takes precedence over", path: "/mcp", others: []Route{route("/{page}")}, doors: []string{"/mcp"}},
		{name: "a path that only begins like an open one", path: "/healthzone/mcp", doors: []string{"/healthzone/mcp"}},
		{name: "above an open path", path: "/auth", doors: []string{"/auth"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, fatals := newSurfaceWiringApp(t)
			a.mux = http.NewServeMux()
			a.nodeType = node.NodeTypeBFF
			a.identityVerifier = &verifier.Verifier{}
			a.middlewareRoutes = memqlgrpc.InterceptedPaths()
			a.openAssistantDoor("https://api.example.test" + tc.path)
			a.handleRoute("GET /engine-only", answersOK)
			w := &Wiring{app: a, name: "notices"}
			for _, other := range tc.others {
				require.NoError(t, w.Handle(other))
			}
			for _, door := range tc.doors {
				require.NoError(t, w.Handle(Route{Pattern: door, Surface: AssistantDoor, Handler: answersOK}))
			}
			require.Empty(t, *fatals)

			a.createHTTPServer()

			if tc.says == "" {
				require.Empty(t, *fatals)
				return
			}
			require.Len(t, *fatals, 1)
			require.Contains(t, (*fatals)[0], "https://api.example.test"+tc.path, "the message does not name the address")
			require.Contains(t, (*fatals)[0], tc.says)
		})
	}
}

// THE DOOR GOES BY THE CORS RULE OF THE NODE'S SERVER, which allows every page until
// somebody says which ones. A node that starts so says it, once.
func TestANodeWarnsOfADoorThatAnyPageMayAskAt(t *testing.T) {
	for name, tc := range map[string]struct {
		door, origins string
		warnings      int
	}{
		"no list":                  {exampleDoor, "", 1},
		"a list with every origin": {exampleDoor, "https://board.example.test, *", 1},
		"a list":                   {exampleDoor, "https://board.example.test, null", 0},
		"no list and no door":      {"", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("MEMQL_SERVER_ALLOWED_ORIGINS", tc.origins)
			a, fatals := newSurfaceWiringApp(t)
			var log bytes.Buffer
			a.Logger = slog.New(slog.NewTextHandler(&log, nil))
			a.mux = http.NewServeMux()
			a.identityVerifier = &verifier.Verifier{}
			a.overrides.NewHTTPServer = server.NewServer
			a.openAssistantDoor(tc.door)

			a.createHTTPServer()

			require.Empty(t, *fatals)
			require.Equal(t, tc.warnings, strings.Count(log.String(), "level=WARN"), log.String())
			if tc.warnings > 0 {
				require.Contains(t, log.String(), "MEMQL_SERVER_ALLOWED_ORIGINS")
				require.Contains(t, log.String(), "address="+exampleDoor)
			}
		})
	}
}

// The gateway takes a request ahead of the routes, by a rule of its own. So the
// start check is held to what the gateway does, and not to a copy of the rule.
func TestADoorWhereTheGatewayAnswersIsRefused(t *testing.T) {
	gateway, err := memqlgrpc.NewGateway(memqlgrpc.GatewayOptions{Logger: discardLogger(), Endpoint: "127.0.0.1:1"})
	require.NoError(t, err)
	t.Cleanup(gateway.Close)
	refused := 0
	for _, path := range []string{
		"/MEMQL/Query", "/Memql/query", "/assist/memql/query", "/a/b/memql/query",
		"/assist/MEMQL/Query", "/assist/memql/queries", "/xmemql/query", "/memql-query", "/mcp",
	} {
		passed := false
		gateway.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed = true })).
			ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, nil))

		a, _ := apiNodeWithDoor(t, "https://api.example.test"+path)
		a.middlewareRoutes = memqlgrpc.InterceptedPaths()
		err := a.checkDoorPath()
		if passed {
			require.NoError(t, err, path)
			continue
		}
		refused++
		require.ErrorContains(t, err, "https://api.example.test"+path, "the gateway answers at %s, and the node starts", path)
		require.ErrorContains(t, err, memqlgrpc.GatewayPath)
	}
	require.Equal(t, 4, refused, "how many of these the gateway takes")
}

// THE ADDRESS IS READ ONCE, WHEN THE API NODE STARTS, and no other node reads
// it. One the node cannot use stops it there, in a message naming the setting.
func TestTheAPINodeReadsTheDoorAddressAtItsStart(t *testing.T) {
	keepProcessState(t)
	t.Cleanup(func() { metrics.SetAuthEnabled(true) })
	cluster := newStandingCluster(t)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", cluster.feedURL)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", exampleSignIn)
	const setting = "MEMQL_ASSISTANT_DOOR_URL"
	const document = "/.well-known/oauth-protected-resource/mcp"

	start := func(t *testing.T, door, authentication string, nodeType node.NodeType) (*App, []string) {
		t.Helper()
		t.Setenv(setting, door)
		t.Setenv("MEMQL_IDENTITY_ENABLED", authentication)
		var fatals []string
		a := newApp(discardLogger(), "test", Overrides{
			LoadServiceEnvOpt: func() (ServiceEnvOptions, error) { return ServiceEnvOptions{}, nil },
			FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
				for _, arg := range args {
					if err, ok := arg.(error); ok {
						msg += " " + err.Error()
					}
				}
				fatals = append(fatals, msg)
			},
		})
		a.nodeType, a.appNode = nodeType, nodeType != node.NodeTypeBFF
		a.configAndAuth()
		return a, fatals
	}

	t.Run("set", func(t *testing.T) {
		a, fatals := start(t, " "+exampleDoor+" ", "true", node.NodeTypeBFF)
		require.Empty(t, fatals)
		t.Setenv(setting, "https://api.example.test/elsewhere")
		path, on := (&Wiring{app: a}).DoorPath()
		require.True(t, on)
		require.Equal(t, "/mcp", path)
		require.Equal(t, http.StatusOK, askNode(a, http.MethodGet, "api.example.test", document).Code)
	})
	t.Run("not set", func(t *testing.T) {
		a, fatals := start(t, "", "true", node.NodeTypeBFF)
		require.Empty(t, fatals)
		_, on := (&Wiring{app: a}).DoorPath()
		require.False(t, on)
		require.Equal(t, http.StatusUnauthorized, askNode(a, http.MethodGet, "api.example.test", document).Code)
		// What was the door's path is any other path: refused, and with no pointer.
		rec := askNode(a, http.MethodPost, "api.example.test", "/mcp")
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Empty(t, rec.Header().Values("WWW-Authenticate"))
	})
	for _, authentication := range []string{"true", "false"} {
		t.Run("refused, with authentication "+authentication, func(t *testing.T) {
			for _, door := range []string{"http://api.example.test/mcp", "https://api.example.test", "https://api.example.test/memql/query", "/mcp"} {
				a, fatals := start(t, door, authentication, node.NodeTypeBFF)
				require.Len(t, fatals, 1, door)
				require.Contains(t, fatals[0], setting, door)
				require.Contains(t, fatals[0], door)
				require.Nil(t, a.assistantDoor)
			}
		})
	}
	// With authentication switched off there is nothing to check a token with,
	// so there is no door.
	t.Run("set, with authentication switched off", func(t *testing.T) {
		a, fatals := start(t, exampleDoor, "false", node.NodeTypeBFF)
		require.Empty(t, fatals)
		w := &Wiring{app: a}
		_, on := w.DoorPath()
		require.False(t, on)
		require.ErrorContains(t, w.Handle(Route{Pattern: "/mcp", Surface: AssistantDoor, Handler: answersOK}), "authentication is switched off")
		rec := httptest.NewRecorder()
		a.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://api.example.test"+document, nil))
		require.Equal(t, http.StatusNotFound, rec.Code)
	})
	t.Run("on an app's own node", func(t *testing.T) {
		for _, door := range []string{exampleDoor, "not an address"} {
			a, fatals := start(t, door, "true", "notices")
			require.Empty(t, fatals, door)
			_, on := (&Wiring{app: a}).DoorPath()
			require.False(t, on)
			// The node does not have the document either: a caller with no
			// credential is asked for one, as on any path it does not know.
			require.Equal(t, http.StatusUnauthorized, askNode(a, http.MethodGet, "api.example.test", document).Code)
		}
	})
}

func TestAssistantFromKnowsAnAssistantOnly(t *testing.T) {
	_, ok := AssistantFrom(context.Background())
	require.False(t, ok)
	person := verifier.AttachToContext(context.Background(), &verifier.VerifiedClaims{
		Class: verifier.ClassUser, UserId: "v1:identity:user:u", SessionId: "s1", Name: "Ana",
	})
	_, ok = AssistantFrom(person)
	require.False(t, ok, "a person signed in is not an assistant")
}
