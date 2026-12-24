package app

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/identity/verifier"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/node"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// wiringOn is a wiring for an app on a node of the given type, with a mux, a
// bus and a sign-in check, and no database.
func wiringOn(t *testing.T, nodeType node.NodeType) (*App, *Wiring) {
	t.Helper()
	bus := events.NewBus()
	t.Cleanup(bus.Close)
	a := &App{
		Logger:           discardLogger(),
		mux:              http.NewServeMux(),
		nodeType:         nodeType,
		appNode:          nodeType != node.NodeTypeBFF,
		identityVerifier: &verifier.Verifier{},
		eventBus:         bus,
	}
	return a, &Wiring{app: a, name: "notices"}
}

func TestRegisterWiringRefusesAProgrammingError(t *testing.T) {
	wire := func(*Wiring) error { return nil }
	RegisterWiring("notices", wire)
	t.Cleanup(func() { unregisterWiring("notices") })

	for _, tc := range []struct {
		name, app string
		wire      func(*Wiring) error
		want      string
	}{
		{"an empty name", " ", wire, "empty app name"},
		{"no wiring", "posts", nil, "nil wiring for posts"},
		{"a name registered twice", "notices", wire, "notices is already registered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				msg, _ := recover().(string)
				require.Contains(t, msg, tc.want)
			}()
			RegisterWiring(tc.app, tc.wire)
		})
	}
}

func TestWatchChangesCarriesAnAppsChangesToEveryNode(t *testing.T) {
	const concept = "v1:watchtest:item"
	for _, verb := range []string{"created", "updated"} {
		require.False(t, node.ForwardsGraphEvent(node.GraphEventTopic(verb, concept)),
			"the mesh carries the concept's changes before the app watches them")
	}
	WatchChanges(concept)
	WatchChanges(concept) // twice is once
	for _, verb := range []string{"created", "updated"} {
		require.True(t, node.ForwardsGraphEvent(node.GraphEventTopic(verb, concept)),
			"the mesh does not carry the watched concept's %s changes", verb)
	}
	require.False(t, node.ForwardsGraphEvent(node.GraphEventTopic("created", "v1:watchtest:other")),
		"watching one concept carries another's changes")

	for _, tc := range []struct{ name, concept, want string }{
		{"an engine concept", "v1:identity:session", "belongs to the engine's own domain"},
		{"a name without its version", "watchtest:item", "is not a concept name"},
		{"an empty part", "v1::item", "is not a concept name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				msg, _ := recover().(string)
				require.Contains(t, msg, tc.want)
			}()
			WatchChanges(tc.concept)
		})
	}
}

// TestAnAppsRoutesKeepTheSurfaceTheyDeclare: the node's sign-in check goes by
// the route a request matches. An app's public route answers anyone; its
// signed-in route answers no one without a credential, even under a path the
// engine leaves public; the engine's own routes keep their rules.
func TestAnAppsRoutesKeepTheSurfaceTheyDeclare(t *testing.T) {
	a, w := wiringOn(t, "notices")
	ok := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })
	require.NoError(t, w.Handle(Route{Pattern: "GET /notices/{id}", Surface: Public, Handler: ok}))
	require.NoError(t, w.Handle(Route{Pattern: "POST /notices/{id}", Surface: SignedIn, Handler: ok}))
	require.NoError(t, w.Handle(Route{Pattern: "GET /api/concepts/notices", Surface: SignedIn, Handler: ok}))
	require.NoError(t, w.Handle(Route{Pattern: "GET /{page}", Surface: SignedIn, Handler: ok}))
	a.handleRoute("GET /healthz", ok)
	a.handleRoute("GET /engine-only", ok)
	served := a.identityHTTPMiddleware()(a.mux)

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/notices/n1", http.StatusOK},
		{http.MethodPost, "/notices/n1", http.StatusUnauthorized},
		{http.MethodGet, "/api/concepts/notices", http.StatusUnauthorized},
		{http.MethodGet, "/healthz", http.StatusOK},
		// These are the app's page route, not the probe's.
		{http.MethodGet, "/health", http.StatusUnauthorized},
		{http.MethodGet, "/healthz%2Fnotices", http.StatusUnauthorized},
		{http.MethodGet, "/engine-only", http.StatusUnauthorized},
	} {
		rec := httptest.NewRecorder()
		served.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		require.Equal(t, tc.want, rec.Code, "%s %s with no credential", tc.method, tc.path)
	}
}

func TestTheAPINodeServesNoPublicAppRoute(t *testing.T) {
	_, w := wiringOn(t, node.NodeTypeBFF)
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	err := w.Handle(Route{Pattern: "GET /notices/{id}", Surface: Public, Handler: ok})
	require.ErrorContains(t, err, "the API node serves no public app route")
	require.NoError(t, w.Handle(Route{Pattern: "GET /notices/{id}", Surface: SignedIn, Handler: ok}))
}

func TestHandleRefusesARouteItCannotServe(t *testing.T) {
	a, w := wiringOn(t, "notices")
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	require.NoError(t, w.Handle(Route{Pattern: "GET /notices/{id}", Surface: Public, Handler: ok}))

	for _, tc := range []struct {
		name  string
		route Route
		want  string
	}{
		{"no pattern", Route{Surface: Public, Handler: ok}, "needs a pattern and a handler"},
		{"no handler", Route{Pattern: "GET /posts", Surface: Public}, "needs a pattern and a handler"},
		{"no surface", Route{Pattern: "GET /posts", Handler: ok}, "needs a surface"},
		{"a pattern another route covers", Route{Pattern: "GET /notices/{name}", Surface: Public, Handler: ok}, "GET /notices/{name}"},
		{"a malformed pattern", Route{Pattern: "GET notices", Surface: Public, Handler: ok}, "GET notices"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorContains(t, w.Handle(tc.route), tc.want)
		})
	}
	require.Equal(t, []string{"GET /notices/{id}"}, a.registeredRoutes,
		"the start-up records the route served, and no route refused")

	a.surfaceSealed = true
	require.ErrorContains(t, w.Handle(Route{Pattern: "GET /posts", Surface: Public, Handler: ok}),
		"fixed when its HTTP server was built")
}

func TestAWiringAddsNothingOnceItReturned(t *testing.T) {
	a, w := wiringOn(t, "notices")
	WatchChanges("v1:watchtest:item")
	w.done = true
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	require.ErrorContains(t, w.Handle(Route{Pattern: "GET /posts", Surface: Public, Handler: ok}), "after its wiring returned")
	require.ErrorContains(t, w.AddComponent(newLifetime("a part")), "after its wiring returned")
	require.ErrorContains(t, w.OnChange("v1:watchtest:item", func(context.Context, Change) {}), "after its wiring returned")
	require.Empty(t, a.Dependencies)
}

func TestOnChangeTellsEachChangeUntilTheNodeStops(t *testing.T) {
	a, w := wiringOn(t, "notices")
	const concept = "v1:watchtest:item"
	require.ErrorContains(t, w.OnChange("v1:watchtest:unwatched", func(context.Context, Change) {}),
		`call app.WatchChanges("v1:watchtest:unwatched")`)
	WatchChanges(concept)

	changes := make(chan Change, 4)
	require.NoError(t, w.OnChange(concept, func(_ context.Context, c Change) { changes <- c }))
	require.Len(t, a.Dependencies, 1, "the subscription's lifetime is a part of the node")
	life := a.Dependencies[0]
	life.Start(context.Background())

	publish := func(verb, id string) {
		a.eventBus.Publish(events.NewEvent(node.GraphEventTopic(verb, concept), events.KindNodeCreated, map[string]any{"id": id}))
	}
	publish("created", "v1:watchtest:item:a")
	publish("updated", "v1:watchtest:item:a")
	select {
	case c := <-changes:
		require.Equal(t, Change{Concept: concept, ID: "v1:watchtest:item:a"}, c)
	case <-time.After(5 * time.Second):
		t.Fatal("the change was not told")
	}
	select {
	case c := <-changes:
		t.Fatalf("one change was told twice: %+v", c)
	case <-time.After(200 * time.Millisecond):
	}

	life.Stop(context.Background())
	require.False(t, life.IsRunning())
	publish("created", "v1:watchtest:item:b")
	select {
	case c := <-changes:
		t.Fatalf("a change was told after the node stopped: %+v", c)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestTheNodeStopsOnceAChangeBeingToldReturns: the bus calls a subscriber on
// a goroutine of its own, so a call can outlive its subscription. The stop
// waits for it, so it never reads from a database the node has closed.
func TestTheNodeStopsOnceAChangeBeingToldReturns(t *testing.T) {
	a, w := wiringOn(t, "notices")
	const concept = "v1:watchtest:item"
	WatchChanges(concept)
	entered, finish := make(chan struct{}), make(chan struct{})
	var returned atomic.Bool
	require.NoError(t, w.OnChange(concept, func(ctx context.Context, _ Change) {
		close(entered)
		<-finish
		returned.Store(true)
	}))
	life := a.Dependencies[0]
	life.Start(context.Background())
	a.eventBus.Publish(events.NewEvent(node.GraphEventTopic("created", concept), events.KindNodeCreated, map[string]any{"id": "v1:watchtest:item:a"}))
	<-entered

	stopped := make(chan struct{})
	go func() {
		life.Stop(context.Background())
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("the node stopped while a change was being told")
	case <-time.After(200 * time.Millisecond):
	}
	close(finish)
	select {
	case <-stopped:
		require.True(t, returned.Load())
	case <-time.After(5 * time.Second):
		t.Fatal("the node did not stop once the call returned")
	}
}

func TestReaderRefusesAConceptItCannotRead(t *testing.T) {
	_, w := wiringOn(t, "notices")
	_, err := w.Reader()
	require.ErrorContains(t, err, "names the concepts it reads")
	_, err = w.Reader("v1:accounts:account")
	require.ErrorContains(t, err, "belongs to the engine's own domain")

	r := &Reader{concepts: map[string]bool{"v1:watchtest:item": true}}
	_, err = r.Find(context.Background(), "v1:watchtest:item", "label == 1", "x")
	require.ErrorContains(t, err, "is not a field name")
	_, _, err = r.Get(context.Background(), "v1:watchtest:other", "id")
	require.ErrorContains(t, err, "does not read v1:watchtest:other")
}

// TestReaderRefusesAKindThatKeepsRowsFromTheInstance: a row that the kind does not show
// it would read like one that is not there. The refusal names the kind, and what its rule
// lacks.
func TestReaderRefusesAKindThatKeepsRowsFromTheInstance(t *testing.T) {
	a, w := wiringOn(t, "notices")
	kinds := map[string]*memorynodes.Concept{}
	kind := func(name string, rule langparser.RowAuthzDecl) string {
		name = "v1:watchtest:" + name
		kinds[name] = &memorynodes.Concept{Name: name, RowAuthz: &rule}
		return name
	}
	everybodys := kind("everybodys", langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic})
	theInstances := kind("theInstances", langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId", ClusterOwnerBypass: true})
	hidden := []string{
		kind("somebodys", langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"}),
		kind("askedFor", langparser.RowAuthzDecl{Tier: langparser.RowAuthzGatedQueries}),
	}
	a.registry = memorynodes.NewRegistry(kinds)

	_, err := w.Reader(everybodys, theInstances)
	require.NoError(t, err)
	for _, name := range hidden {
		_, err := w.Reader(everybodys, name)
		require.ErrorContains(t, err, name)
		require.ErrorContains(t, err, "clusterOwner")
		require.NotContains(t, err.Error(), everybodys)
	}
}
