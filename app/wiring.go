package app

// wiring.go -- the second half of the seam through which a MemQL app outside
// the engine joins a node, without the engine naming it.
//
// An app's Go package registers, from its init():
//
//   - its DSL tree (dsl.RegisterTree) and its plug-in (memql.RegisterPlugin);
//   - what its rights are called, and who each is for (auth.RegisterPermissions):
//     a node with a right that no permission opens does not start;
//   - its organization-owned concepts and their app resources (memql.RegisterOrganizationOwned);
//   - which permissions show a concept, or that a row is its owner's alone
//     (memql.RegisterShownBy, memql.RegisterPersonal);
//   - the guards of its concepts (memql.RegisterWriteGuard), and the concepts
//     whose rows keep the owner they were created with through a transfer
//     (memql.RegisterOwnerStampedAtBirth);
//   - the changes of its concepts the mesh carries (WatchChanges);
//   - its own node program's type, if it has one (RegisterNodeType);
//   - its start-up wiring (RegisterWiring): what the node builds for it once
//     the engine is up, such as HTTP routes, background parts, change
//     subscriptions and trusted reads.
//
// A program is then the engine's main.go with a blank import of each app.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/core/common"
	memqldsl "github.com/MemQL/Engine/dsl"
)

type wiringRegistration struct {
	name string
	wire func(*Wiring) error
}

var (
	seamMu       sync.Mutex
	wirings      []wiringRegistration
	appNodeTypes = map[node.NodeType]bool{}
	watched      = map[string]bool{}
)

// RegisterWiring registers an app's start-up wiring under the app's name.
// Call it from the app package's init().
//
// A node runs every registered wiring once, in the order they registered,
// after the engine's plug-ins are registered and before the node serves
// anything: on the API node and on every app's own node (RegisterNodeType),
// so a wiring that belongs on its own app's node alone checks NodeType. The
// sign-in node, which holds the credentials and checks none, runs none. A
// wiring that returns an error stops the node from starting.
//
// It panics on a programming error, as memql.RegisterPlugin does: an empty
// name, a nil wiring, or a name already registered.
func RegisterWiring(name string, wire func(*Wiring) error) {
	n := strings.TrimSpace(name)
	if n == "" {
		panic("app.RegisterWiring: empty app name")
	}
	if wire == nil {
		panic("app.RegisterWiring: nil wiring for " + n)
	}
	seamMu.Lock()
	defer seamMu.Unlock()
	for _, r := range wirings {
		if r.name == n {
			panic("app.RegisterWiring: " + n + " is already registered")
		}
	}
	wirings = append(wirings, wiringRegistration{name: n, wire: wire})
}

// unregisterWiring removes a wiring. Programs register once and keep it;
// this is for tests, which register throwaway ones.
func unregisterWiring(name string) {
	seamMu.Lock()
	defer seamMu.Unlock()
	for i, r := range wirings {
		if r.name == name {
			wirings = append(wirings[:i:i], wirings[i+1:]...)
			return
		}
	}
}

func registeredWirings() []wiringRegistration {
	seamMu.Lock()
	defer seamMu.Unlock()
	return append([]wiringRegistration(nil), wirings...)
}

// RegisterNodeType registers the type of an app's own node program, such as
// a process that serves what the app publishes. Call it from the app
// package's init().
//
// A program that links the app and starts with MEMQL_NODE_TYPE set to this
// type runs as the app's node: the engine's configuration, database, engine
// and mesh, and the wirings' routes and parts, but not the engine's API. It
// joins the mesh, so the changes WatchChanges forwards reach it. The engine's
// own types, identity and bff, are refused, as is a type registered twice.
func RegisterNodeType(nodeType, description string) {
	t := node.NodeType(strings.TrimSpace(nodeType))
	node.RegisterRole(t, description)
	seamMu.Lock()
	defer seamMu.Unlock()
	appNodeTypes[t] = true
}

func isAppNodeType(t node.NodeType) bool {
	seamMu.Lock()
	defer seamMu.Unlock()
	return appNodeTypes[t]
}

// WatchChanges makes the mesh carry every change to these concepts of an app
// to every node of the instance, so a subscription made with
// Wiring.OnChange sees a change on whichever node it was written. Call it from
// the app package's init(), so every program that links the app forwards the
// changes it writes. The engine's own concepts are refused: how far their
// changes travel is the engine's decision.
func WatchChanges(concepts ...string) {
	for _, concept := range concepts {
		name := strings.TrimSpace(concept)
		if err := checkAppConcept(name); err != nil {
			panic("app.WatchChanges: " + err.Error())
		}
		seamMu.Lock()
		already := watched[name]
		watched[name] = true
		seamMu.Unlock()
		if !already {
			node.RegisterRoutingRule(node.RoutingRule{Pattern: node.GraphEventTopic("*", name)})
		}
	}
}

func isWatched(concept string) bool {
	seamMu.Lock()
	defer seamMu.Unlock()
	return watched[concept]
}

// checkAppConcept refuses a name that is not "v1:<domain>:<name>", or that
// names a concept of the engine's own domains.
func checkAppConcept(concept string) error {
	parts := strings.Split(concept, ":")
	if len(parts) != 3 || parts[0] != "v1" || parts[1] == "" || parts[2] == "" {
		return fmt.Errorf("%q is not a concept name of the form v1:<domain>:<name>", concept)
	}
	if memqldsl.IsCoreDomain(parts[1]) {
		return fmt.Errorf("%s belongs to the engine's own domain %q, not to an app", concept, parts[1])
	}
	return nil
}

// runWirings runs every registered wiring on this node.
func (a *App) runWirings() {
	for _, r := range registeredWirings() {
		w := &Wiring{app: a, name: r.name}
		err := r.wire(w)
		w.done = true
		if err != nil {
			a.fatal("an app's start-up wiring failed", "app", r.name, "error", err)
		}
		a.Logger.Info("app wired", "app", r.name, "node_type", string(a.nodeType))
	}
}

// Wiring is what an app's start-up wiring is given on one node. What it adds
// to the node, it adds while the wiring runs: once the wiring returns, the
// node's routes, parts and subscriptions are fixed.
type Wiring struct {
	app  *App
	name string
	life *lifetime
	done bool
}

// open refuses a change to the node once the wiring has returned.
func (w *Wiring) open(what string) error {
	if w.done {
		return fmt.Errorf("app %s: %s after its wiring returned; a node's routes, parts and subscriptions are fixed once it is built", w.name, what)
	}
	return nil
}

// App is the name the app registered its wiring under.
func (w *Wiring) App() string { return w.name }

// NodeType is the type of the node being wired: "bff" for the API node, or
// the app node type the program runs as.
func (w *Wiring) NodeType() string { return string(w.app.nodeType) }

// Logger is the node's logger, naming the app.
func (w *Wiring) Logger() *slog.Logger { return w.app.Logger.With("app", w.name) }

// Plugin returns the plug-in registered under name, or nil when the program
// has none.
func (w *Wiring) Plugin(name string) memql.IntegrationProvider {
	return w.app.engine.IntegrationByName(name)
}

// PluginContext is what a plug-in's factory is given: the node's engine, its
// database handles, and its variables and secrets.
func (w *Wiring) PluginContext() memql.PluginContext { return w.app.pluginContext() }

// AddComponent adds a background part to the node: it starts with the node,
// counts toward the node's readiness, and stops with it, in the order its
// Order gives (the higher stops first).
func (w *Wiring) AddComponent(c common.Dependency) error {
	if err := w.open("a part added"); err != nil {
		return err
	}
	if c == nil {
		return fmt.Errorf("app %s: a nil part", w.name)
	}
	w.app.Dependencies = append(w.app.Dependencies, c)
	return nil
}

// Surface says who may call a route.
type Surface int

const (
	// SignedIn routes answer only a caller the node's sign-in check accepts,
	// whatever their path. The handler finds the verified caller on the
	// request's context (verifier.VerifiedFromContext).
	SignedIn Surface = iota + 1
	// Public routes answer anyone, with no credential. Only an app's own
	// node serves them: the API node's public surface is the engine's.
	Public
	// AssistantDoor routes answer only an outside assistant whose session was
	// issued for the address the request arrived at (assistant_door.go). The
	// handler finds it with AssistantFrom. Only the API node serves one, at
	// Wiring.DoorPath.
	AssistantDoor
)

// Route is an HTTP route an app serves on a node.
type Route struct {
	// Pattern is a net/http ServeMux pattern, such as "GET /notices/{id}".
	Pattern string
	// Surface says who may call it.
	Surface Surface
	// Handler answers it.
	Handler http.Handler
}

// DoorPath is the path of this node's door for assistants, which is where an
// AssistantDoor route is served. It is false on an app's own node, on an
// instance that accepts no assistant, and with authentication switched off.
func (w *Wiring) DoorPath() (string, bool) {
	if w.app.assistantDoor == nil {
		return "", false
	}
	return w.app.assistantDoor.path, true
}

// Handle serves an HTTP route on this node, with the surface it declares. It
// refuses a public route on the API node, whose public surface is the
// engine's; a door for assistants anywhere but at DoorPath; and a pattern the
// node's routes already cover.
func (w *Wiring) Handle(route Route) (err error) {
	if err := w.open("a route served"); err != nil {
		return err
	}
	pattern := strings.TrimSpace(route.Pattern)
	if pattern == "" || route.Handler == nil {
		return fmt.Errorf("app %s: a route needs a pattern and a handler", w.name)
	}
	a := w.app
	if a.surfaceSealed {
		return fmt.Errorf("app %s: %s: the node's routes were fixed when its HTTP server was built", w.name, pattern)
	}
	handler := route.Handler
	switch route.Surface {
	case SignedIn:
	case Public:
		if !a.appNode {
			return fmt.Errorf("app %s: %s is public, and the API node serves no public app route; serve it from the app's own node", w.name, pattern)
		}
	case AssistantDoor:
		if err := a.checkDoorRoute(pattern); err != nil {
			return fmt.Errorf("app %s: %s %w", w.name, pattern, err)
		}
		handler = keepCredential(handler)
	default:
		return fmt.Errorf("app %s: %s needs a surface: SignedIn, Public or AssistantDoor", w.name, pattern)
	}
	recorded := len(a.registeredRoutes)
	defer func() {
		// The mux panics on a malformed pattern or one another route covers;
		// the route was recorded but never mounted.
		if r := recover(); r != nil {
			a.registeredRoutes = a.registeredRoutes[:recorded]
			err = fmt.Errorf("app %s: %s: %v", w.name, pattern, r)
		}
	}()
	a.handleRoute(pattern, handler)
	a.declareSurface(pattern, route.Surface)
	return nil
}

// declareSurface records who may call a route the node has mounted.
func (a *App) declareSurface(pattern string, surface Surface) {
	if a.appRoutes == nil {
		a.appRoutes = map[string]Surface{}
	}
	a.appRoutes[pattern] = surface
}

// Change is one change to a row of an app's concept, on any node: the row's
// new version. It names the row, and the subscriber reads what it needs.
type Change struct {
	// Concept is the concept changed, as "v1:<domain>:<name>".
	Concept string
	// ID is the row changed.
	ID string
}

// OnChange calls fn once for every change to the concept in the instance, on
// whichever node it is written, for as long as the node runs. The concept's
// changes must be watched (WatchChanges), or a change written on another
// node would never arrive. A change is told to the nodes running when it is
// written: a node that starts later reads the rows.
func (w *Wiring) OnChange(concept string, fn func(context.Context, Change)) error {
	if err := w.open("a subscription made"); err != nil {
		return err
	}
	name := strings.TrimSpace(concept)
	if fn == nil {
		return fmt.Errorf("app %s: OnChange needs a function", w.name)
	}
	if !isWatched(name) {
		return fmt.Errorf("app %s: the changes of %s are not watched; call app.WatchChanges(%q) in the app's init()", w.name, name, name)
	}
	life := w.lifetime()
	// Every write stores a new version of its row and publishes
	// graph.node.created; a named update also publishes graph.node.updated.
	// Listening to the first alone tells each change once.
	unsubscribe := w.app.eventBus.Subscribe(events.BuildTopicWithConcept(events.TopicGraphNodeCreated, name), func(ev events.Event) {
		id, _ := ev.Payload["id"].(string)
		if id == "" || !life.enter() {
			return
		}
		defer life.leave()
		fn(life.ctx, Change{Concept: name, ID: id})
	}, events.WithSubscriberName("app:"+w.name+":"+name))
	life.onStop(unsubscribe)
	return nil
}

// lifetime returns the wiring's lifetime, adding it to the node on first use.
func (w *Wiring) lifetime() *lifetime {
	if w.life == nil {
		w.life = newLifetime("app " + w.name)
		w.app.Dependencies = append(w.app.Dependencies, w.life)
	}
	return w.life
}

// Reader opens trusted reads of the named concepts of the app (see Reader).
// Each must be loaded on this node, belong to an app and not to the engine, and
// show the instance every row: one that it keeps from it would read like one that
// is not there.
func (w *Wiring) Reader(concepts ...string) (*Reader, error) {
	if len(concepts) == 0 {
		return nil, fmt.Errorf("app %s: a reader names the concepts it reads", w.name)
	}
	r := &Reader{engine: w.app.engine, actor: "system:app:" + w.name, concepts: map[string]bool{}}
	for _, concept := range concepts {
		name := strings.TrimSpace(concept)
		if err := checkAppConcept(name); err != nil {
			return nil, fmt.Errorf("app %s: %w", w.name, err)
		}
		c, err := w.app.registry.Get(name)
		if err != nil || c == nil {
			return nil, fmt.Errorf("app %s: %s is not loaded on this node", w.name, name)
		}
		if !memql.ShowsTheInstanceEveryRow(c.RowAuthz) {
			return nil, fmt.Errorf("app %s: %s does not show the instance every row, and a reader reads as the instance: its @rowAuthz lacks clusterOwner", w.name, name)
		}
		r.concepts[name] = true
	}
	return r, nil
}

// Reader reads rows of an app's concepts as the instance itself, whoever asks
// the app, and always from the database, never from a cache. An app uses it to
// serve what it has published to whoever asks for it. It reads only the concepts
// it was opened for, and each of them shows the instance every row. Open one
// with Wiring.Reader.
type Reader struct {
	engine   *memql.MemQLEngine
	actor    string
	concepts map[string]bool
}

// Row is one row a Reader returns: its id and its fields.
type Row struct {
	ID     string
	Fields map[string]any
}

// Get returns the row of the concept with this id, and false when there is
// none.
func (r *Reader) Get(ctx context.Context, concept, id string) (Row, bool, error) {
	rows, err := r.read(ctx, concept, "row.id=="+dslLiteral(id))
	if err != nil || len(rows) == 0 {
		return Row{}, false, err
	}
	return rows[0], true, nil
}

var readerFieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Find returns the rows of the concept whose field equals value, for a field
// that names few rows, such as a host name.
func (r *Reader) Find(ctx context.Context, concept, field, value string) ([]Row, error) {
	if !readerFieldName.MatchString(field) {
		return nil, fmt.Errorf("%q is not a field name", field)
	}
	return r.read(ctx, concept, field+"=="+dslLiteral(value))
}

func (r *Reader) read(ctx context.Context, concept, filter string) ([]Row, error) {
	name := strings.TrimSpace(concept)
	if !r.concepts[name] {
		return nil, fmt.Errorf("this reader does not read %s", name)
	}
	instance, err := memql.ContextAsInstance(ctx, r.actor)
	if err != nil {
		return nil, err
	}
	res, err := r.engine.Execute(memql.ContextWithFreshRead(instance), "concept=="+name+" && "+filter)
	if err != nil {
		return nil, err
	}
	if res == nil || res.Bundle == nil {
		return nil, nil
	}
	rows := make([]Row, 0, len(res.Bundle.Nodes))
	for _, n := range res.Bundle.Nodes {
		row := Row{ID: n.GetId(), Fields: map[string]any{}}
		if p := n.GetPayload(); p != nil {
			row.Fields = p.AsMap()
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// dslLiteral renders a value as a MemQL string literal: JSON's quoting is the
// language's, and it keeps a colon inside an id part of the literal.
func dslLiteral(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// lifetime is a background part whose context ends when the node stops,
// which undoes the subscriptions made under it, and whose stop waits for the
// calls they are still making. The bus calls each subscriber on a goroutine
// of its own, so a call may still run when the subscription ends.
type lifetime struct {
	name     common.ComponentName
	ctx      context.Context
	cancel   context.CancelFunc
	ready    chan struct{}
	mu       sync.Mutex
	running  bool
	stopped  bool
	undo     []func()
	inflight sync.WaitGroup
}

func newLifetime(name string) *lifetime {
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	close(ready)
	return &lifetime{name: common.ComponentName(name), ctx: ctx, cancel: cancel, ready: ready}
}

func (l *lifetime) onStop(fn func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.undo = append(l.undo, fn)
}

// enter counts a subscriber's call in, unless the node is stopping; leave
// counts it out.
func (l *lifetime) enter() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return false
	}
	l.inflight.Add(1)
	return true
}

func (l *lifetime) leave() { l.inflight.Done() }

func (l *lifetime) Start(context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.running = true
}

func (l *lifetime) Stop(ctx context.Context) {
	l.mu.Lock()
	undo := l.undo
	l.undo = nil
	l.running = false
	l.stopped = true
	l.mu.Unlock()
	l.cancel()
	for _, fn := range undo {
		fn()
	}
	calls := make(chan struct{})
	go func() {
		l.inflight.Wait()
		close(calls)
	}()
	select {
	case <-calls:
	case <-ctx.Done():
	}
}

func (l *lifetime) IsRunning() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}

// Order places the app's subscriptions in the node's stop: after the HTTP
// server (100), so a request in flight still sees them, and before the
// database (50) and the mesh (45 to 48), so no change arrives at a part
// that cannot read.
func (l *lifetime) Order() int                          { return 90 }
func (l *lifetime) ComponentName() common.ComponentName { return l.name }
func (l *lifetime) Ready() <-chan struct{}              { return l.ready }
