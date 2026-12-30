// Package app is the start-up of a node: the phases that build a node program
// from the engine's parts, and the registrations a MemQL app outside the
// engine makes to join them.
//
// The phases run in this order: config, database, engine, integrations,
// transport, cluster. A build tag picks which node type a program is:
//
//	go build -tags identity .  -> the sign-in node
//	go build -tags bff .       -> the API node
//	go build .                 -> the node MEMQL_NODE_TYPE names: identity
//	                              for the sign-in node, an app's node type
//	                              (RegisterNodeType) for that app's node, and
//	                              the API node otherwise
//
// Build is defined in the build_*.go files, one per tag.
package app

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/automations"
	automationSteps "github.com/MemQL/Engine/component/automations/steps"
	"github.com/MemQL/Engine/component/bus"
	"github.com/MemQL/Engine/component/database"
	memoryNodesDatabase "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/license"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/component/server"
	"github.com/MemQL/Engine/core/buildinfo"
	"github.com/MemQL/Engine/core/common"
	"github.com/MemQL/Engine/core/component"
	"github.com/MemQL/Engine/core/id"
	"github.com/MemQL/Engine/core/logger"
)

// Overrides holds injectable factory functions for testing. When a field is
// nil, the real implementation is used.
type Overrides struct {
	NewDatabase       func(args ...database.DatabaseArg) (*memoryNodesDatabase.MemoryNodesDatabase, error)
	NewHTTPServer     func(args ...server.ServerArg) (*server.Server, error)
	NewEngine         func(db *bun.DB, args ...component.Arg) (*memql.MemQLEngine, error)
	FatalWithLogger   func(logger *slog.Logger, msg string, args ...any)
	LoadServiceEnvOpt func() (ServiceEnvOptions, error)
	// AssertUnauthenticatedSurface is the boot check that every route
	// reachable without the auth middleware is declared. Injectable so a test
	// can drive its error path.
	AssertUnauthenticatedSurface func(routes []string) error
	// AssertSelfAuthenticatedSurface is the boot check that every route
	// granted the verifier's exemption is also certified as failing closed. It
	// runs on every node, because it compares two static declarations rather
	// than a node's route table.
	AssertSelfAuthenticatedSurface func() error
}

// App holds the state the start-up phases accumulate.
type App struct {
	Logger       *slog.Logger
	Version      string
	Dependencies []common.Dependency

	overrides Overrides

	// licensor is what this node was told about a licensor, empty without one.
	licensor       license.Settings
	licenseFetcher *memql.LicenseFetcher

	// verifierRequired is false on the sign-in node only: it is the key set's
	// authority and verifies no bearer itself, so it has no HTTP auth
	// middleware and its whole route table is asserted declared instead.
	verifierRequired bool

	// Phase 1: config
	mux *http.ServeMux
	// appRoutes are the routes apps' wirings serve, by pattern, with the
	// surface each declared (wiring.go), and the one route of the engine's
	// that is open by the same declaration: the document that describes the
	// door for assistants. Kept apart from registeredRoutes: the sign-in check
	// reads them for each request (identityHTTPMiddleware).
	appRoutes map[string]Surface
	// assistantDoor is where outside assistants call this node, nil where they
	// do not: on every node but the API node, and on one whose settings give
	// no address (assistant_door.go).
	assistantDoor *assistantDoor
	// nodeType is the type this node is built as; appNode is true for an
	// app's own node program, the only node that serves an app's public
	// routes.
	nodeType node.NodeType
	appNode  bool
	// registeredRoutes records every route the start-up mounts on mux, so the
	// sign-in node can assert its unauthenticated surface is declared.
	registeredRoutes []string
	// middlewareRoutes records paths served from MIDDLEWARE, ahead of the
	// mux, so the same assertion sees them.
	middlewareRoutes []string
	// surfaceSealed is set once createHTTPServer has asserted the
	// unauthenticated surface; a route registered after it is refused.
	surfaceSealed    bool
	httpArgs         []server.ServerArg
	middlewares      []server.MiddlewareFunc
	identityVerifier *verifier.Verifier
	// authDisabled is set on a verifier-consuming node when the auth switch
	// MEMQL_IDENTITY_ENABLED is explicitly false (troubleshooting only).
	authDisabled bool

	// Phase 2: database
	db       *memoryNodesDatabase.MemoryNodesDatabase
	registry memoryNodesDatabase.Registry

	// Phase 3: engine
	engine              *memql.MemQLEngine
	eventBus            *events.Bus
	busWiring           *bus.Wiring
	automationScheduler *automations.Scheduler
	automationLoader    *automations.Loader
	stepRegistry        *automationSteps.Registry

	// Phase 4: integrations
	// identityService is the sign-in node's own service; nil on the API node.
	identityService *identity.Service
	// files is the instance's file store, opened at an app's first read
	// (storage.go).
	files fileStore

	// Phase 5: transport
	grpcServer *memqlgrpc.Server
	// doorGateway carries the calls apps run behind the door for assistants
	// (caller_query.go); nil where there is no door.
	doorGateway *memqlgrpc.Gateway
	// approvalsTaken are the approvals this node gave out (approvals.go).
	approvalsTaken givenOut
	httpServer     *server.Server

	// Phase 6: cluster
	nodeIdentity  *node.Identity
	nodeLifecycle *node.NodeLifecycle
	// Stable across redeliveries for this lifetime, even when a restart reuses the node ID.
	shutdownID string
	// opDrain is closed once when an owner asks this node to drain for
	// maintenance; the run loop treats it as a shutdown trigger.
	opDrain       chan struct{}
	opDrainOnce   sync.Once
	opDrainReason atomic.Value // string
}

func newApp(serviceLogger *slog.Logger, version string, overrides Overrides) *App {
	a := &App{
		Logger:           serviceLogger,
		Version:          version,
		overrides:        overrides,
		verifierRequired: true,
		shutdownID:       id.NewShortId(),
	}
	if serviceLogger != nil {
		slog.SetDefault(serviceLogger)
	}
	if a.overrides.NewDatabase == nil {
		a.overrides.NewDatabase = memoryNodesDatabase.NewMemoryNodesDatabase
	}
	if a.overrides.NewHTTPServer == nil {
		a.overrides.NewHTTPServer = server.NewServer
	}
	if a.overrides.NewEngine == nil {
		a.overrides.NewEngine = memql.New
	}
	if a.overrides.FatalWithLogger == nil {
		a.overrides.FatalWithLogger = logger.FatalWithLogger
	}
	if a.overrides.LoadServiceEnvOpt == nil {
		a.overrides.LoadServiceEnvOpt = LoadDefaultServiceEnvOptions
	}
	if a.overrides.AssertUnauthenticatedSurface == nil {
		a.overrides.AssertUnauthenticatedSurface = server.AssertUnauthenticatedSurfaceDeclared
	}
	if a.overrides.AssertSelfAuthenticatedSurface == nil {
		a.overrides.AssertSelfAuthenticatedSurface = server.AssertSelfAuthenticatedRoutesFailClosed
	}
	logBuildIdentity(a.Logger)
	a.checkPlacesSetting()
	a.checkLicensorSettings()
	return a
}

// logBuildIdentity logs which build this node runs, once, at start-up.
func logBuildIdentity(log *slog.Logger) {
	if log == nil {
		return
	}
	attrs := buildinfo.LogAttrs()
	if nt := strings.TrimSpace(os.Getenv("MEMQL_NODE_TYPE")); nt != "" {
		attrs = append(attrs, "nodeType", nt)
	}
	if id := strings.TrimSpace(os.Getenv("MEMQL_NODE_ID")); id != "" {
		attrs = append(attrs, "nodeId", id)
	}
	log.Info("memql node build identity", attrs...)
}

// checkPlacesSetting ends a start with a value of MEMQL_PLACES that is none, and says once
// which way the node decides.
func (a *App) checkPlacesSetting() {
	if err := auth.CheckPlacesSetting(); err != nil {
		a.fatal("memql cannot start: "+err.Error(), "setting", auth.PlacesEnv)
	}
	erasing, err := memql.ErasingIsOn()
	if err != nil {
		a.fatal("memql cannot start: "+err.Error(), "setting", memql.ErasingEnv)
	}
	if a.Logger != nil {
		a.Logger.Info("whether the data of people who were removed is erased", "setting", memql.ErasingEnv, "erases", erasing && auth.PlacesDecide())
		a.Logger.Info("whether places decide who may do what", "setting", auth.PlacesEnv, "placesDecide", auth.PlacesDecide())
	}
}

// checkLicensorSettings ends a start with half of a licensor, or with one where places do not
// decide: whether the instance has an app is asked beside a person's place. Without a licensor
// it says nothing.
func (a *App) checkLicensorSettings() {
	settings, err := license.FromEnv()
	if err == nil && settings.Named() && !auth.PlacesDecide() {
		err = fmt.Errorf("%s names a licensor, and that needs places: %s must not be off", license.URLEnv, auth.PlacesEnv)
	}
	if err != nil {
		a.fatal("memql cannot start: "+err.Error(), "setting", license.URLEnv)
	}
	a.licensor = settings
	if a.Logger != nil && settings.Named() {
		a.Logger.Info("a licensor says which apps this instance has", "setting", license.URLEnv, "onlyTell", settings.OnlyTell)
	}
}

func (a *App) fatal(msg string, args ...any) {
	a.overrides.FatalWithLogger(a.Logger, msg, args...)
}

// directDBGetter resolves the DIRECT (non-pooled) handle at call time, for
// what holds a session across statements.
func (a *App) directDBGetter() func() *bun.DB {
	return func() *bun.DB {
		if a.db == nil {
			return nil
		}
		return a.db.DirectBunDB()
	}
}

// gateDBGetter resolves the pool write gates run on, at call time.
func (a *App) gateDBGetter() func() *sql.DB {
	return func() *sql.DB {
		if a.db == nil {
			return nil
		}
		return a.db.GateDB()
	}
}

// maintenanceSessionOpener opens the dedicated long-statement session.
func (a *App) maintenanceSessionOpener() func(context.Context) (*sql.Conn, func(), error) {
	return func(ctx context.Context) (*sql.Conn, func(), error) {
		if a.db == nil {
			return nil, nil, database.ErrMaintenanceSessionUnavailable
		}
		return a.db.OpenMaintenanceSession(ctx)
	}
}

// Engine returns the node's engine, or nil before the engine phase.
func (a *App) Engine() *memql.MemQLEngine { return a.engine }

// BunDB returns the node's pooled database handle, or nil.
func (a *App) BunDB() *bun.DB {
	if a.db == nil {
		return nil
	}
	return a.db.BunDB()
}

// handleRoute mounts a route on the node's mux and records it for the surface
// assertion. Every route the start-up mounts goes through it or
// handleRouteFunc.
func (a *App) handleRoute(pattern string, handler http.Handler) {
	a.requireUnsealedSurface(pattern)
	a.registeredRoutes = append(a.registeredRoutes, pattern)
	a.mux.Handle(pattern, handler)
}

func (a *App) handleRouteFunc(pattern string, handler http.HandlerFunc) {
	a.requireUnsealedSurface(pattern)
	a.registeredRoutes = append(a.registeredRoutes, pattern)
	a.mux.HandleFunc(pattern, handler)
}

// requireUnsealedSurface refuses a route registered after createHTTPServer
// asserted the surface: it would be served without ever being declared.
func (a *App) requireUnsealedSurface(pattern string) {
	if a.surfaceSealed {
		a.fatal("HTTP route registered after the unauthenticated surface was asserted",
			"pattern", pattern,
			"detail", "createHTTPServer has already checked the registered surface, so this "+
				"route would be served without ever being declared. Register it before "+
				"createHTTPServer runs (see app/build_<tag>.go for the phase order).")
	}
}
