package app

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"

	"google.golang.org/grpc"

	"github.com/MemQL/Engine/component/auth"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/server"
	"github.com/MemQL/Engine/component/server/memqlws"
)

// transportBase creates the gRPC server, the WebSocket bridge and the gateway
// middleware. Every node type calls it before wiring its own endpoints.
func (a *App) transportBase() {
	// === gRPC Server ===
	memqlGRPCAddr := strings.TrimSpace(os.Getenv("MEMQL_GRPC_ADDRESS"))
	a.grpcServer = memqlgrpc.NewServer(memqlGRPCAddr, a.Logger)
	a.grpcServer.SetEngine(a.engine)
	a.grpcServer.SetEventBus(a.eventBus)
	a.grpcServer.SetConceptRegistry(a.registry)

	// Identity administration: profile, role, suspension, credential revoke,
	// cluster settings and invitations, reached over MemqlService.Stream.
	//
	// WIRED ON EVERY NODE WITH AN ENGINE: these are ordinary engine mutations
	// against the shared store, and the gate is Go running in this process.
	// Pinning them to the sign-in node would put them behind a stream that
	// admits operator credentials only, out of the clients' reach.
	if a.engine != nil {
		store := &identity.Store{Engine: a.engine, Logger: a.Logger, DirectDB: func() *sql.DB {
			if db := a.directDBGetter()(); db != nil {
				return db.DB
			}
			return nil
		}}
		// Without the page that the link of an invitation opens nobody is invited, and no
		// app offers it.
		noPage := a.checkInvitationPage()
		invitationPage := noPage == nil
		if !invitationPage && a.checkApprovalPage() == nil {
			a.Logger.Warn("assistants work here, but through this node they can invite nobody", "reason", noPage)
		}
		a.engine.SetInvitationPage(invitationPage)
		identityAdmin, err := adminops.New(&adminops.Service{
			Engine:         a.engine,
			AccessRequests: store,
			Approvals:      store,
			Letters:        store,
			Holders:        store,
			InvitationPage: invitationPage,
			// The two-sink logger the sign-in node builds for its own audit
			// trail: the slog stream, and the engine sink so the event lands
			// on v1:identity:auditEvent.
			Audit: &identity.SlogAuditLogger{
				Logger: a.Logger,
				DB:     &identity.EngineAuditSink{Engine: a.engine, Logger: a.Logger},
			},
			Logger: a.Logger,
			// The PUBLIC sign-in origin, which the links are composed from.
			// Resolved per call, so an instance that gets its domain from the
			// settings row after start-up composes correct links without a
			// restart.
			IdentityBaseURL: a.publicIdentityBaseURL,
			// The registration policy an invitation has to honour, resolved
			// per call for the same reason.
			RegistrationPolicy: a.registrationPolicy,
			// This node sends no email itself. The link of an invitation is
			// returned to the caller. Where the caller must not have it
			// (InvitePerson), it is left for the person who approved it, and
			// for the sign-in node, which emails it (sendInvitationLetters).
		})
		if err != nil {
			a.fatal("identity admin: build failed", "error", err)
		}
		a.grpcServer.SetIdentityAdminHandler(identityAdmin)
		// The same one for the apps that invite people (builtin personInvite).
		if plugin, ok := a.engine.IntegrationByName("identity").(interface{ UseAdminService(*adminops.Service) }); ok {
			plugin.UseAdminService(identityAdmin)
		}
	}

	// Configure gRPC authentication. The interceptor chain reads outside-in:
	//
	//   operator-aware -- Authorization: Operator <credential> admits
	//                   out-of-band operator tooling as a synthetic instance
	//                   owner. Falls through on any other scheme.
	//   base          -- identity-issued JWT verification via JWKS, then the
	//                   check that the credential still stands: its session
	//                   row (read by the token's sid) is not revoked, its
	//                   person is active, and its token is not older than the
	//                   person's last change of role. The check is the
	//                   verifier's own (adoptVerifier); it is not a layer of
	//                   this chain.
	//
	// On the sign-in node the chain collapses to operator-aware alone: that
	// node is the JWKS authority, and its stream exists for operator tooling,
	// not for end-user clients, who sign in through its HTTP routes.
	if a.identityVerifier != nil {
		a.installVerifiedStreamAuth()
	} else if a.authDisabled {
		// Auth DISABLED for troubleshooting (MEMQL_IDENTITY_ENABLED=false on a
		// node that verifies bearers). Every stream is admitted as a synthetic
		// local-dev instance owner (component/grpc/local_dev_stream_interceptor.go).
		// The operator credential path is layered on top so operator tooling
		// still works. Never in staging or production: the master toggle
		// defaults on, and the start-up SECURITY warning fires when it is not.
		// The gRPC server wraps whichever chain is set here in its panic
		// net (installedStreamInterceptor).
		localDev := memqlgrpc.NewLocalDevStreamInterceptor(a.Logger)
		a.grpcServer.SetStreamInterceptor(memqlgrpc.NewOperatorAwareStreamInterceptor(localDev, a.Logger))
	} else {
		// The sign-in node (verifierRequired=false). The operator credential
		// is the only admit path; everything else is refused. The WebSocket
		// bridge and the gateway below are declared handler-authorized on the
		// strength of this refusal.
		a.grpcServer.SetStreamInterceptor(memqlgrpc.NewOperatorAwareStreamInterceptor(memqlgrpc.NewRejectAllStreamInterceptor(a.Logger), a.Logger))
	}

	// === WebSocket Bridge ===
	wsEnvOpts, err := memqlws.LoadEnvOptions(memqlws.EnvLoader{})
	if err != nil {
		a.fatal("failed to load memql websocket env options", "error", err)
	}
	wsOptions := memqlws.Options{
		Logger:   a.Logger,
		Endpoint: a.grpcServer.Address(),
	}
	if err := wsEnvOpts.Apply(&wsOptions); err != nil {
		a.fatal("invalid memql websocket env options", "error", err)
	}
	memqlGateway, err := memqlgrpc.NewGateway(memqlgrpc.GatewayOptions{
		Logger:   a.Logger,
		Endpoint: a.grpcServer.Address(),
	})
	if err != nil {
		a.fatal("failed to initialize memql gateway", "error", err)
	}
	a.middlewares = append(a.middlewares, memqlGateway.Middleware())
	// Record the gateway's intercepted paths so the start-up assertion sees
	// them: this middleware sits AHEAD of the mux and claims POST /memql/query
	// before any route matches, so it reaches neither a.registeredRoutes nor
	// ContractRoutes().
	a.middlewareRoutes = append(a.middlewareRoutes, memqlgrpc.InterceptedPaths()...)

	// The calls apps run behind the door for assistants go down the same
	// stream, on a line inside this process: the one place where the stream
	// admits an assistant's credential (component/grpc/inprocess.go).
	if a.assistantDoor != nil {
		a.doorGateway, err = memqlgrpc.NewGateway(memqlgrpc.GatewayOptions{
			Logger:   a.Logger,
			Endpoint: "passthrough:///door",
			DialOpts: a.grpcServer.DoorDialOptions(),
		})
		if err != nil {
			a.fatal("failed to initialize the gateway behind the door for assistants", "error", err)
		}
	}

	wsBridge, err := memqlws.New(wsOptions)
	if err != nil {
		a.fatal("failed to initialize memql websocket handler", "error", err)
	}
	for _, path := range server.MemqlWebsocketPaths() {
		a.handleRouteFunc("GET "+path, wsBridge.ServeHTTP)
	}
}

// installVerifiedStreamAuth gives the gRPC server the two things a node with a
// verifier authenticates streams with: the chain every stream opens through,
// and the verifier itself for what happens AFTER a stream is open.
//
// The second half is easy to mistake for bookkeeping. The stream handler uses
// the verifier to re-verify a bearer at an in-stream rotation against the
// same JWKS, audience and issuer the interceptor enforces at stream open, and
// to ask whether a credential still stands: for the token being rotated in,
// and on a timer for every open stream (component/grpc/stream_standing.go).
// Without it rotation answers error="verifier_unconfigured" and an open
// stream is never re-checked.
//
// Its own function so a test can stand up a server exactly as a node does.
func (a *App) installVerifiedStreamAuth() {
	a.grpcServer.SetStreamInterceptor(a.verifiedStreamChain())
	a.grpcServer.SetVerifier(a.identityVerifier)
}

// verifiedStreamChain is the MemqlService stream chain of a node with a
// verifier, as transportBase describes it. It is a method so a test can open
// a stream through what the node really installs, because that chain is the
// only thing that refuses a revoked bearer the gateway forwards from a path
// the verifier skipped.
func (a *App) verifiedStreamChain() grpc.StreamServerInterceptor {
	base := verifier.StreamInterceptor(a.identityVerifier, a.Logger)
	operatorChecked := memqlgrpc.NewOperatorAwareStreamInterceptor(base, a.Logger)
	// Service accounts and apps that run for a person: a class="service_account"
	// or class="app_session" identity-issued JWT pinned to the read and query
	// surface, verified through the same JWKS verifier. For an app's run the
	// person is asked about as for a session of their own. The stream of either
	// ends with its token.
	serviceAccountChecked := memqlgrpc.NewServiceAccountStreamInterceptor(operatorChecked, a.identityVerifier, a.Logger)
	// Anonymous: a stream carrying NO credential at all, on an instance whose
	// operator opted into an anonymous surface. Default OFF, and off it is a
	// pass-through: a credential-less dial is refused as before.
	//
	// OUTERMOST of the auth chain of the server's address, because it has to
	// decide before the verifier refuses. A stream carrying any credential is
	// handed straight down.
	publicReads := auth.PublicReadsEnabled()
	if publicReads {
		a.Logger.Warn("PUBLIC READS ENABLED: this instance accepts unauthenticated sessions, pinned to public-tier reads and graph subscriptions",
			"env", auth.PublicReadsEnabledEnv,
			"note", "every concept of the engine tree requires an identity, so this publishes nothing until a domain declares @rowAuthz(public) without requiresIdentity")
	}
	// Panic recovery is not added here: the gRPC server wraps every chain it
	// is given in it (installedStreamInterceptor), so a panic anywhere
	// downstream is logged under a reference and the caller is told
	// codes.Internal and the fixed message, never the raw panic value.
	anonymousChecked := memqlgrpc.NewAnonymousStreamInterceptor(serviceAccountChecked, publicReads, a.Logger)
	// Assistants: AROUND ALL OF IT, because a stream on the line of the door
	// for assistants is judged here and by nothing above, and any other stream
	// by the chain above and never here. So no scheme the chain accepts opens
	// a stream on the line, and an assistant's credential opens none elsewhere.
	return memqlgrpc.NewAssistantStreamInterceptor(anonymousChecked, a.identityVerifier, a.Logger)
}

// createHTTPServer finalizes the middleware and creates the HTTP server.
// Called at the end of each node type's transport, after its endpoints are
// wired.
func (a *App) createHTTPServer() {
	// The self-authenticated tier is checked on EVERY node: an entry in
	// SelfAuthenticatedPaths() makes the verifier middleware step aside on a
	// node that DOES install one, the case the branch below skips. It
	// compares two static declarations, so it needs no route table.
	if err := a.overrides.AssertSelfAuthenticatedSurface(); err != nil {
		a.fatal("self-authenticated route not certified as failing closed", "error", err)
	}

	// No verifier means no HTTP auth middleware ran, so PublicPaths() is never
	// consulted and the routes are reachable unauthenticated. Two cases take
	// that path, with different scopes:
	//
	//   - the sign-in node (verifierRequired=false): assert the contract PLUS
	//     every route the start-up mounts through a.handleRoute. Routes handed
	//     to the mux through a service's own RegisterRoutes are not covered.
	//     Registration is sealed below once this has run, because a route
	//     mounted by a later phase would be served having never been checked.
	//   - MEMQL_IDENTITY_ENABLED=false: contract routes only, as a floor. That
	//     mode disables authentication outright, so a per-route "safe
	//     unauthenticated" declaration would assert something false by
	//     construction.
	//
	// Fail-fast rather than warn: a start-up warning is a signal that goes
	// unread.
	if a.identityVerifier == nil {
		routes := a.unauthenticatedSurfaceRoutes(!a.verifierRequired)
		if err := a.overrides.AssertUnauthenticatedSurface(routes); err != nil {
			a.fatal("undeclared unauthenticated HTTP surface", "error", err)
		}
		a.Logger.Info("no HTTP auth middleware on this node; unauthenticated surface verified against declarations",
			"routes", len(routes),
			"whole_mux", !a.verifierRequired)
	}

	// Every route is mounted by now, so what else has the door's path shows.
	if err := a.checkDoorPath(); err != nil {
		a.fatal("the door for assistants has a path the node already uses", "error", err)
	}

	// Seal the registered set: a route mounted from here on would be served
	// by the same mux having never been checked, so handleRoute and
	// handleRouteFunc refuse it.
	a.surfaceSealed = true

	if len(a.middlewares) > 0 {
		a.httpArgs = append(a.httpArgs, server.WithStandardMiddlewares(a.middlewares...))
	}

	httpServer, err := a.overrides.NewHTTPServer(a.httpArgs...)
	if err != nil {
		a.fatal("failed to create http server", "error", err, "server", server.ComponentName)
	}

	if httpServer != nil {
		httpServer.SetMemoryEngine(a.engine)
		httpServer.SetWiring(a.busWiring)
	}

	a.httpServer = httpServer
	a.warnOfAnyPage()
}

// unauthenticatedSurfaceRoutes assembles the routes the start-up check must
// account for. It takes wholeMux as a parameter so both scopes can be tested
// in one test binary.
func (a *App) unauthenticatedSurfaceRoutes(wholeMux bool) []string {
	routes := server.ContractRoutes()
	// Middleware-served paths are included UNCONDITIONALLY: they bypass the
	// mux entirely, so gating them on a mux-scope flag would make them
	// invisible. The no-auth mode is the case that matters: the gateway
	// admits POST /memql/query there as the synthetic owner.
	routes = append(routes, a.middlewareRoutes...)
	if wholeMux {
		routes = append(routes, a.registeredRoutes...)
	}
	return routes
}

// publicIdentityBaseURL resolves the public origin of the sign-in node: what an
// enrolment link and an invitation are composed from, and where the document of
// the door for assistants says to get a token.
//
// NOT MEMQL_IDENTITY_VERIFIER_BASE_URL, which is the only sign-in address an
// API node has: that is the IN-CLUSTER service address, a good place to fetch
// a JWKS document from and a link nobody outside the instance can open.
//
// Resolution order:
//
//  1. MEMQL_IDENTITY_BASE_URL: what the sign-in node itself is configured
//     with, and the operator's explicit override anywhere else.
//  2. v1:identity:clusterSettings.clusterDomain -> https://identity.<domain>.
//
// An empty result is not papered over: adminops refuses to mint rather than
// emitting a link to nowhere, and the document is not served. Both say which
// of the two to set.
func (a *App) publicIdentityBaseURL(ctx context.Context) string {
	if v := strings.TrimRight(strings.TrimSpace(os.Getenv("MEMQL_IDENTITY_BASE_URL")), "/"); v != "" {
		return v
	}
	if a == nil || a.engine == nil {
		return ""
	}
	store := &identity.Store{Engine: a.engine, Logger: a.Logger}
	row, err := store.ReadClusterSettings(ctx)
	if err != nil || row == nil {
		return ""
	}
	domain := strings.Trim(strings.TrimSpace(row.ClusterDomain), ".")
	if domain == "" {
		return ""
	}
	return "https://identity." + domain
}

// registrationPolicy resolves the instance's registration mode and its domain
// allowlist for adminops.
//
// The stored SETTINGS ROW wins over the environment: the environment is the
// bootstrap value, and an owner who later changed the mode meant the change.
// Reading the environment first would let a redeploy silently revert it.
//
// Only an absent settings row uses the installation's configuration. A failed
// read refuses issuance, so it cannot bypass a saved domain restriction.
func (a *App) registrationPolicy(ctx context.Context) (string, []string, error) {
	split := func(list string) []string {
		var out []string
		for _, part := range strings.Split(list, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		return out
	}

	if a != nil && a.engine != nil {
		store := &identity.Store{Engine: a.engine, Logger: a.Logger}
		row, err := store.ReadClusterSettings(memqlengine.ContextWithFreshRead(auth.ContextWithInternalOrigin(ctx)))
		if err != nil {
			return "", nil, fmt.Errorf("registration policy unavailable: %w", err)
		}
		if row != nil {
			mode := identity.RegistrationMode(strings.TrimSpace(row.RegistrationMode))
			if !mode.IsValid() {
				return "", nil, fmt.Errorf("invalid saved registration mode %q", mode)
			}
			return string(mode), split(row.RegistrationDomains), nil
		}
	}
	return strings.TrimSpace(os.Getenv("MEMQL_IDENTITY_REGISTRATION_MODE")),
		split(os.Getenv("MEMQL_IDENTITY_REGISTRATION_DOMAINS")), nil
}
