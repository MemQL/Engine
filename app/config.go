package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/MemQL/Engine/component/config"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/component/secret"
	"github.com/MemQL/Engine/component/server"
)

// configAndAuth loads service configuration, builds the node's identity
// verifier (a JWT validator over the sign-in node's JWKS), sets up the base
// HTTP mux, and configures the auth middleware.
//
// On a node that verifies bearers (verifierRequired), the verifier's base URL
// (MEMQL_IDENTITY_VERIFIER_BASE_URL) is required: every call carries a token
// the sign-in node issued, and this node checks it against that node's JWKS.
//
// On the sign-in node (verifierRequired=false) the verifier is skipped
// entirely: that node IS the JWKS authority and does not verify against
// itself.
func (a *App) configAndAuth() {
	if _, err := a.overrides.LoadServiceEnvOpt(); err != nil {
		a.fatal("failed to load service environment options", "error", err)
	}

	// A second master key that is set and unusable stops the start-up, on every
	// node type. A node without it would run and fail at the first secret
	// another node has sealed; refused here, it leaves the nodes that serve in
	// place during a rolling restart. The first key stops nothing: a node
	// without one runs, and says so when a secret is asked for.
	if _, err := secret.HeldKeys(); errors.Is(err, secret.ErrSecondKeyUnusable) {
		a.fatal("the second master key cannot be used", "error", secret.ErrSecondKeyUnusable)
	}

	a.mux = http.NewServeMux()
	a.httpArgs = make([]server.ServerArg, 0, 2)
	a.httpArgs = append(a.httpArgs, server.WithBaseRouter(a.mux))
	// The Prometheus scrape endpoint, on every node type. Public via
	// server.MetricsPaths(), so the verifier HTTP middleware below does not
	// gate it: an in-cluster scrape cannot present a bearer token.
	for _, p := range server.MetricsPaths() {
		a.handleRoute("GET "+p, metrics.Handler())
	}
	a.middlewares = make([]server.MiddlewareFunc, 0, 4)
	// Panic recovery is the outermost layer of the HTTP chain: a panic in any
	// downstream middleware or handler is caught here, logged, and answered
	// with a 500 envelope, never the raw panic value. It must be the first
	// middleware because the chain is composed back-to-front.
	a.middlewares = append(a.middlewares, server.PanicRecoveryMiddleware(a.Logger))
	// Security headers on every HTTP response.
	a.middlewares = append(a.middlewares, server.SecurityHeadersMiddleware)

	if !a.verifierRequired {
		// The sign-in node: no per-node verifier, because it is the JWKS
		// authority and must not verify against itself.
		//
		// Returning here means NO HTTP auth middleware is installed, so every
		// route on this node is reachable unauthenticated. That surface is
		// declared rather than incidental: createHTTPServer asserts that every
		// route the start-up mounts through handleRoute is in PublicPaths() or
		// HandlerAuthorizedPaths(), and refuses to start otherwise. Routes
		// handed to the mux through a service's own RegisterRoutes are not
		// covered by that assertion.
		a.Logger.Info("sign-in node: per-node verifier intentionally disabled (this node is the JWKS authority); no HTTP auth middleware -- unauthenticated surface asserted in createHTTPServer")
		return
	}

	// Where outside assistants call the API node, read here and never again.
	// An address the node cannot use stops it, even with authentication
	// switched off, when it would open no door. An app's own node has no door
	// and does not read the setting.
	door := ""
	if !a.appNode {
		var err error
		if door, err = identity.AssistantDoorURLFromEnv(); err != nil {
			a.fatal("invalid address of the door for assistants", "error", err)
		}
	}

	// The master auth toggle (MEMQL_IDENTITY_ENABLED, default true). On a node
	// that verifies bearers an explicit false DISABLES authentication for
	// troubleshooting: the verifier is skipped and transportBase installs the
	// local-dev no-auth admit path, where every stream is treated as the
	// instance owner. Loud and metered by design: never set in staging or
	// production.
	//
	// This takes the same early return as the sign-in node, so it has the
	// same consequence: no HTTP auth middleware, and the HTTP surface is
	// simply unauthenticated. createHTTPServer still asserts the contract
	// routes as a floor. There is no door for assistants either: nothing here
	// could check who is calling it.
	if !config.IdentityAuthEnabled() {
		a.authDisabled = true
		metrics.SetAuthEnabled(false)
		a.Logger.Warn("SECURITY: authentication DISABLED on this node (MEMQL_IDENTITY_ENABLED=false) -- running local-dev no-auth identity; EVERY request is treated as the instance owner with no credential. Troubleshooting only; never enable in staging/production.")
		return
	}
	metrics.SetAuthEnabled(true)

	verifierCfg, err := verifier.LoadConfigFromEnv()
	if err != nil {
		a.fatal("failed to load identity verifier configuration", "error", err)
	}
	if err := verifierCfg.Validate(); err != nil {
		a.fatal("invalid identity verifier configuration", "error", err)
	}
	if !verifierCfg.Enabled() {
		a.fatal("identity verifier not configured: set MEMQL_IDENTITY_VERIFIER_BASE_URL to the sign-in node's base URL")
	}

	cache, err := verifier.NewJWKSCache(verifierCfg, a.Logger)
	if err != nil {
		a.fatal("failed to construct identity verifier JWKS cache", "error", err, "jwks_url", verifierCfg.EffectiveJWKSURL())
	}
	// The background refresh runs for the lifetime of the process; the HTTP
	// client underneath carries its own per-request timeout.
	cache.Start(context.Background())

	// Personal access tokens are verified by the sign-in node, which holds
	// their store; nil here refuses a token with the mql_pat_ prefix outright.
	v, err := verifier.New(verifierCfg, cache, nil, a.Logger)
	if err != nil {
		a.fatal("failed to construct identity verifier", "error", err)
	}
	a.adoptVerifier(v)
	a.Logger.Info("identity verifier enabled",
		"jwks_url", verifierCfg.EffectiveJWKSURL(),
		"expected_issuer", verifierCfg.EffectiveIssuer(),
		"expected_audience", verifierCfg.EffectiveAudience(),
	)

	a.middlewares = append(a.middlewares, a.identityHTTPMiddleware())
	a.Logger.Info("identity verifier HTTP middleware configured")
	if !a.appNode {
		a.openAssistantDoor(door)
	}
}

// adoptVerifier makes v this node's verifier and installs, on it, the check
// that a credential it accepts still stands: its session is not revoked, its
// person is active, and its token is not older than the person's last change
// of role (component/identity/verifier/standing.go).
//
// It is the one place that check is wired, and it is wired on the verifier
// rather than on any surface: everything on this node that accepts a
// person's token is handed this same object (the stream chain, the HTTP
// middleware and in-stream rotation), and each asks it.
//
// A verifier this function did not adopt has no checker and REFUSES every
// person, so assigning a.identityVerifier directly is a node nobody can use
// rather than a node that skips the check.
//
// The source reads the rows through this node's engine, resolved when a
// request arrives: the verifier is built in the config phase and the engine
// in a later one. Until the engine exists the check cannot be made and a
// request is refused as unavailable; nothing is served that early.
func (a *App) adoptVerifier(v *verifier.Verifier) {
	if v != nil {
		v.SetStanding(verifier.SessionStanding{Source: nodeStandingSource{app: a}})
	}
	a.identityVerifier = v
}

// nodeStandingSource is verifier.StandingSource over this node's engine: the
// identity store's two reads by id (component/identity/session_standing.go).
// Every node reads the same two rows from the shared store, which is what
// makes a revocation made through one node hold on all the others.
type nodeStandingSource struct{ app *App }

func (s nodeStandingSource) store() (*identity.Store, error) {
	if s.app == nil || s.app.engine == nil {
		return nil, errors.New("this node has no engine yet")
	}
	return &identity.Store{Engine: s.app.engine, Logger: s.app.Logger}, nil
}

func (s nodeStandingSource) SessionRevocation(ctx context.Context, sessionId string) (bool, bool, string, error) {
	store, err := s.store()
	if err != nil {
		return false, false, "", err
	}
	return store.SessionRevocation(ctx, sessionId)
}

func (s nodeStandingSource) PersonStanding(ctx context.Context, userId string) (bool, int64, error) {
	store, err := s.store()
	if err != nil {
		return false, 0, err
	}
	return store.PersonStanding(ctx, userId)
}

// identityHTTPMiddleware wraps the completed mux in the verifier's HTTP
// middleware. The route declarations are read when the mux is wrapped, after
// every phase has mounted its routes.
//
// The check that a verified session still stands is part of the verifier's
// own middleware, installed on the verifier itself (adoptVerifier), so there
// is no second layer to order or to leave out.
//
// No UnauthorizedHandler for a person's session: the default answers a refused
// one with the server's envelope and the refusal's own code
// ("session_revoked"), the sentence on the log line under its reference; a
// custom handler would replace the code with whatever it writes. The door for
// assistants has one, because its answer says where to read how to get in.
//
// An app's routes (Wiring.Handle) are told apart by the route the request
// matches, not by its path: a route an app declared public skips the check,
// and one it declared signed-in is checked even under a path the engine
// leaves public.
func (a *App) identityHTTPMiddleware() server.MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		engineRoutes := verifier.HTTPMiddleware(a.identityVerifier, a.engineRouteOptions())(next)
		// A signed-in route can answer under a probe's path, as /{page} does.
		signedIn := verifier.HTTPMiddleware(a.identityVerifier, verifier.MiddlewareOptions{Logger: a.Logger, NoOpenPaths: true})(next)
		door := a.assistantDoorMiddleware(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch a.appRouteSurface(r) {
			case Public:
				next.ServeHTTP(w, r)
			case SignedIn:
				signedIn.ServeHTTP(w, r)
			case AssistantDoor:
				door.ServeHTTP(w, r)
			default:
				engineRoutes.ServeHTTP(w, r)
			}
		})
	}
}

// engineRouteOptions are the options of the sign-in check in front of the
// engine's own routes.
func (a *App) engineRouteOptions() verifier.MiddlewareOptions {
	return verifier.MiddlewareOptions{
		Logger:                 a.Logger,
		PublicPaths:            server.PublicPaths(),
		SelfAuthenticatedPaths: server.SelfAuthenticatedPaths(),
	}
}

// appRouteSurface is the surface of the app route the router picks for the
// request, or 0 for a request no app route serves. The routes are fixed before
// the node serves (createHTTPServer seals them), so reading them needs no lock.
//
// Only the router says which route that is. It goes by the escaped path, the
// host and the method, so a path compared here could put the check of one route
// in front of another. The path of the door for assistants counts only where
// the router has no route: the door's check answers there whatever the method,
// and whether or not an app serves it, and nothing is served behind it.
func (a *App) appRouteSurface(r *http.Request) Surface {
	if len(a.appRoutes) == 0 || a.mux == nil {
		return 0
	}
	_, pattern := a.mux.Handler(r)
	if pattern == "" && a.assistantDoor != nil && r.URL.Path == a.assistantDoor.path {
		return AssistantDoor
	}
	return a.appRoutes[pattern]
}
