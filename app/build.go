package app

import "log/slog"

// buildSignInNode builds the sign-in node: the OAuth-style token endpoints,
// the passkey and magic-link sign-in routes, and the JWKS feed every other
// node uses to verify access tokens.
//
// It needs the configuration, the database (audit, magic-link and
// access-request rows), the engine, the core integrations and the base
// transport, plus the identity routes. Untagged, so one test binary can build
// both node types; Build picks one by build tag.
func buildSignInNode(serviceLogger *slog.Logger, version string, overrides Overrides) *App {
	a := newApp(serviceLogger, version, overrides)
	// The sign-in node owns the signing keys: it does not verify bearers
	// against a remote JWKS, so it installs no per-node verifier.
	a.verifierRequired = false
	a.configAndAuth()
	a.databaseAndConcepts()
	a.engineAndBus()
	a.integrationsIdentity()
	a.transportBase()
	a.transportIdentity()
	a.createHTTPServer()
	a.cluster()
	a.Dependencies = append(a.Dependencies, a.grpcServer)
	a.Dependencies = append(a.Dependencies, a.httpServer)
	return a
}

// buildAPINode builds the API node: the gRPC and WebSocket surface every
// client dials, and the mesh root. Untagged for the reason buildSignInNode
// gives.
func buildAPINode(serviceLogger *slog.Logger, version string, overrides Overrides) *App {
	a := newApp(serviceLogger, version, overrides)
	a.configAndAuth()
	a.databaseAndConcepts()
	a.engineAndBus()
	a.integrationsCore()
	a.transportBase()
	a.createHTTPServer()
	a.cluster()
	a.Dependencies = append(a.Dependencies, a.grpcServer)
	a.Dependencies = append(a.Dependencies, a.httpServer)
	return a
}
