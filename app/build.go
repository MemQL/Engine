package app

import (
	"log/slog"

	"github.com/MemQL/Engine/component/node"
)

// buildSignInNode builds the sign-in node: the OAuth-style token endpoints,
// the passkey and magic-link sign-in routes, and the JWKS feed every other
// node uses to verify access tokens.
//
// It needs the configuration, the database (audit, magic-link and
// access-request rows), the engine, the core integrations and the base
// transport, plus the identity routes. Untagged, so one test binary can build
// every node type; Build picks one by build tag, or untagged by
// MEMQL_NODE_TYPE.
func buildSignInNode(serviceLogger *slog.Logger, version string, overrides Overrides) *App {
	a := newApp(serviceLogger, version, overrides)
	a.signInEngine()
	a.integrationsIdentity()
	a.transportBase()
	a.transportIdentity()
	a.createHTTPServer()
	a.cluster()
	a.Dependencies = append(a.Dependencies, a.grpcServer)
	a.Dependencies = append(a.Dependencies, a.httpServer)
	return a
}

// signInEngine is the sign-in node as far as its engine: configured, on its
// database, with nothing served yet.
func (a *App) signInEngine() {
	a.nodeType = node.NodeTypeIdentity
	// The sign-in node owns the signing keys: it does not verify bearers
	// against a remote JWKS, so it installs no per-node verifier.
	a.verifierRequired = false
	a.configAndAuth()
	a.databaseAndConcepts()
	a.engineAndBus()
}

// buildAPINode builds the API node: the gRPC and WebSocket surface every
// client dials, and the mesh root. Untagged for the reason buildSignInNode
// gives.
func buildAPINode(serviceLogger *slog.Logger, version string, overrides Overrides) *App {
	a := newApp(serviceLogger, version, overrides)
	a.nodeType = node.NodeTypeBFF
	a.configAndAuth()
	a.databaseAndConcepts()
	a.engineAndBus()
	a.integrationsCore()
	a.runWirings()
	a.transportBase()
	a.createHTTPServer()
	a.cluster()
	a.Dependencies = append(a.Dependencies, a.grpcServer)
	a.Dependencies = append(a.Dependencies, a.httpServer)
	return a
}

// buildAppNode builds an app's own node program (RegisterNodeType): the
// engine's configuration, database, engine and mesh, with the apps' wirings,
// and an HTTP server that serves the routes they declare and the engine's
// probes. It serves no engine API: no gRPC stream, gateway or WebSocket
// bridge. Its sign-in check is the API node's, which an app's public route
// skips by the route it declared, not by a list of paths.
func buildAppNode(serviceLogger *slog.Logger, version string, overrides Overrides, nodeType node.NodeType) *App {
	a := newApp(serviceLogger, version, overrides)
	a.nodeType = nodeType
	a.appNode = true
	a.configAndAuth()
	a.databaseAndConcepts()
	a.engineAndBus()
	a.integrationsCore()
	a.runWirings()
	a.createHTTPServer()
	a.cluster()
	a.Dependencies = append(a.Dependencies, a.httpServer)
	return a
}
