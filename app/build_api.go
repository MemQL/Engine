//go:build !identity

package app

import (
	"log/slog"

	"github.com/MemQL/Engine/component/node"
)

// Build constructs the API node: with -tags bff, and as the untagged default.
// Untagged, MEMQL_NODE_TYPE picks the node instead, as it picks the type the
// node joins the mesh as: "identity" builds the sign-in node, and an app's
// node type (RegisterNodeType) builds that app's node.
func Build(serviceLogger *slog.Logger, version string, overrides Overrides) *App {
	switch t := node.ConfiguredNodeType(); {
	case t == node.NodeTypeIdentity:
		return buildSignInNode(serviceLogger, version, overrides)
	case isAppNodeType(t):
		return buildAppNode(serviceLogger, version, overrides, t)
	default:
		return buildAPINode(serviceLogger, version, overrides)
	}
}
