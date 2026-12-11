package node

import (
	"fmt"
	"strings"
)

// roles.go -- the node roles as data (memql#5727).
//
// A node role is one engine binary. This table is the one Go reading of the
// role set: ValidNodeTypes is derived from it. The engine's own roles are
// below; a MemQL app adds the role of its own node program with RegisterRole.
//
// MESH is the one fact that is not a name. A mesh role joins the peer mesh:
// it discovers and dials a parent, relays broadcast events, and is what the
// event bridge addresses. identity is a real role that is NOT a mesh worker
// -- it is the node-token issuer and has no node token of its own to dial
// with -- which is why ValidNodeTypes, the mesh-dialable subset, has always
// left it out.

// NodeRole is one role a node can play in the cluster.
type NodeRole struct {
	// Type is the role's name: its build tag, its image suffix and its
	// MEMQL_NODE_TYPE value.
	Type NodeType
	// Description says what the role does, in one sentence.
	Description string
	// Mesh is true for the roles that join the peer mesh (ValidNodeTypes).
	Mesh bool
}

// nodeRoles is the role set: the engine's own roles, then the ones apps
// registered.
var nodeRoles = []NodeRole{
	{
		Type:        NodeTypeIdentity,
		Description: "The identity service: sign-in, the OAuth token endpoints, the JWKS feed and the node-token issuer.",
		Mesh:        false,
	},
	{
		Type:        NodeTypeBFF,
		Description: "The client-facing node: the gRPC and WebSocket surface every client dials, and the mesh root.",
		Mesh:        true,
	},
}

// RegisterRole adds the role of an app's own node program. It joins the mesh,
// so the changes the app's concepts forward reach it. Call it from the app
// package's init(), before any node starts; it panics on a programming
// error: an empty or malformed type, or one already registered.
func RegisterRole(nodeType NodeType, description string) {
	t := NodeType(strings.TrimSpace(string(nodeType)))
	if !validRoleName(string(t)) {
		panic(fmt.Sprintf("node.RegisterRole: %q is not a node type: use lower-case letters, digits and hyphens", nodeType))
	}
	if _, taken := RoleFor(t); taken {
		panic(fmt.Sprintf("node.RegisterRole: the node type %q is already registered", t))
	}
	nodeRoles = append(nodeRoles, NodeRole{Type: t, Description: strings.TrimSpace(description), Mesh: true})
	ValidNodeTypes[t] = true
}

// validRoleName is a node type's spelling: a DNS label, because it names
// the program's image and its peers' addresses.
func validRoleName(name string) bool {
	if name == "" || len(name) > 63 || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// Roles returns the role set. The slice is a copy; callers may reorder it.
func Roles() []NodeRole {
	return append([]NodeRole(nil), nodeRoles...)
}

// RoleFor returns the role named t, and false when t names no role.
func RoleFor(t NodeType) (NodeRole, bool) {
	for _, r := range nodeRoles {
		if r.Type == t {
			return r, true
		}
	}
	return NodeRole{}, false
}

// meshNodeTypes is the mesh subset of the role table, as a set.
func meshNodeTypes() map[NodeType]bool {
	out := make(map[NodeType]bool, len(nodeRoles))
	for _, r := range nodeRoles {
		if r.Mesh {
			out[r.Type] = true
		}
	}
	return out
}
