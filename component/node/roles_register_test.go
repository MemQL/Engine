package node

import (
	"maps"
	"strings"
	"testing"
)

// keepRoles puts the role set back when the test ends: a registered role
// lasts for the process, and the other tests here read the engine's own.
func keepRoles(t *testing.T) {
	t.Helper()
	roles := append([]NodeRole(nil), nodeRoles...)
	valid := maps.Clone(ValidNodeTypes)
	t.Cleanup(func() {
		nodeRoles = roles
		ValidNodeTypes = valid
	})
}

func TestAnAppsNodeTypeJoinsTheMeshAsARole(t *testing.T) {
	keepRoles(t)
	RegisterRole("notices", "the node that serves posted notices")

	role, ok := RoleFor("notices")
	if !ok {
		t.Fatal("the registered role is not in the role set")
	}
	if !role.Mesh || role.Description != "the node that serves posted notices" {
		t.Errorf("RoleFor(notices) = %+v, want a mesh role with its description", role)
	}
	if !ValidNodeTypes["notices"] {
		t.Error("the registered role is not a mesh node type, so its node would not join the mesh")
	}
	if _, ok := BootstrapFor("notices").(*BFFBootstrap); !ok {
		t.Error("an app's node does not start the mesh's parts the API node starts")
	}
	if isDialableType("notices") {
		t.Error("the API node would dial an app's node itself, as it dials the sign-in node")
	}
}

func TestRegisterRoleRefusesAProgrammingError(t *testing.T) {
	keepRoles(t)
	RegisterRole("notices", "the node that serves posted notices")
	for _, tc := range []struct {
		name, nodeType, want string
	}{
		{"an empty type", " ", "is not a node type"},
		{"an upper-case letter", "Notices", "is not a node type"},
		{"a space", "posted notices", "is not a node type"},
		{"a leading hyphen", "-notices", "is not a node type"},
		{"the sign-in node's type", "identity", "already registered"},
		{"the API node's type", "bff", "already registered"},
		{"a type registered twice", "notices", "already registered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				r := recover()
				msg, _ := r.(string)
				if !strings.Contains(msg, tc.want) {
					t.Errorf("RegisterRole(%q) panicked with %v, want one saying %q", tc.nodeType, r, tc.want)
				}
			}()
			RegisterRole(NodeType(tc.nodeType), "a role")
		})
	}
}

func TestTheConfiguredNodeTypeIsTheOneNewIdentityResolves(t *testing.T) {
	t.Setenv("MEMQL_NODE_TYPE", " Notices ")
	want, _ := resolveNodeType(CompiledNodeType(), CompiledNodeTypeIsTagged(), "notices")
	if got := ConfiguredNodeType(); got != want {
		t.Errorf("ConfiguredNodeType() = %q, want %q", got, want)
	}
}
