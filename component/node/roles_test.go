package node

// roles_test.go -- the role table in roles.go is the node-type set, and
// ValidNodeTypes is held to it here (memql#5727): it is derived from the table,
// so this is the guard against someone re-typing it as a literal map again.
//
// Nothing here may depend on which build tag compiled the package.

import (
	"sort"
	"strings"
	"testing"
)

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func TestRolesAreWellFormed(t *testing.T) {
	seen := map[NodeType]bool{}
	for _, r := range Roles() {
		if r.Type == "" {
			t.Error("a role has no type")
		}
		if seen[r.Type] {
			t.Errorf("role %q is listed twice", r.Type)
		}
		seen[r.Type] = true
		if strings.TrimSpace(r.Description) == "" {
			t.Errorf("role %q has no description", r.Type)
		}
		got, ok := RoleFor(r.Type)
		if !ok || got != r {
			t.Errorf("RoleFor(%q) = %+v, %v; want the table's row", r.Type, got, ok)
		}
	}
	if _, ok := RoleFor("nosuchrole"); ok {
		t.Error("RoleFor answered for an unknown node type")
	}
	if len(seen) != 2 {
		t.Errorf("the role table has %d roles, want 2; a role added or retired is a change to "+
			"every list this file holds to the table -- update them together, then this count", len(seen))
	}
}

// TestMeshRolesEqualValidNodeTypes: the mesh column IS ValidNodeTypes.
func TestMeshRolesEqualValidNodeTypes(t *testing.T) {
	var mesh []string
	for _, r := range Roles() {
		if r.Mesh {
			mesh = append(mesh, string(r.Type))
		}
	}
	var valid []string
	for nt, ok := range ValidNodeTypes {
		if ok {
			valid = append(valid, string(nt))
		}
	}
	if a, b := strings.Join(sortedCopy(mesh), ","), strings.Join(sortedCopy(valid), ","); a != b {
		t.Errorf("mesh roles %s != ValidNodeTypes %s", a, b)
	}
}

// TestIdentityIsTheOneNonMeshRole pins the role that exists but does not join
// the mesh. identity is the node-token issuer and has no node token to dial
// with. Admitting it to the mesh set starts the worker dialer on it, tokenless
// (memql#5115).
func TestIdentityIsTheOneNonMeshRole(t *testing.T) {
	var nonMesh []string
	for _, r := range Roles() {
		if !r.Mesh {
			nonMesh = append(nonMesh, string(r.Type))
		}
	}
	if got := strings.Join(sortedCopy(nonMesh), ","); got != "identity" {
		t.Errorf("non-mesh roles = %s, want identity", got)
	}
}
