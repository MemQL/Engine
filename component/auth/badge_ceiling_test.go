package auth

import (
	"maps"
	"testing"
)

// WHAT CAN BE THE LIMIT OF A BADGE. A role that the instance has and that stands below the
// owner, by its rank and not by its name, however it is written. Nobody makes a role that
// reaches their own. A catalog takes a rank as a row has it all the same, so it may have a
// role that stands with the owner or above, and that is no limit either.
func TestUsableBadgeCeiling(t *testing.T) {
	shipped := map[Role]bool{
		RoleDeveloper: true, RoleAdmin: true, RoleWriter: true, RoleReader: true, " Developer ": true, "WRITER": true,
		RoleOwner: false, "Owner": false, " OWNER ": false, "": false, " ": false, unreadRole: false,
	}
	ofItsOwn := maps.Clone(shipped)
	maps.Copy(ofItsOwn, map[Role]bool{
		"user": true, "Viewer": true, "first-mate": true, "First-Mate": true,
		"co-owner": false, "Co-Owner": false, "chair": false, "retired-lead": false,
	})
	for name, tc := range map[string]struct {
		catalog CapabilityCatalog // nil: the built-in table answers
		usable  map[Role]bool
	}{
		"the built-in table answers": {nil, shipped},
		"a catalog answers": {&fakeCatalog{
			ranks: map[string]int{
				"chair": 401, "owner": 400, "co-owner": 400, "first-mate": 399, "developer": 300, "retired-lead": 250,
				"admin": 200, "user": 100, "writer": 100, "viewer": 50, "reader": 50,
			},
			off: map[string]bool{"retired-lead": true},
		}, ofItsOwn},
		// Where the owner has no rank, nothing is known to stand below them.
		"a catalog without the owner answers": {&fakeCatalog{ranks: map[string]int{"developer": 300, "reader": 50}},
			map[Role]bool{RoleOwner: false, RoleDeveloper: false, RoleReader: false}},
	} {
		t.Run(name, func(t *testing.T) {
			installFake(t, tc.catalog)
			for role, want := range tc.usable {
				if got := UsableBadgeCeiling(role); got != want {
					t.Errorf("UsableBadgeCeiling(%q) = %t, want %t", role, got, want)
				}
			}
		})
	}
}

// WHICH ROLE NO TERMINAL LENDS. One that this node knows and that is no limit: the owner's,
// however it is written, and any that stands as high. One that it does not know is not taken
// for one of them, and nor is one that has been retired.
func TestNoTerminalLends(t *testing.T) {
	eachOwnersCeiling(t, func(t *testing.T, role Role) {
		if !NoTerminalLends(role) {
			t.Errorf("NoTerminalLends(%q) = false", role)
		}
	})
	for node, catalog := range map[string]CapabilityCatalog{
		"the built-in table answers": nil,
		"a catalog answers": &fakeCatalog{
			ranks: map[string]int{"owner": 400, "first-mate": 399, "developer": 300, "retired-lead": 250, "admin": 200, "writer": 100, "reader": 50},
			off:   map[string]bool{"retired-lead": true},
		},
	} {
		t.Run(node, func(t *testing.T) {
			installFake(t, catalog)
			for _, role := range []Role{"first-mate", RoleDeveloper, " Developer ", RoleAdmin, RoleWriter, RoleReader, "retired-lead", unreadRole, ""} {
				if NoTerminalLends(role) {
					t.Errorf("NoTerminalLends(%q) = true", role)
				}
			}
		})
	}
}

// eachOwnersCeiling runs a test for every way a badge can name a limit that is as high as
// the owner: the owner's role, however it is written, on a node that has read the roles of
// the instance and on one that has not, and a role that stands with the owner.
func eachOwnersCeiling(t *testing.T, run func(t *testing.T, ceiling Role)) {
	t.Helper()
	roles := &fakeCatalog{ranks: map[string]int{
		"owner": 400, "co-owner": 400, "chair": 450, "developer": 300, "admin": 200, "writer": 100, "reader": 50}}
	for name, tc := range map[string]struct {
		catalog CapabilityCatalog // nil: the built-in table answers
		ceiling Role
	}{
		"the owner's role":                           {nil, "owner"},
		"the owner's role in capitals":               {nil, "Owner"},
		"the owner's role, by a catalog":             {roles, "owner"},
		"the owner's role in capitals, by a catalog": {roles, "OWNER"},
		"a role that stands with the owner":          {roles, "co-owner"},
		"a role that stands above the owner":         {roles, "chair"},
	} {
		t.Run(name, func(t *testing.T) {
			installFake(t, tc.catalog)
			run(t, tc.ceiling)
		})
	}
}
