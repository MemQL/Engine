package auth

import "testing"

// A ROLE THIS NODE DOES NOT KNOW. The row of a person can name a role that the
// node has not read yet, or one that nobody made. As the role of whoever acts it
// gives nothing. As the role of whoever is acted on it does not say how high
// they stand, so nobody is above them by rank; an owner acts on everybody.

const unreadRole = "support-lead"

// whateverAnswers runs a test once by the built-in table and once by a catalog,
// neither of which has the role above. The catalog has a role that is retired.
func whateverAnswers(t *testing.T, run func(t *testing.T)) {
	managesPeople := map[VerbResource]bool{{Verb: VerbUpdate, Resource: ResourcePrincipal}: true}
	for name, catalog := range map[string]CapabilityCatalog{
		"the built-in table answers": nil,
		"a catalog answers": &fakeCatalog{
			ranks: map[string]int{
				"owner": 400, "developer": 300, "admin": 200, "user": 100, "writer": 100, "viewer": 50, "reader": 50, "retired-lead": 250,
			},
			grants: map[string]map[VerbResource]bool{"owner": managesPeople, "developer": managesPeople, "admin": managesPeople},
			off:    map[string]bool{"retired-lead": true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			installFake(t, catalog)
			run(t)
		})
	}
}

func TestOnlyAnOwnerActsOnAPersonWhoseRoleIsNotKnown(t *testing.T) {
	whateverAnswers(t, func(t *testing.T) {
		if RoleRank(unreadRole) != 0 {
			t.Fatalf("%s ranks %d", unreadRole, RoleRank(unreadRole))
		}
		for _, spelled := range []string{unreadRole, " Support-Lead "} {
			person := PrincipalOf("person", spelled)
			for _, role := range []Role{RoleDeveloper, RoleAdmin, RoleWriter} {
				actor := PrincipalOf("actor", string(role))
				for _, verb := range []GovernVerb{GovernUpdate, GovernDelete} {
					if GovernPrincipal(actor, person, verb) {
						t.Errorf("%s may %s a person who is %q", role, verb, spelled)
					}
				}
				if CompareRank(actor, person) >= 0 {
					t.Errorf("%s stands level with or above a person who is %q", role, spelled)
				}
			}
			for _, role := range []Role{RoleDeveloper, RoleAdmin} {
				if got := MayAssignRole(UserContext{ID: "actor", Role: role}, AssignOnReRole, "person", spelled, "writer", nil); got != AssignTargetOutranks {
					t.Errorf("%s changes the role of a person who is %q: %q, want %q", role, spelled, got, AssignTargetOutranks)
				}
			}

			owner := PrincipalOf("owner", string(RoleOwner))
			if !GovernPrincipal(owner, person, GovernUpdate) || !GovernPrincipal(owner, person, GovernDelete) || CompareRank(owner, person) <= 0 {
				t.Errorf("the owner may not act on a person who is %q", spelled)
			}
			if got := MayAssignRole(UserContext{ID: "owner", Role: RoleOwner}, AssignOnReRole, "person", spelled, "writer", nil); got != AssignAllowed {
				t.Errorf("the owner changes the role of a person who is %q: %q", spelled, got)
			}

			if !GovernPrincipal(person, PrincipalOf("person", spelled), GovernUpdate) {
				t.Errorf("a person who is %q may not act on themselves", spelled)
			}
			if GovernPrincipal(person, PrincipalOf("other", string(RoleReader)), GovernUpdate) {
				t.Errorf("a person who is %q acts on somebody else", spelled)
			}
		}
	})
}

// TestAPersonWhoseRoleIsKnownIsComparedByRank: no role at all is not an unknown
// one, nor is a role that is retired, and a name in another spelling is the role
// it names.
func TestAPersonWhoseRoleIsKnownIsComparedByRank(t *testing.T) {
	whateverAnswers(t, func(t *testing.T) {
		people := map[string]bool{
			"": true, "  ": true, "reader": true, "viewer": true, "writer": true, "user": true, "Writer": true,
			"admin": false, " ADMIN ": false, "developer": false, "Developer": false, "owner": false, "Owner": false,
		}
		if InstalledCapabilityCatalog() != nil {
			people["retired-lead"] = true
		}
		for role, below := range people {
			admin, person := PrincipalOf("actor", string(RoleAdmin)), PrincipalOf("person", role)
			if person.RoleUnknown {
				t.Errorf("%q is a role the node does not know", role)
			}
			if person.IsOwner != isOwnerRung(role) {
				t.Errorf("%q: owner = %v", role, person.IsOwner)
			}
			if got := GovernPrincipal(admin, person, GovernUpdate); got != below {
				t.Errorf("an administrator acts on a person who is %q = %v, want %v", role, got, below)
			}
			if got := CompareRank(admin, person) > 0; got != below {
				t.Errorf("an administrator is above a person who is %q = %v, want %v", role, got, below)
			}
		}
		if got := CompareRank(PrincipalOf("a", "admin"), PrincipalOf("b", "admin")); got != 0 {
			t.Errorf("two administrators compare as %d", got)
		}
	})
}
