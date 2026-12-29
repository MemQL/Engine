package auth

import (
	"reflect"
	"testing"
)

func TestARoleThatComesWithTheProgram(t *testing.T) {
	t.Cleanup(func() { UnregisterTeamRole("post-room") })
	permissions := []string{"letters/send", "letters/see", "letters/send"}
	RegisterTeamRole("post-room", "Post room", permissions...)
	want := TeamRole{ID: "shipped-post-room", Name: "Post room", Permissions: []string{"letters/see", "letters/send"}}
	got := ShippedTeamRoles()
	if !reflect.DeepEqual(got, map[string]TeamRole{want.ID: want}) {
		t.Fatalf("registered: %+v", got)
	}
	got[want.ID].Permissions[0] = "letters/burn"
	delete(got, want.ID)
	if again := ShippedTeamRoles(); !reflect.DeepEqual(again[want.ID], want) {
		t.Errorf("whoever reads the registry changes it: %+v", again)
	}

	for why, register := range map[string]func(){
		"no slug":             func() { RegisterTeamRole("", "A", "letters/see") },
		"a slug with words":   func() { RegisterTeamRole("Post room", "A", "letters/see") },
		"no name":             func() { RegisterTeamRole("a", " ", "letters/see") },
		"the name of a place": func() { RegisterTeamRole("a", "Man Ager", "letters/see") },
		"no permission":       func() { RegisterTeamRole("a", "A") },
		"half a permission":   func() { RegisterTeamRole("a", "A", "letters") },
		"the slug twice":      func() { RegisterTeamRole("post-room", "A", "letters/see") },
		"the name twice":      func() { RegisterTeamRole("a", "POSTROOM", "letters/see") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s is registered", why)
				}
			}()
			register()
		}()
	}
	if len(ShippedTeamRoles()) != 1 {
		t.Error("a faulty declaration left something")
	}
}

func TestWhatARoleCanGive(t *testing.T) {
	t.Cleanup(func() { UnregisterPermissions("letters") })
	one := func(id string, who PermissionFor, money MoneyAnswer) Permission {
		return Permission{ID: id, Says: id, For: who, Money: money, Opens: []VerbResource{{Verb: "execute", Resource: "app:letters/" + id}}}
	}
	RegisterPermissions("letters", Own, one("see", ForTeam, NotMoney), one("stamp", ForTeam, IsMoney),
		one("help", ForEverybody, NotMoney), one("people", ForOwnerAndManager, NotMoney), one("close", ForOwner, NotMoney))
	for permission, want := range map[string]bool{"letters/see": true, "letters/stamp": false, "letters/help": false, "letters/people": false,
		"letters/close": false, "letters/gone": false, "gone/see": false, "see": false, "": false} {
		if GivenByARole(permission) != want {
			t.Errorf("%q: a role gives it is %t", permission, !want)
		}
	}
}

func TestTheRowOfAPersonsRole(t *testing.T) {
	id := PersonsRoleRowID("u1", "r1")
	if len(id) != 64 || id != PersonsRoleRowID("v1:identity:user:u1", "r1") {
		t.Errorf("two spellings of one person have two rows: %q", id)
	}
	if id == PersonsRoleRowID("u1", "r2") || id == PersonsRoleRowID("u2", "r1") {
		t.Error("two people or two roles share a row")
	}
}
