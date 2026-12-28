package auth

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

var readDesk = []VerbResource{{Verb: "read", Resource: "app:desk"}}

// opens is a whole permission that opens the given rights.
func opens(id string, rights ...VerbResource) Permission {
	return Permission{ID: id, Says: "See", For: ForTeam, Money: NotMoney, Opens: rights}
}

// register registers an app for the length of the test.
func register(t *testing.T, app string, offer Offer, permissions ...Permission) {
	t.Helper()
	t.Cleanup(func() { UnregisterPermissions(app) })
	RegisterPermissions(app, offer, permissions...)
}

// panicOf runs f and returns what it panicked with, or "" when it did not.
func panicOf(f func()) (message string) {
	defer func() {
		if r := recover(); r != nil {
			message = fmt.Sprint(r)
		}
	}()
	f()
	return ""
}

func TestPermissionsAreAnsweredAsDeclared(t *testing.T) {
	sendRight := VerbResource{Verb: "execute", Resource: "app:desk/send"}
	send := opens("send", sendRight)
	send.Says, send.Money, send.Needs = "Send", IsMoney, "see"
	rights := []VerbResource{readDesk[0]}
	register(t, "desk", Core, opens("see", rights...), send)
	register(t, "attic", Licensed)
	rights[0].Verb = "changed by the app that declared it"

	app, p, ok := PermissionThatOpens("execute", "app:desk/send")
	if !ok || app != "desk" || !reflect.DeepEqual(p, send) {
		t.Fatalf("who opens execute app:desk/send: %q %+v %v", app, p, ok)
	}
	if app, p, ok := PermissionThatOpens("read", "app:desk/send"); ok {
		t.Fatalf("nothing opens read app:desk/send, got %q %+v", app, p)
	}

	see := opens("see", readDesk...)
	want := []AppPermissions{
		{App: "attic", Offer: Licensed},
		{App: "desk", Offer: Core, Permissions: []Permission{see, send}},
	}
	got := Permissions()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("permissions by app, then as declared: got %+v", got)
	}

	got[1].Permissions[0].Says = "changed"
	got[1].Permissions[0].Opens[0].Verb = "changed"
	p.Opens[0].Verb = "changed"
	if again := Permissions(); !reflect.DeepEqual(again, want) {
		t.Fatalf("a caller changed the registry through a copy: %+v", again)
	}

	UnregisterPermissions("desk")
	if _, _, ok := PermissionThatOpens("execute", "app:desk/send"); ok {
		t.Fatal("an app that is unregistered still opens a right")
	}
}

// A permission may need one that the same call declares after it.
func TestADeclarationMayNeedOneDeclaredLater(t *testing.T) {
	send := opens("send", VerbResource{Verb: "execute", Resource: "app:desk/send"})
	send.Needs = "see"
	register(t, "desk", Own, send, opens("see", readDesk...))
}

func TestAFaultyDeclarationPanics(t *testing.T) {
	needing := func(id, needs, verb string) Permission {
		p := opens(id, VerbResource{Verb: verb, Resource: "app:desk"})
		p.Needs = needs
		return p
	}
	with := func(change func(*Permission)) []Permission {
		p := opens("see", readDesk...)
		change(&p)
		return []Permission{p}
	}
	for name, tc := range map[string]struct {
		app         string
		offer       Offer
		permissions []Permission
		says        string
	}{
		"money isn't answered":   {"desk", Core, with(func(p *Permission) { p.Money = 0 }), "say whether it is money"},
		"money answered oddly":   {"desk", Core, with(func(p *Permission) { p.Money = IsMoney + 1 }), "say whether it is money"},
		"everybody's money":      {"desk", Core, with(func(p *Permission) { p.For, p.Money = ForEverybody, IsMoney }), "desk see is money, which only the Owner has without a tick"},
		"the Managers' money":    {"desk", Core, with(func(p *Permission) { p.For, p.Money = ForOwnerAndManager, IsMoney }), "desk see is money, which only the Owner has without a tick"},
		"nobody it is for":       {"desk", Core, with(func(p *Permission) { p.For = 0 }), "say who it is for"},
		"somebody unknown":       {"desk", Core, with(func(p *Permission) { p.For = ForOwner + 1 }), "say who it is for"},
		"no words":               {"desk", Core, with(func(p *Permission) { p.Says = " " }), "needs words"},
		"no ID":                  {"desk", Core, with(func(p *Permission) { p.ID = "" }), "needs an ID"},
		"opens nothing":          {"desk", Core, with(func(p *Permission) { p.Opens = nil }), "opens nothing"},
		"no verb":                {"desk", Core, []Permission{opens("see", VerbResource{Resource: "app:desk"})}, "needs a verb and a resource"},
		"no resource":            {"desk", Core, []Permission{opens("see", VerbResource{Verb: "read"})}, "needs a verb and a resource"},
		"an untrimmed verb":      {"desk", Core, []Permission{opens("see", VerbResource{Verb: "read ", Resource: "app:desk"})}, "needs a verb and a resource"},
		"an untrimmed resource":  {"desk", Core, []Permission{opens("see", VerbResource{Verb: "read", Resource: " app:desk"})}, "needs a verb and a resource"},
		"needs a stranger":       {"desk", Core, []Permission{needing("see", "x", "read")}, "needs x, which desk does not have"},
		"a chain to a stranger":  {"desk", Core, []Permission{needing("send", "see", "execute"), needing("see", "x", "read")}, "desk see needs x, which desk does not have"},
		"needs itself":           {"desk", Core, []Permission{needing("see", "see", "read")}, "needs itself"},
		"a circle of needs":      {"desk", Core, []Permission{needing("see", "send", "read"), needing("send", "see", "execute")}, "needs itself"},
		"no offer":               {"desk", 0, []Permission{opens("see", readDesk...)}, "say whether it is core, licensed or an instance's own"},
		"an unknown offer":       {"desk", Own + 1, []Permission{opens("see", readDesk...)}, "say whether it is core, licensed or an instance's own"},
		"an untrimmed app name":  {" desk", Core, []Permission{opens("see", readDesk...)}, "needs a name, with no space around it"},
		"an untrimmed ID":        {"desk", Core, []Permission{opens("see ", readDesk...)}, "needs an ID, with no space around it"},
		"a right listed twice":   {"desk", Core, []Permission{opens("see", readDesk[0], readDesk[0])}, "desk see lists read app:desk twice"},
		"no app name":            {"", Core, []Permission{opens("see", readDesk...)}, "needs a name"},
		"the same ID twice":      {"desk", Core, []Permission{opens("see", readDesk...), opens("see", VerbResource{Verb: "execute", Resource: "app:desk"})}, "see twice"},
		"one right, two ways in": {"desk", Core, []Permission{opens("see", readDesk...), opens("look", readDesk...)}, "both open read app:desk"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(func() { UnregisterPermissions(tc.app) })
			got := panicOf(func() { RegisterPermissions(tc.app, tc.offer, tc.permissions...) })
			if !strings.HasPrefix(got, "auth.RegisterPermissions: ") || !strings.Contains(got, tc.says) {
				t.Fatalf("panic %q, want it to say %q", got, tc.says)
			}
			if left := Permissions(); len(left) != 0 {
				t.Fatalf("a refused declaration left %+v", left)
			}
		})
	}
}

// What one app has declared, no other declaration may take.
func TestASecondDeclarationCannotTakeTheFirst(t *testing.T) {
	register(t, "desk", Core, opens("see", readDesk...))
	want := Permissions()
	t.Cleanup(func() { UnregisterPermissions("shelf") })

	for name, tc := range map[string]struct {
		app, says  string
		permission Permission
	}{
		"the same app twice":     {"desk", "already registered", opens("send", VerbResource{Verb: "execute", Resource: "app:desk"})},
		"the same right in two":  {"shelf", "both open read app:desk", opens("see", readDesk...)},
		"one right of two taken": {"shelf", "both open read app:desk", opens("see", VerbResource{Verb: "read", Resource: "app:shelf"}, readDesk[0])},
	} {
		got := panicOf(func() { RegisterPermissions(tc.app, Core, tc.permission) })
		if !strings.HasPrefix(got, "auth.RegisterPermissions: ") || !strings.Contains(got, tc.says) {
			t.Errorf("%s: panic %q, want it to say %q", name, got, tc.says)
		}
		if left := Permissions(); !reflect.DeepEqual(left, want) {
			t.Errorf("%s: a refused declaration left %+v", name, left)
		}
	}
}
