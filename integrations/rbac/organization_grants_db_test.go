package rbac

import (
	"fmt"
	"testing"

	componentAuth "github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// RIGHTS OF THE ORGANIZATION'S PEOPLE ARE ITS MANAGERS' TO GIVE AND TO DENY while it has an owner of
// its own: whoever helps run the instance needs a place in it, Admin or above, and above the person's.
// What its owner may do is decided by whoever owns the instance alone, by name and through a group that
// they are in. While one person has both owner roles, and about whoever is not in the organization, the
// rules on rank decide.

func TestRightsInTheOrganizationAreGivenAndDeniedByItsManagers(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	// A role that was made on the instance, below an operator's: it decides who may do what.
	const peopleLead = "people-lead"
	catalog := accessCatalog(harbor)
	catalog.ranks[peopleLead], catalog.canonical[peopleLead], catalog.names[peopleLead] = 150, peopleLead, "People lead"
	catalog.grants[peopleLead] = map[componentAuth.VerbResource]bool{
		{Verb: "read", Resource: "app:first"}: true, {Verb: "read", Resource: "data"}: true, {Verb: "update", Resource: "data"}: true,
		{Verb: "read", Resource: "principal"}: true, {Verb: "update", Resource: "principal"}: true,
	}
	componentAuth.SetCapabilityCatalog(catalog)

	type caller struct {
		id    string
		role  componentAuth.Role
		place string // in the organization, "" for none
	}
	callers := map[string]caller{
		"whoever owns the instance": {w.person("owner", "owner"), "owner", ""},
		"a Developer":               {w.person("dev", "developer"), "developer", ""},
		"an Admin":                  {w.person("adm", "admin"), "admin", ""},
		"a Developer who looks":     {w.person("looks", "developer"), "developer", "viewer"},
		"an Admin who works":        {w.person("works", "admin"), "admin", "member"},
		"a Developer who manages":   {w.person("manages", "developer"), "developer", "admin"},
		"an Admin who manages":      {w.person("administers", "admin"), "admin", "admin"},
		"a role made here":          {w.person("lead", peopleLead), peopleLead, "member"},
	}
	theirOwner := w.person("self-owner", "viewer")
	member, second, outside := w.person("member", "writer"), w.person("second", "writer"), w.person("outside", "writer")
	const everybody = "acct-self"
	team, board := w.id("team"), w.id("board") // one of the organization's, and one of no account
	w.primary(callers["whoever owns the instance"].id, false)
	w.group(team, "custom", "self")
	w.group(board, "custom", "")
	for _, in := range []struct{ group, account, person string }{
		{everybody, "self", member}, {everybody, "self", second}, {everybody, "self", callers["a role made here"].id}, {everybody, "self", theirOwner},
		{team, "self", member}, {board, "", member}, {board, "", theirOwner},
	} {
		w.join(in.group, in.account, in.person)
	}

	type act struct {
		kind, subject, effect string
		takesBack             bool
	}
	acts := map[string]act{}
	for who, about := range map[string]struct{ kind, subject string }{
		"a Member": {"user", member}, "one of its Admins": {"user", second}, "its owner": {"user", theirOwner}, "somebody outside": {"user", outside},
		"a team": {"group", team}, "everybody": {"group", everybody}, "a group of no account": {"group", board},
	} {
		acts["gives "+who+" a right"] = act{about.kind, about.subject, "allow", false}
		acts["denies "+who+" a right"] = act{about.kind, about.subject, "deny", false}
		acts["takes a right back from "+who] = act{about.kind, about.subject, "allow", true}
		acts["lifts what was denied to "+who] = act{about.kind, about.subject, "deny", true}
	}
	// each has everybody do everything, and compares the code of the refusal, "" for none, and what is written.
	each := func(t *testing.T, want func(c caller, a act) string) {
		t.Helper()
		for who, c := range callers {
			for what, a := range acts {
				grant := componentAuth.GrantRowID(a.kind, a.subject, "read", "app:first")
				code := ""
				if a.takesBack {
					w.grantTo(a.kind, a.subject, "read", "app:first", a.effect)
					_, code = w.lift(accessCaller(c.id, c.role), grant)
				} else {
					_, code = w.decide(accessCaller(c.id, c.role), a.kind, a.subject, "read", "app:first", a.effect)
				}
				if expected := want(c, a); code != expected {
					t.Errorf("%s %s: refused %q, want %q", who, what, code, expected)
				}
				if stands := w.active(grant); stands != (a.takesBack == (code != "")) {
					t.Errorf("%s %s: refused %q, and the right is there: %v", who, what, code, stands)
				}
				if w.active(grant) {
					w.exec(fmt.Sprintf(`mutation deactivateGrant(grantId: %s)`, langparser.QuoteString(grant)))
				}
			}
		}
	}

	t.Run("one person has both owner roles", func(t *testing.T) {
		each(t, func(c caller, a act) string {
			if c.role == peopleLead && a == acts["lifts what was denied to everybody"] {
				return codeGrantCapabilityNotHeld // it was denied to them too
			}
			return ""
		})
	})

	w.primary(theirOwner, true)
	w.place("self", member, "member")
	w.place("self", second, "admin")
	for _, c := range callers {
		if c.place != "" {
			w.place("self", c.id, c.place)
		}
	}
	t.Run("the organization has an owner of its own", func(t *testing.T) {
		each(t, func(c caller, a act) string {
			operator := componentAuth.IsClusterOperator(c.role)
			bindsItsOwner := a.subject == theirOwner || a.subject != team && a.kind == "group" && a.effect == "deny" && !a.takesBack
			switch {
			case c.role == "owner":
				return ""
			case c.place != "" && a == acts["lifts what was denied to everybody"]:
				return codeGrantCapabilityNotHeld
			case a.subject == everybody && c.role != "developer":
				return codeGrantSubjectOutranksCaller // Developers are in it now
			case bindsItsOwner:
				return codeGrantClientNotManaged
			case a.subject == outside || a.subject == board || !operator:
				return ""
			case c.place != "admin" || a.subject == second:
				return codeGrantClientNotManaged
			}
			return ""
		})
	})

	// Whoever owns the organization and helps run the instance decides about everybody in it, and
	// through a group that they are in about themselves too.
	w.primary(callers["a Developer who manages"].id, true)
	t.Run("its owner is a Developer of the instance", func(t *testing.T) {
		c := callers["a Developer who manages"]
		for what, a := range acts {
			if a.takesBack {
				continue
			}
			ok, code := w.decide(accessCaller(c.id, c.role), a.kind, a.subject, "read", "app:first", a.effect)
			if !ok {
				t.Errorf("%s: refused %q", what, code)
				continue
			}
			w.exec(fmt.Sprintf(`mutation deactivateGrant(grantId: %s)`, langparser.QuoteString(componentAuth.GrantRowID(a.kind, a.subject, "read", "app:first"))))
		}
	})
}

// NOBODY SHUTS OUT WHOEVER OWNS THE INSTANCE. A manager of the organization denies one of its groups
// a right and puts the Instance Owner in it, by the place that they were given there: it takes nothing
// from them, and they lift it.
func TestAGroupOfTheOrganizationShutsTheInstanceOwnerOutOfNothing(t *testing.T) {
	w := newAccessWorld(t)
	w.installCatalog(w.id("harbor"))
	owner, manager := w.person("owner", "owner"), w.person("dev", "developer")
	colleague := w.person("colleague", "developer")
	w.primary(w.person("self-owner", "viewer"), true)
	w.group("acct-self", "account", "self")
	w.place("self", manager, "admin")
	w.place("self", owner, "member")
	w.place("self", colleague, "member")
	team := w.id("team")
	w.group(team, "custom", "self")
	if ok, code := w.decide(accessCaller(manager, "developer"), "group", team, "read", "app:first", "deny"); !ok {
		t.Fatalf("denied to a group that nobody is in: %q", code)
	}
	state := w.accountAccess(accessCaller(manager, "developer"), "self")
	if _, err := w.eng.Execute(accessCaller(manager, "developer"), fmt.Sprintf(`builtin accountAccessUpdate(accountId: "self", revision: %s, operation: "groupMembers", groupId: %s, userIds: [%s, %s])`,
		langparser.QuoteString(fmt.Sprint(state["revision"])), langparser.QuoteString(team), langparser.QuoteString(owner), langparser.QuoteString(colleague))); err != nil {
		t.Fatal(err)
	}
	for who, role := range map[string]componentAuth.Role{owner: "owner", colleague: "developer"} {
		if holds := w.holdsForTheCluster(who, role, "read", "app:first"); holds != (who == owner) {
			t.Errorf("%s on the instance: %v", role, holds)
		}
		if holds := w.eng.OrganizationCapable(accessCaller(who, role), "self", "read", "app:first"); holds != (who == owner) {
			t.Errorf("%s in the organization: %v", role, holds)
		}
	}
	if ok, code := w.lift(accessCaller(owner, "owner"), componentAuth.GrantRowID("group", team, "read", "app:first")); !ok {
		t.Errorf("the Instance Owner lifts it: %q", code)
	}
}
