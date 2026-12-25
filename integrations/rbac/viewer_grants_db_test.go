package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/uptrace/bun"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// WHAT A VIEWER GIVES BY NAME. In an organization with an owner of its own a Viewer holds no more
// than a viewer's role does, whatever theirs holds on the instance. What they do not hold there
// they give to nobody in it and deny nobody, and take back from nobody either.

// primary writes the primary account with its owner, who is the instance's as well unless the
// organization has one of its own, and its group. Both go at the end of the test: no other has them.
func (w *accessWorld) primary(owner string, separate bool) {
	w.t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"name": "Primary", "ownerUserId": owner, "status": "active", "domainStatus": "unverified", "separateOwnership": separate,
	})
	row := memorynodes.MemoryNode{ID: "v1:accounts:account:self", Concept: "v1:accounts:account", Type: memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(), CreatedBy: "access-db-fixture", Schema: json.RawMessage(`{}`), Payload: payload}
	if _, err := accessEngineState.db.NewInsert().Model(&row).Exec(context.Background()); err != nil {
		w.t.Fatal(err)
	}
	w.eng.InvalidateCacheForConcept(row.Concept)
	w.group("acct-self", "account", "self")
	w.t.Cleanup(func() {
		_, err := accessEngineState.db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).
			Where("id IN (?) OR id LIKE ?", bun.In([]string{row.ID, "v1:identity:group:acct-self"}), "v1:identity:groupMembership:acct-self-%").Exec(context.Background())
		if err != nil {
			w.t.Error(err)
		}
		w.eng.InvalidateCacheForConcept(row.Concept)
	})
}

func TestAViewerGivesByNameOnlyWhatTheyHoldInTheOrganization(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	// A role that was made on the instance: it decides who may do what, and changes data.
	const lead = "people-lead"
	catalog := accessCatalog(harbor)
	catalog.ranks[lead], catalog.canonical[lead], catalog.names[lead] = 150, lead, "People lead"
	catalog.grants[lead] = map[componentAuth.VerbResource]bool{
		{Verb: "read", Resource: "data"}: true, {Verb: "create", Resource: "data"}: true, {Verb: "update", Resource: "data"}: true,
		{Verb: "read", Resource: "principal"}: true, {Verb: "update", Resource: "principal"}: true,
	}
	componentAuth.SetCapabilityCatalog(catalog)
	clients := w.organization(harbor)
	owner, manager, adm, colleague := w.person("self-owner", "viewer"), w.person("manager", lead), w.person("adm", "admin"), w.person("colleague", "writer")
	team := w.id("team")
	w.primary(w.id("owner"), false)
	w.group(team, "custom", "self")
	for _, group := range []string{"acct-self", team} {
		for _, person := range []string{manager, colleague} {
			w.join(group, "self", person)
		}
	}
	w.join(clients, harbor, manager)
	w.place(harbor, manager, "admin")

	undo := func(id string) {
		w.exec(fmt.Sprintf(`mutation deactivateGrant(grantId: %s)`, langparser.QuoteString(id)))
	}
	// tries is each of these that somebody does, one after the other, with the code that it is refused
	// with. What was done is undone.
	tries := func(person string, role componentAuth.Role) map[string]string {
		t.Helper()
		asks := func() context.Context { return accessCaller(person, role) }
		codes := map[string]string{}
		for what, g := range map[string]struct{ kind, subject, verb, effect string }{
			"gives a colleague a right that they read by": {"user", colleague, "read", "allow"},
			"gives a colleague a right that changes data": {"user", colleague, "update", "allow"},
			"denies a colleague that right":               {"user", colleague, "update", "deny"},
			"gives it to a group that they are in":        {"group", team, "update", "allow"},
			"gives it to a client account's group":        {"group", clients, "update", "allow"},
		} {
			_, codes[what] = w.decide(asks(), g.kind, g.subject, g.verb, "data", g.effect)
			if id := componentAuth.GrantRowID(g.kind, g.subject, g.verb, "data"); w.active(id) {
				undo(id)
			}
		}
		for _, effect := range []string{"allow", "deny"} {
			given := w.grantTo("user", colleague, "update", "data", effect)
			_, codes["takes back what a colleague was given with "+effect] = w.lift(asks(), given)
			if w.active(given) {
				undo(given)
			}
		}
		return codes
	}
	refused := func(codes map[string]string) (whats []string) {
		for _, what := range slices.Sorted(maps.Keys(codes)) {
			switch codes[what] {
			case "":
			case codeGrantCapabilityNotHeld:
				whats = append(whats, what)
			default:
				t.Errorf("%s: refused %q", what, codes[what])
			}
		}
		return whats
	}
	holds := func(when string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: refused %q, want %q", when, got, want)
		}
	}

	holds("one person owns both", refused(tries(manager, lead)))
	w.primary(owner, true)
	w.place("self", manager, "viewer")
	w.place("self", adm, "viewer")
	inTheOrganization := []string{"denies a colleague that right", "gives a colleague a right that changes data", "gives it to a group that they are in",
		"takes back what a colleague was given with allow", "takes back what a colleague was given with deny"}
	holds("a Viewer", refused(tries(manager, lead)), inTheOrganization...)

	// What the organization gave them by name is theirs to give.
	theirs := w.grantTo("user", manager, "update", "data", "allow")
	holds("a Viewer who may change data", refused(tries(manager, lead)))
	undo(theirs)
	holds("a Viewer who may no longer", refused(tries(manager, lead)), inTheOrganization...)

	w.place("self", manager, "member")
	holds("a Member", refused(tries(manager, lead)))

	// An operator of the instance is held to their place by a rule of their own, which no grant lifts.
	if ok, code := w.decide(accessCaller(adm, "admin"), "user", colleague, "update", "data", "allow"); !ok {
		t.Errorf("an operator who is a Viewer: refused %q", code)
	}
}
