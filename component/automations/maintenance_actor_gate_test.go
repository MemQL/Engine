package automations

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/memql"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// THE GATE on the cluster's maintenance principal (memql#4366 / memql#4406).
//
// component/auth/maintenance_actor.go holds a compiled-in list of automations
// that run as a synthetic CLUSTER OWNER instead of the ordinary RoleReader
// system actor. That is the largest privilege any automation can hold, and the
// list is one line per grant, so this gate makes an addition a visible, argued
// change rather than an edit nobody has to defend.
//
// Four properties, and each one closes a way the list could quietly go wrong:
//
//  1. Every entry is PINNED here. Adding a grant means editing two files, one
//     of which is a test whose whole subject is why the grant exists.
//  2. Every entry carries a non-empty reason.
//  3. Every entry names an automation that ACTUALLY LOADS from this repo's dsl/
//     tree, and loads from the ENGINE'S layer of it (Automation.Source). That
//     is what "engine-owned" means operationally: a product bundle mounted at
//     MEMQL_DSL_PATH contributes automations at runtime, and a name that
//     resolves to nothing here would be a grant waiting for whoever happens to
//     define it.
//  4. The JOIN holds -- contextWithSystemActor really does yield a cluster
//     owner for the engine's automation of a listed name, and really does not
//     for the same name from any other origin, nor for anything else. The list
//     and the constructor are in a different package from the executor that
//     consumes them, so nothing else asserts that the wire is connected.
func TestMaintenanceAutomationsAreArgued(t *testing.T) {
	// (1) The pinned set.
	//
	// seedSelfAccount joined it in epic memql#4800, and it is the one entry
	// that is not a sweep -- so the second property is worth stating in its
	// own terms rather than by analogy. Its read does not span MANY owners; it
	// reads a row that has NO owner. `v1:accounts:account:self` is the
	// deployment's own company, seeded cluster-owned with `ownerUserId` empty,
	// and sameRowAuthzOwner refuses an empty owner outright -- so the owned
	// branch of the composite tier cannot match it for anybody, and the
	// cluster-owner escape is the only branch that reaches it at all.
	//
	// That is what rules out the alternative this gate points at. Borrowing
	// ONE owner's authority with auth.ContextWithUserActor works when a row
	// has an owner to borrow; here there is none, and no user's envelope --
	// not even the cluster's first user's -- can see the row.
	//
	// What a narrowed read would cost is the sharp end: the automation gates
	// its create on the probe being empty, so a probe that cannot see the row
	// reports "absent" and the seed runs again on every boot, overwriting the
	// name a person typed into the first-run card.
	//
	// bootstrapCluster is seedSelfAccount's case again: v1:cluster:cluster:self
	// has no owner either, its concept is read from admin up, and the create is
	// gated on the probe being empty. pruneStaleClusterNodes is a sweep: it
	// reads every node of the deployment, and no node has an owner whose
	// authority could be borrowed.
	want := []string{
		"auditEventRetentionSweep",
		"bootstrapCluster",
		"pruneStaleClusterNodes",
		// reclaimClosedChunkSpace is not a cross-owner read: the closed-chunk
		// compaction reads no row through the graph (it sums column sizes and
		// rewrites a chunk's storage as it stands), and what needs the
		// principal is its native handler's cluster-owner floor -- the pass
		// spends the installation's I/O and WAL. Under the default RoleReader
		// actor it would be refused every night, and the space retention frees
		// inside closed chunks would never come back.
		"reclaimClosedChunkSpace",
		// Declared graph retention spans owners and its native handler has an
		// owner floor, including dry runs. The default scheduled reader is refused.
		"retireDeclaredConceptVersions",
		"seedSelfAccount",
	}
	got := auth.MaintenanceAutomationNames()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("the maintenance list is %v, pinned as %v.\n\n"+
			"An addition is the most privileged change available to an automation: it runs as a "+
			"synthetic CLUSTER OWNER, past every owned-tier @rowAuthz in the tree. Two properties an "+
			"entry must have (component/auth/maintenance_actor.go states them in full):\n"+
			"  - the automation is ENGINE-OWNED, living in this repo's dsl/ tree;\n"+
			"  - its reads span owners BY NATURE -- a sweep, a cross-owner roll-up -- not merely\n"+
			"    finding an owner-scoped read inconvenient. For that, borrow ONE owner's authority\n"+
			"    with auth.ContextWithUserActor at the call site instead.\n\n"+
			"If the change is right, update this pin and say why in the commit.", got, want)
	}

	// (2) Reasons.
	for _, name := range got {
		if strings.TrimSpace(auth.MaintenanceAutomationReason(name)) == "" {
			t.Errorf("%q is on the maintenance list with no reason recorded", name)
		}
	}

	// (3) Engine-owned: the name resolves in the embedded tree.
	if _, err := memql.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	loaded, err := NewLoader(LoaderOptions{}).LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	// Each name, with the automation the engine's own tree loads under it. A
	// name is the engine's only when the automation that carries it was read
	// from the engine's own layer of the tree (Automation.Source).
	byName := map[string][]*Automation{}
	for _, a := range loaded {
		if a != nil {
			byName[a.Name] = append(byName[a.Name], a)
		}
	}
	// REACHABLE POSITIVE: without this, an empty load makes every assertion
	// below vacuous and the gate reports success over nothing.
	if len(byName) == 0 {
		t.Fatal("the embedded tree yielded no automations, so the membership checks below would pass over nothing")
	}
	for _, name := range got {
		copies := byName[name]
		if len(copies) == 0 {
			t.Errorf("%q is on the maintenance list but no automation of that name loads from this repo's "+
				"dsl/ tree (%d loaded). A grant that names nothing is a grant waiting for whoever defines "+
				"the name.", name, len(byName))
			continue
		}
		for _, a := range copies {
			if a.Source != memqldsl.SourceEngine {
				t.Errorf("%q loads from %s (source %s), which is not the engine's own tree: a listed name "+
					"belongs to the engine's automation alone", name, a.Origin, a.Source)
			}
		}
	}

	// (4) The join, in both directions -- and only from the engine's tree. A
	// listed name is granted to the automation the engine's tree loads under it,
	// and to that name from no other origin: asked with any other origin, the
	// list answers nil, so it cannot be satisfied by a pack, a runtime domain
	// or anything else carrying the name.
	for _, name := range got {
		for _, a := range byName[name] {
			ac, ok := auth.AccessFromContext(contextWithSystemActor(context.Background(), a))
			if !ok || !ac.IsClusterOwner() {
				t.Errorf("contextWithSystemActor(%s) is not a cluster owner, so the grant is declared and not "+
					"wired -- and every read it exists to enable returns zero rows, silently", a.Origin)
			}
		}
		if auth.MaintenanceActor(auth.AutomationOriginOther, name) != nil || auth.IsMaintenanceAutomation(auth.AutomationOriginOther, name) {
			t.Errorf("%q is granted to an origin that is not the engine's own tree", name)
		}
		for _, source := range []memqldsl.Source{memqldsl.SourceUnknown, memqldsl.SourcePack, memqldsl.SourceRuntime} {
			ac, ok := auth.AccessFromContext(contextWithSystemActor(context.Background(), &Automation{Name: name, Source: source}))
			if !ok || ac.IsClusterOwner() || ac.UserId != systemActorPrefix+name || ac.Role != auth.RoleReader {
				t.Errorf("an automation named %q from source %s runs as %+v, want the ordinary system actor", name, source, ac)
			}
		}
	}
	unlisted := "anAutomationNobodyGranted"
	if auth.IsMaintenanceAutomation(auth.AutomationOriginEngine, unlisted) {
		t.Fatalf("%q reads as listed; pick a name that is not", unlisted)
	}
	ac, ok := auth.AccessFromContext(contextWithSystemActor(context.Background(), &Automation{Name: unlisted, Source: memqldsl.SourceEngine}))
	if !ok {
		t.Fatal("contextWithSystemActor stamped no AccessContext at all")
	}
	if ac.IsClusterOwner() {
		t.Errorf("contextWithSystemActor(%q) is a CLUSTER OWNER and that name is on no list. Every "+
			"automation in the tree would hold the grant, which is the blanket elevation the named "+
			"principal exists instead of.", unlisted)
	}
	if ac.Role != auth.RoleReader {
		t.Errorf("the ordinary system actor carries role %q, want %q -- memql#2801's guarantee for a "+
			"caller with no identity of its own", ac.Role, auth.RoleReader)
	}
}
