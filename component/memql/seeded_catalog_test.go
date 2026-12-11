package memql

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// seededLadder is the role ladder as the seeds declare it: slug -> rank, and
// each alias -> the slug it stands for.
type seededLadder struct {
	rank    map[string]int
	aliases map[string]string
}

// seededCatalog lowers the loaded seed definitions into the same rows the
// materializer writes and hands them to buildRbacCatalog -- the production
// builder -- so the catalog under test is the one a booted node installs.
func seededCatalog(t *testing.T) (*rbacCatalog, seededLadder) {
	t.Helper()
	reg := NewSeedRegistry()
	report := newLoadReport()
	if _, err := LoadUnifiedSeeds(slog.New(slog.NewTextHandler(io.Discard, nil)), reg, report); err != nil {
		t.Fatalf("LoadUnifiedSeeds: %v", err)
	}
	// A seed that fails to parse is SKIPPED by the loader and reported, and a
	// skipped capability row is a grant that never reaches the catalog -- so
	// a broken row here would read as a missing grant rather than as a
	// broken file. Refuse the skips instead.
	if report.HasProblems() {
		t.Fatalf("the seed loader reported problems, and a skipped capability row is a grant that never reaches the catalog:\n%s", report.Detail())
	}
	ladder := seededLadder{rank: map[string]int{}, aliases: map[string]string{}}
	var roles []roleRow
	var caps []capabilityRow
	for _, def := range reg.All() {
		if !strings.Contains(def.Origin, "rbac/seeds.memql") {
			continue
		}
		f := def.Body.fields
		switch def.UseConcept {
		case "role":
			slug := f["slug"].str
			ladder.rank[slug] = int(f["rank"].intV)
			for _, a := range f["aliases"].stringsV {
				ladder.aliases[a] = slug
			}
			roles = append(roles, roleRow{id: "v1:rbac:role:" + def.Name, slug: slug, name: f["name"].str, rank: int(f["rank"].intV), active: true, aliases: f["aliases"].stringsV, predefined: true})
		case "capability":
			effect := f["effect"].str
			if effect == "" {
				effect = "allow"
			}
			caps = append(caps, capabilityRow{id: "v1:rbac:capability:" + def.Name, roleSlug: f["roleSlug"].str, verb: f["verb"].str, resource: f["resourceType"].str, effect: effect, active: true})
		}
	}
	if len(roles) == 0 || len(caps) == 0 {
		t.Fatalf("the seed loader answered %d roles and %d capabilities; the rbac seeds moved or the binding changed", len(roles), len(caps))
	}
	return buildRbacCatalog(roleNodes(roles...), capabilityNodes(caps...)), ladder
}

// installSeededCatalog installs the catalog the seeds describe as THE
// catalog for one test.
func installSeededCatalog(t *testing.T) {
	t.Helper()
	cat, _ := seededCatalog(t)
	auth.SetCapabilityCatalog(cat)
	t.Cleanup(func() { auth.SetCapabilityCatalog(nil) })
}

// treeBuiltinEngine is an engine holding the embedded tree's builtins, so a
// builtin call meets the @requiresCapability the tree declares on it -- not
// one a test wrote down.
func treeBuiltinEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	fns := newFunctionRegistry()
	if _, err := LoadUnifiedBuiltins(slog.New(slog.NewTextHandler(io.Discard, nil)), fns); err != nil {
		t.Fatalf("LoadUnifiedBuiltins: %v", err)
	}
	return &MemQLEngine{functions: fns}
}

func builtinCall(name string) *BuiltinFunctionExpression {
	return &BuiltinFunctionExpression{Name: name, Executor: name}
}
