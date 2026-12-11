package memql

import (
	"strings"
	"testing"
	"testing/fstest"

	memqldsl "github.com/MemQL/Engine/dsl"
)

// contextSpecFixtureDomain carries one context-spec: a spec bound to the
// @actor shape common.shapes declares, written the way a domain writes one --
// a doc comment, and the shape imported by `use`. The engine's tree declares
// no context-spec of its own, so the tests that need one mount this domain.
const (
	contextSpecFixtureDomain = "probe"
	contextSpecFixtureName   = "requiresOwnerProbe"
	contextSpecFixtureSource = `use common.shapes.{ actorEnvelope }

/// Caller must hold the owner role.
spec actorEnvelope requiresOwnerProbe = actor => actor.role == "owner"
`
)

// mountContextSpecFixture mounts the context-spec fixture domain until the
// test ends. A loader or an engine only sees it if it runs after this call.
func mountContextSpecFixture(t *testing.T) {
	t.Helper()
	memqldsl.RegisterTree(contextSpecFixtureDomain, withLanguageLine(fstest.MapFS{
		"specs.memql": {Data: []byte(contextSpecFixtureSource)},
	}))
	t.Cleanup(func() { memqldsl.UnregisterTree(contextSpecFixtureDomain) })
}

// TestSpecBindingsResolveAcrossFullTree is the binding companion to
// TestEngineInitLoadsFullDSL. A green boot alone does not show that every
// spec and trait came out of the binding pass classified, so this test boots
// an engine over the full embedded DSL tree, plus the context-spec fixture,
// and asserts:
//
//   - every registered spec/trait resolved (non-empty Kind);
//   - a context-spec (an @actor-shape binding) classifies as context with
//     the body rewritten to actor.*;
//   - a payload trait classifies as row with the body rewritten to
//     payload.*.
//
// It boots its own engine rather than borrowing sharedDblessEngine: the
// fixture has to be mounted before the boot.
func TestSpecBindingsResolveAcrossFullTree(t *testing.T) {
	mountContextSpecFixture(t)
	registry := loadedConceptRegistry(t)
	eng := newQuietEngine(t)
	if err := eng.Init(registry); err != nil {
		t.Fatalf("engine.Init over the full tree and the context-spec fixture: %v", err)
	}

	specs := eng.Specs()
	if specs == nil {
		t.Fatal("engine has no spec registry")
	}
	all := specs.List()
	if len(all) == 0 {
		t.Fatal("no specs/traits registered after Init -- the loader dropped the tree")
	}

	for _, s := range all {
		if s == nil {
			continue
		}
		if s.Kind != SpecKindRow && s.Kind != SpecKindContext {
			t.Errorf("spec %q (%s) has unresolved Kind %q -- binding resolution failed (likely silently skipped)", s.Name, s.Origin, s.Kind)
		}
	}

	// Context-specs bound to the @actor envelope: classify as context and
	// the body reads the actor (`actor.role`). A role question is
	// `@requiresRank` (a floor) or `@requiresCapability` (a grant), neither of
	// which is a spec; a context-spec asks about the ACTOR itself. The
	// engine's tree declares none, so the fixture's stands in.
	for _, name := range []string{contextSpecFixtureName} {
		s, err := specs.Get(name)
		if err != nil || s == nil {
			t.Errorf("expected context-spec %q to be registered: %v", name, err)
			continue
		}
		if s.Kind != SpecKindContext {
			t.Errorf("spec %q: Kind = %q, want context (it binds an @actor shape)", name, s.Kind)
		}
		if s.IsTrait {
			t.Errorf("spec %q must not be a trait (it is a signature-bound caller predicate)", name)
		}
		if !strings.Contains(s.ExprSource, "actor.role") {
			t.Errorf("spec %q body not rewritten to actor.role: %q", name, s.ExprSource)
		}
	}

	// A payload trait: row-spec, IsTrait, body rewritten bare->payload.
	if s, err := specs.Get("isActiveRecord"); err != nil || s == nil {
		t.Errorf("expected trait isActiveRecord registered: %v", err)
	} else {
		if s.Kind != SpecKindRow {
			t.Errorf("trait isActiveRecord: Kind = %q, want row", s.Kind)
		}
		if !s.IsTrait {
			t.Errorf("isActiveRecord should be a trait")
		}
		if !strings.Contains(s.ExprSource, "payload.active") {
			t.Errorf("trait isActiveRecord body not rewritten to payload.active: %q", s.ExprSource)
		}
	}
}
