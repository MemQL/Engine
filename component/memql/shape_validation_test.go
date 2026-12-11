package memql

// shape_validation_test.go covers shape validation: the checks that refuse
// a shape body which says something untrue, each of which would otherwise
// produce a wire key whose value is silently nil rather than an error.

import (
	"log/slog"
	"os"
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// quietLogger keeps the loader's boot chatter out of test output.
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

// loadCorpusShapes loads the real concept + shape trees the engine boots
// from, so the gates below run against shipping DSL rather than a fixture.
func loadCorpusShapes(t *testing.T) (*ShapeRegistry, memoryNodes.Registry) {
	t.Helper()
	logger := quietLogger()
	if _, err := LoadUnifiedConcepts(logger); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	shapes := newShapeRegistry()
	if _, err := LoadUnifiedShapes(logger, shapes); err != nil {
		t.Fatalf("LoadUnifiedShapes: %v", err)
	}
	return shapes, memoryNodes.DefaultRegistry()
}

// convertShape parses one shape source and runs it through the converter --
// the exact path LoadUnifiedShapes takes.
func convertShape(t *testing.T, source string) (*ShapeDefinition, error) {
	t.Helper()
	decl, err := languageParser.ParseShapeDecl(source)
	if err != nil {
		t.Fatalf("ParseShapeDecl(%q): %v", source, err)
	}
	return shapeDeclToShapeDefinition(decl, "test:shapes.memql")
}

// TestShapeTerminalKeyCollisionRefused pins the terminal-key collision.
// Every path is keyed by its TERMINAL segment into a plain map, so two paths
// sharing one terminal would silently collapse to a single entry, last write
// wins. `row.id` + `id` is the sharp case -- the row id would be dropped in
// favour of a payload property -- and `credentials.aaguid` vs `aaguid` is the
// nested-vs-bare case.
func TestShapeTerminalKeyCollisionRefused(t *testing.T) {
	cases := []struct {
		name   string
		source string
	}{
		{"row.id vs bare id", "@row\nshape item collide {\n  row.id\n  id\n}"},
		{"nested vs bare", "@row\nshape item collide {\n  credentials.aaguid\n  aaguid\n}"},
		{"two nested paths", "@row\nshape item collide {\n  a.name\n  b.name\n}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := convertShape(t, tc.source)
			if err == nil {
				t.Fatal("want a load error for a terminal-key collision, got nil")
			}
			if !strings.Contains(err.Error(), "same template key") {
				t.Fatalf("error = %v, want it to name the colliding template key", err)
			}
		})
	}

	// The non-colliding sibling still loads, and keeps BOTH entries.
	shape, err := convertShape(t, "@row\nshape item fine {\n  row.id\n  title\n}")
	if err != nil {
		t.Fatalf("distinct terminals must load: %v", err)
	}
	if len(shape.Template) != 2 {
		t.Fatalf("Template = %v, want 2 entries", shape.Template)
	}
}

// TestShapeKindIsDeclaredAndHonoured pins that a shape's kind is declared and
// honoured: @row / @actor are checked against the body.
func TestShapeKindIsDeclaredAndHonoured(t *testing.T) {
	cases := []struct {
		name     string
		source   string
		wantPart string
	}{
		{
			name:     "no kind at all",
			source:   "shape item kindless {\n  title\n}",
			wantPart: "declares neither @row nor @actor",
		},
		{
			name:     "row-only shape projecting an actor path",
			source:   "@row\nshape item rowOnly {\n  title\n  actor.userId\n}",
			wantPart: "does not declare @actor",
		},
		{
			name:     "actor-only shape projecting a payload property",
			source:   "@actor\nshape actorOnly {\n  actor.userId\n  title\n}",
			wantPart: "does not declare @row",
		},
		{
			name:     "actor-only shape projecting a row intrinsic",
			source:   "@actor\nshape actorOnlyIntrinsic {\n  actor.userId\n  row.id\n}",
			wantPart: "row intrinsic",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := convertShape(t, tc.source)
			if err == nil {
				t.Fatal("want a load error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantPart) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantPart)
			}
		})
	}

	// A mixed shape declaring both kinds is legal and keeps both flags.
	mixed, err := convertShape(t, "@row\n@actor\nshape item mixed {\n  title\n  actor.userId\n}")
	if err != nil {
		t.Fatalf("mixed shape must load: %v", err)
	}
	if !mixed.KindRow || !mixed.KindActor {
		t.Fatalf("KindRow=%v KindActor=%v, want both true", mixed.KindRow, mixed.KindActor)
	}

	// The other direction: a declared kind with no matching path is refused
	// ("the body contains at least one matching path").
	if _, err := convertShape(t, "@row\n@actor\nshape item unusedActor {\n  title\n}"); err == nil {
		t.Fatal("a declared @actor with no actor.* path must be refused")
	} else if !strings.Contains(err.Error(), "declares @actor but projects no") {
		t.Fatalf("error = %v, want the unused-@actor message", err)
	}
	if _, err := convertShape(t, "@row\n@actor\nshape unusedRow {\n  actor.userId\n}"); err == nil {
		t.Fatal("a declared @row with no row path must be refused")
	} else if !strings.Contains(err.Error(), "declares @row but projects no") {
		t.Fatalf("error = %v, want the unused-@row message", err)
	}
}

// TestEmptyBodyShapeCarriesItsDeclaredKind pins the kind on the empty-body
// path: an empty body under @actor alone is refused, and an empty @row body
// is a row-only shape rather than one claiming a kind it did not declare.
func TestEmptyBodyShapeCarriesItsDeclaredKind(t *testing.T) {
	if _, err := convertShape(t, "@actor\nshape item emptyActor {\n}"); err == nil {
		t.Fatal("an empty body under @actor alone must be refused -- the default projection is payload-only")
	} else if !strings.Contains(err.Error(), "does not declare @row") {
		t.Fatalf("error = %v, want it to name the missing @row", err)
	}

	shape, err := convertShape(t, "@row\nshape item emptyRow {\n}")
	if err != nil {
		t.Fatalf("empty-body @row shape must load: %v", err)
	}
	if !shape.DefaultProjection {
		t.Fatal("empty body must mark DefaultProjection")
	}
	if !shape.KindRow || shape.KindActor {
		t.Fatalf("KindRow=%v KindActor=%v, want row-only", shape.KindRow, shape.KindActor)
	}
}

// TestShapeActorMembersAreAClosedSet pins that a shape's actor members are a
// closed set. The runtime renderer (extractNodeFieldValue) has no actor case
// at all, so an unknown member would not even fail when the shape runs -- it
// would render nil. validateActorMemberPaths closes this set for Query /
// Mutation / Logic / Automation; this pins it for shapes.
func TestShapeActorMembersAreAClosedSet(t *testing.T) {
	for _, member := range []string{"displayName", "bogusMember", "partitions"} {
		t.Run(member, func(t *testing.T) {
			_, err := convertShape(t, "@actor\nshape actorBad {\n  actor."+member+"\n}")
			if err == nil {
				t.Fatalf("actor.%s must be refused", member)
			}
			if !strings.Contains(err.Error(), "closed set") {
				t.Fatalf("error = %v, want the closed-set message", err)
			}
		})
	}

	// actor.config.<key> is retired and gets its own correction.
	_, err := convertShape(t, "@actor\nshape actorConfig {\n  actor.config.NOT_ALLOWLISTED\n}")
	if err == nil {
		t.Fatal("actor.config.<key> must be refused")
	}
	if !strings.Contains(err.Error(), "retired") {
		t.Fatalf("error = %v, want the actor.config retirement message", err)
	}

	// The canonical envelope loads, alias included.
	if _, err := convertShape(t, "@actor\nshape actorOk {\n  actor.userId\n  actor.role\n  actor.identityId\n  actor.isClusterOwner\n  actor.primaryEmail\n  actor.now\n  actor.isOwner\n}"); err != nil {
		t.Fatalf("the canonical actor envelope must load: %v", err)
	}
}

// TestShapeIncludeIsRefused pins that `include` is refused: shape composition
// is not implemented. parseShapeDecl reads a body as a path list, so
// `include base` would become two payload paths and two always-null keys.
// The refusal says so at the one moment an author would find out.
func TestShapeIncludeIsRefused(t *testing.T) {
	_, err := convertShape(t, "@row\nshape item usesInclude {\n  include otherShape\n}")
	if err == nil {
		t.Fatal("want a load error for `include`, got nil")
	}
	for _, want := range []string{"include", "NOT implemented"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %v, want it to contain %q", err, want)
		}
	}
}

// TestShapeBoundConceptMustResolve pins that a shape's bound concept must
// resolve. Unchecked, such a shape would load in silence (and on the
// empty-body path, a Warn would leave an empty projection).
func TestShapeBoundConceptMustResolve(t *testing.T) {
	_, concepts := loadCorpusShapes(t)

	shapes := newShapeRegistry()
	if err := shapes.Upsert(&ShapeDefinition{
		Name:        "boundToNothing",
		Origin:      "unified:catalog/shapes.memql",
		KindRow:     true,
		UseConcepts: []string{"noSuchConceptAnywhere"},
		Template:    map[string]any{"title": `node(\"payload.title\")`},
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	violations := validateShapeConceptBindings(shapes, concepts)
	if len(violations) != 1 {
		t.Fatalf("violations = %d, want 1: %+v", len(violations), violations)
	}
	if !strings.Contains(violations[0].Detail, "does not resolve") {
		t.Fatalf("detail = %q, want it to say the binding does not resolve", violations[0].Detail)
	}
}
