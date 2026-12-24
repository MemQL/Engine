package memql

// shape_validation_test.go covers shape validation: the checks that refuse
// a shape body which says something untrue, each of which would otherwise
// produce a wire key whose value is silently nil rather than an error.

import (
	"log/slog"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	memqldsl "github.com/MemQL/Engine/dsl"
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

// TestShapeBodiesAgreeWithBoundConcept is THE gate: every shape of the tree
// projects only what its bound concept declares. It catches two defects:
//
//	a bare row intrinsic      projects payload property "createdAt" (meant row.createdAt)
//	an undeclared property    projects a payload property the concept does not declare
//
// Both produce the RIGHT wire key with the WRONG value -- null -- so nothing
// else in a query's path notices them.
func TestShapeBodiesAgreeWithBoundConcept(t *testing.T) {
	shapes, concepts := loadCorpusShapes(t)

	violations := validateShapeConceptBindings(shapes, concepts)
	for _, v := range violations {
		t.Errorf("shape %s (%s): %s", v.Shape, v.Origin, v.Detail)
	}
	if len(violations) > 0 {
		t.Fatalf("%d shape(s) disagree with the concept they bind", len(violations))
	}

	// Fail loudly if the gate ever scans nothing: an empty registry would
	// pass vacuously and report a meaningless zero.
	bound := 0
	for _, s := range shapes.List() {
		if s != nil && len(s.UseConcepts) > 0 {
			bound++
		}
	}
	if bound == 0 {
		t.Fatal("scanned zero concept-bound shapes -- the gate is not looking at the tree")
	}
}

// TestShapeConceptValidatorNamesTheTwoDefects builds a body with each of the
// two defects and asserts each is reported, with the correction the author
// needs.
func TestShapeConceptValidatorNamesTheTwoDefects(t *testing.T) {
	_, concepts := loadCorpusShapes(t)

	cases := []struct {
		name      string
		shape     *ShapeDefinition
		wantParts []string
	}{
		{
			name: "rbac roleFull bare createdAt",
			shape: &ShapeDefinition{
				Name:        "roleFullBareCreatedAt",
				Origin:      "unified:rbac/shapes.memql",
				KindRow:     true,
				UseConcepts: []string{"role"},
				Template: map[string]any{
					"slug":      `node(\"payload.slug\")`,
					"createdAt": `node(\"payload.createdAt\")`,
				},
			},
			// The hint is the whole value here: both spellings render the
			// key `createdAt`, so "not declared" alone reads as nonsense
			// against a body that plainly says createdAt.
			wantParts: []string{"createdAt", "ROW INTRINSIC", "row.createdAt"},
		},
		{
			name: "identity authSessionFull sessionLabel",
			shape: &ShapeDefinition{
				Name:        "authSessionFullUndeclared",
				Origin:      "unified:identity/shapes.memql",
				KindRow:     true,
				UseConcepts: []string{"authSession"},
				Template: map[string]any{
					"userId":       `node(\"payload.userId\")`,
					"sessionLabel": `node(\"payload.sessionLabel\")`,
				},
			},
			wantParts: []string{"sessionLabel", "v1:identity:authSession", "clientLabel"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shapes := newShapeRegistry()
			if err := shapes.Upsert(tc.shape); err != nil {
				t.Fatalf("Upsert: %v", err)
			}
			violations := validateShapeConceptBindings(shapes, concepts)
			if len(violations) != 1 {
				t.Fatalf("violations = %d, want 1: %+v", len(violations), violations)
			}
			for _, want := range tc.wantParts {
				if !strings.Contains(violations[0].Detail, want) {
					t.Errorf("detail %q missing %q", violations[0].Detail, want)
				}
			}
		})
	}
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

// TestAmbiguousShapeBindingResolvesByDomain: a shape that binds a bare name
// ambiguous cluster-wide resolves it through the shape's domain. With an
// explicit body the binding is consulted only by the default-projection
// expansion, so an empty-body shape (the encouraged form) over an ambiguous
// name would otherwise expand to an EMPTY projection and a log line. An origin
// carrying no domain is reported rather than silently empty.
func TestAmbiguousShapeBindingResolvesByDomain(t *testing.T) {
	_, concepts := loadCorpusShapes(t)

	// Precondition: `account` really is ambiguous by bare name
	// (v1:accounts:account and v1:identity:account).
	if _, err := resolveConceptByTrailingSegment(concepts, "account"); err == nil {
		t.Skip("`account` is no longer an ambiguous trailing segment; the hole this pins is gone")
	}

	shapes := newShapeRegistry()
	if err := shapes.Upsert(&ShapeDefinition{
		Name:              "accountFullDefaulted",
		Origin:            "unified:accounts/shapes.memql",
		KindRow:           true,
		UseConcepts:       []string{"account"},
		Template:          map[string]any{},
		DefaultProjection: true,
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	if violations := validateShapeConceptBindings(shapes, concepts); len(violations) != 0 {
		t.Fatalf("domain-hinted binding must resolve, got %+v", violations)
	}

	if expanded := expandDefaultShapeProjections(quietLogger(), shapes, concepts); expanded != 1 {
		t.Fatalf("expanded = %d, want 1 -- an ambiguous binding must resolve through the shape's domain", expanded)
	}
	got, _ := shapes.Get("accountFullDefaulted")
	if got == nil || len(got.Template) == 0 {
		t.Fatal("default projection is empty -- the ambiguous binding silently produced nothing")
	}
	if _, ok := got.Template["memqlDomain"]; !ok {
		t.Fatalf("expanded template %v does not look like v1:accounts:account (no `memqlDomain`)", sortedTemplateKeys(got.Template))
	}

	// Same binding, no domain in the origin: unresolvable, and now LOUD.
	orphan := newShapeRegistry()
	if err := orphan.Upsert(&ShapeDefinition{
		Name:              "accountFullNoDomain",
		Origin:            "unified:shapes.memql",
		KindRow:           true,
		UseConcepts:       []string{"account"},
		Template:          map[string]any{},
		DefaultProjection: true,
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	violations := validateShapeConceptBindings(orphan, concepts)
	if len(violations) != 1 {
		t.Fatalf("violations = %d, want 1 for an ambiguous binding with no domain: %+v", len(violations), violations)
	}
	if !strings.Contains(violations[0].Detail, "ambiguous") {
		t.Fatalf("detail = %q, want it to name the ambiguity", violations[0].Detail)
	}
}

// pinnedNestedFixtureDomain holds a NESTED directory, generated/, whose
// namespace.pin names the domain itself: its concepts assemble as
// v1:probe:*, while NamespaceFromFilePath answers "probe/generated" for a
// file there. pinnedNestedRivalDomain declares a concept of the same bare
// name, so the name is ambiguous cluster-wide.
const (
	pinnedNestedFixtureDomain = "probe"
	pinnedNestedRivalDomain   = "catalog"
)

// mountPinnedNestedDomainFixture mounts both domains before the concepts are
// loaded, and restores the process-wide concept registry afterwards.
func mountPinnedNestedDomainFixture(t *testing.T) {
	t.Helper()
	before := memoryNodes.All()
	memqldsl.RegisterTree(pinnedNestedFixtureDomain, withLanguageLine(fstest.MapFS{
		"generated/namespace.pin": {Data: []byte(pinnedNestedFixtureDomain + "\n")},
		"generated/concepts.memql": {Data: []byte(`@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept channel {
  gid    string!  @description("The channel's identifier upstream.")
  title  string   @description("A display name.")
}
`)},
	}))
	memqldsl.RegisterTree(pinnedNestedRivalDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql": {Data: []byte(`@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept channel {
  kind   string!  @description("What kind of channel this is.")
  title  string   @description("A display name.")
}
`)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(pinnedNestedFixtureDomain)
		memqldsl.UnregisterTree(pinnedNestedRivalDomain)
		memoryNodes.ReplaceAll(before)
	})
}

// TestAmbiguousShapeBindingInAPinnedNestedDomainResolvesThroughThePin pins the
// third arm of the domain hint: a shape in a NESTED domain that a
// namespace.pin names. The fixture's probe/generated pins "probe", so its
// concepts are v1:probe:*, but its directory answers NamespaceFromFilePath
// with "probe/generated" -- no concept's namespace. Hinting with the directory
// alone would leave the shape unresolvable as soon as another domain declares
// a concept of the same bare name, while a query beside it resolves through
// the pin the signature path reads. The shape reads the same pin.
func TestAmbiguousShapeBindingInAPinnedNestedDomainResolvesThroughThePin(t *testing.T) {
	mountPinnedNestedDomainFixture(t)
	_, concepts := loadCorpusShapes(t)

	// Precondition: `channel` really is ambiguous by bare name
	// (v1:probe:channel and v1:catalog:channel). The fixture makes it so;
	// anything else means the fixture did not load.
	if _, err := resolveConceptByTrailingSegment(concepts, "channel"); err == nil {
		t.Fatal("`channel` is not an ambiguous trailing segment; the fixture domains did not load")
	}

	shapes := newShapeRegistry()
	if err := shapes.Upsert(&ShapeDefinition{
		Name:              "channelMirrorDefaulted",
		Origin:            "unified:probe/generated/channel.memql",
		KindRow:           true,
		UseConcepts:       []string{"channel"},
		Template:          map[string]any{},
		DefaultProjection: true,
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	if violations := validateShapeConceptBindings(shapes, concepts); len(violations) != 0 {
		t.Fatalf("a shape in a pinned nested domain must resolve through the pin, got %+v", violations)
	}
	if expanded := expandDefaultShapeProjections(quietLogger(), shapes, concepts); expanded != 1 {
		t.Fatalf("expanded = %d, want 1", expanded)
	}
	got, _ := shapes.Get("channelMirrorDefaulted")
	if got == nil {
		t.Fatal("shape vanished from the registry")
	}
	// gid is v1:probe:channel's; kind is v1:catalog:channel's. Binding the
	// wrong one of the two would project the other's fields.
	if _, ok := got.Template["gid"]; !ok {
		t.Fatalf("expanded template %v does not look like v1:probe:channel (no `gid`)", sortedTemplateKeys(got.Template))
	}
	if _, ok := got.Template["kind"]; ok {
		t.Fatalf("expanded template %v carries `kind` -- it bound v1:catalog:channel", sortedTemplateKeys(got.Template))
	}
}
