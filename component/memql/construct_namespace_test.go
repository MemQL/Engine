package memql

import (
	"strings"
	"testing"

	languageAst "github.com/MemQL/Engine/component/language/ast"
)

// Namespacing the flat construct kinds.
//
// Like `concept`, the flat construct kinds are keyed by namespace, so a
// product DSL bundle may declare a `shape`, `spec`, `query` or any other flat
// construct whose name a core construct already uses, without renaming its
// own.

func shapeIn(origin, name string) *ShapeDefinition {
	return &ShapeDefinition{
		Name:     name,
		Origin:   origin,
		KindRow:  true,
		Template: map[string]any{"id": "row.id", "from": origin},
	}
}

// ---------------------------------------------------------------------------
// two namespaces, one name, each resolving to its own
// ---------------------------------------------------------------------------

func TestTwoNamespacesMayDeclareTheSameFlatConstruct(t *testing.T) {
	reg := newShapeRegistry()

	if err := reg.add(shapeIn("alpha/shapes.memql", "widgetFull")); err != nil {
		t.Fatalf("alpha registration: %v", err)
	}
	// THE ASSERTION THIS FILE IS ABOUT. A refusal here (`shape "widgetFull"
	// already registered`) is a load-time error a product bundle could not
	// resolve except by renaming its own construct.
	if err := reg.add(shapeIn("beta/shapes.memql", "widgetFull")); err != nil {
		t.Fatalf("a second namespace must be able to declare the same flat construct "+
			"name, or a product bundle can only rename its own construct: %v", err)
	}

	alpha, err := reg.Registry.Get("alpha.widgetFull")
	if err != nil {
		t.Fatalf("alpha.widgetFull: %v", err)
	}
	beta, err := reg.Registry.Get("beta.widgetFull")
	if err != nil {
		t.Fatalf("beta.widgetFull: %v", err)
	}
	if alpha.Template["from"] != "alpha/shapes.memql" {
		t.Errorf("alpha.widgetFull resolved to %v", alpha.Template["from"])
	}
	if beta.Template["from"] != "beta/shapes.memql" {
		t.Errorf("beta.widgetFull resolved to %v", beta.Template["from"])
	}
}

// ---------------------------------------------------------------------------
// and a bare reference to an ambiguous name is refused, not guessed
// ---------------------------------------------------------------------------

func TestAnAmbiguousBareNameIsRefusedRatherThanGuessed(t *testing.T) {
	reg := newShapeRegistry()
	mustAdd(t, reg, shapeIn("alpha/shapes.memql", "widgetFull"))
	mustAdd(t, reg, shapeIn("beta/shapes.memql", "widgetFull"))

	_, err := reg.Registry.Get("widgetFull")
	if err == nil {
		t.Fatal("a bare name declared in two namespaces has NO correct answer. Returning " +
			"one of them is a silent capture -- the wrong construct bound, with OK=true.")
	}
	// The refusal has to be actionable, and distinguishable from "not found":
	// an author meeting it after adding a product bundle would otherwise read
	// it as the construct having vanished.
	for _, want := range []string{"alpha.widgetFull", "beta.widgetFull", "namespace"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the ambiguity refusal must name both candidates and how to "+
				"disambiguate; %q missing from: %v", want, err)
		}
	}
}

// A bare name that is UNAMBIGUOUS still resolves, and that is the floor
// namespacing stands on.
//
// A reference inside a compiled body is looked up at EXECUTION time, from a
// context with no namespace -- `newFunctionValidator(fns.LookupIndex(), nil)`
// is built per query and carries only auth.CallOrigin. If a bare lookup stopped
// resolving, every such reference in the tree would break at once.
func TestAnUnambiguousBareNameStillResolves(t *testing.T) {
	reg := newShapeRegistry()
	mustAdd(t, reg, shapeIn("alpha/shapes.memql", "onlyInAlpha"))

	got, err := reg.Registry.Get("onlyInAlpha")
	if err != nil {
		t.Fatalf("an unambiguous bare name must still resolve, or every reference in a "+
			"compiled body breaks at once: %v", err)
	}
	if got.Template["from"] != "alpha/shapes.memql" {
		t.Errorf("resolved to the wrong shape: %v", got.Template["from"])
	}
}

// An engine-internal construct with no origin keeps the bare key, and a
// namespaced alias must never evict it.
func TestAnUnnamespacedConstructIsNotEvictedByAnAlias(t *testing.T) {
	reg := newShapeRegistry()
	mustAdd(t, reg, shapeIn("", "internalOnly"))                   // no origin
	mustAdd(t, reg, shapeIn("alpha/shapes.memql", "internalOnly")) // same name, namespaced

	got, err := reg.Registry.Get("internalOnly")
	if err != nil {
		t.Fatalf("the real unnamespaced entry must win its own key: %v", err)
	}
	if got.Template["from"] != "" {
		t.Errorf("a namespaced alias evicted or shadowed the real unnamespaced entry: %v",
			got.Template["from"])
	}
	// And the namespaced one is still reachable by its own key.
	if _, err := reg.Registry.Get("alpha.internalOnly"); err != nil {
		t.Errorf("alpha.internalOnly: %v", err)
	}
}

// LookupIndex is what the execution-time consumers read. It must carry both
// spellings, and must omit the bare key exactly when it would be ambiguous.
func TestLookupIndexCarriesBothSpellingsAndOmitsAmbiguousOnes(t *testing.T) {
	reg := newShapeRegistry()
	mustAdd(t, reg, shapeIn("alpha/shapes.memql", "shared"))
	mustAdd(t, reg, shapeIn("beta/shapes.memql", "shared"))
	mustAdd(t, reg, shapeIn("alpha/shapes.memql", "unique"))

	idx := reg.Registry.LookupIndex()

	for _, key := range []string{"alpha.shared", "beta.shared", "alpha.unique", "unique"} {
		if idx[key] == nil {
			t.Errorf("LookupIndex is missing %q", key)
		}
	}
	if idx["shared"] != nil {
		t.Error("LookupIndex must NOT carry a bare key for an ambiguous name -- a consumer " +
			"doing idx[bare] would bind whichever namespace the map iteration reached")
	}
	// Counting must still come off Snapshot: this map is deliberately larger.
	if got := reg.Registry.Count(); got != 3 {
		t.Errorf("Count = %d, want 3 -- LookupIndex's aliases must not inflate the registry", got)
	}
}

// ---------------------------------------------------------------------------
// resolution goes own-namespace first, then imports
// ---------------------------------------------------------------------------

func TestConstructScopeResolvesOwnNamespaceBeforeImports(t *testing.T) {
	known := map[string]bool{
		"catalog.widgetFull": true,
		"common.widgetFull":  true,
	}
	exists := func(key string) bool { return known[key] }

	scope := NewConstructScope("catalog/queries.memql", []*languageAst.UseDeclaration{
		{Parts: []string{"common", "shapes"}, Names: []string{"widgetFull"}},
	})

	got, ok := scope.Resolve("widgetFull", exists)
	if !ok || got != "catalog.widgetFull" {
		t.Errorf("a bare name must mean THIS namespace's construct even when a same-named "+
			"one is imported -- otherwise the import silently captures every bare use. "+
			"got %q ok=%v", got, ok)
	}
}

func TestConstructScopeResolvesThroughAnImport(t *testing.T) {
	known := map[string]bool{"common.isActiveRecord": true}
	exists := func(key string) bool { return known[key] }

	scope := NewConstructScope("catalog/queries.memql", []*languageAst.UseDeclaration{
		{Parts: []string{"common", "traits"}, Names: []string{"isActiveRecord"}},
	})

	got, ok := scope.Resolve("isActiveRecord", exists)
	if !ok || got != "common.isActiveRecord" {
		t.Errorf("a cross-namespace reference must resolve through its import. got %q ok=%v", got, ok)
	}
}

// ALIASING MEANS SOMETHING FOR THESE KINDS. Namespacing lets two same-named
// flat constructs coexist, so `use x.y.{ n as m }` has something to alias
// between.
func TestConstructScopeResolvesAnAliasedImport(t *testing.T) {
	known := map[string]bool{
		"catalog.widgetFull": true,
		"probe.widgetFull":   true,
	}
	exists := func(key string) bool { return known[key] }

	scope := NewConstructScope("catalog/queries.memql", []*languageAst.UseDeclaration{
		{
			Parts:   []string{"probe", "shapes"},
			Names:   []string{"widgetFull"},
			Aliases: map[string]string{"widgetFull": "probeWidget"},
		},
	})

	// The ALIAS names the foreign one.
	if got, ok := scope.Resolve("probeWidget", exists); !ok || got != "probe.widgetFull" {
		t.Errorf("the alias must name the foreign construct: got %q ok=%v", got, ok)
	}
	// And the bare name still means this namespace's, which is what makes
	// aliasing a fix rather than a second capture.
	if got, ok := scope.Resolve("widgetFull", exists); !ok || got != "catalog.widgetFull" {
		t.Errorf("a bare name alongside an aliased import must still mean this "+
			"namespace's: got %q ok=%v", got, ok)
	}
}

// A nested namespace is importable, and its `use` path spells the directory.
func TestConstructScopeHandlesANestedNamespace(t *testing.T) {
	known := map[string]bool{"catalog/archive.probeEntry": true}
	exists := func(key string) bool { return known[key] }

	scope := NewConstructScope("catalog/queries.memql", []*languageAst.UseDeclaration{
		{Parts: []string{"catalog", "archive", "archiveQueries"}, Names: []string{"probeEntry"}},
	})

	got, ok := scope.Resolve("probeEntry", exists)
	if !ok || got != "catalog/archive.probeEntry" {
		t.Errorf("a nested namespace must be importable, with the `use` path spelling the "+
			"directory. got %q ok=%v", got, ok)
	}
}

// ---------------------------------------------------------------------------
// key vocabulary
// ---------------------------------------------------------------------------

func TestConstructKeyRoundTrips(t *testing.T) {
	cases := []struct{ ns, name string }{
		{"catalog", "listItems"},
		{"catalog/archive", "probeEntry"}, // a nested namespace is a PATH
		{"", "engineInternal"},            // no origin: the bare key space
	}
	for _, tc := range cases {
		key := QualifyConstruct(tc.ns, tc.name)
		ns, name := SplitConstructKey(key)
		if ns != tc.ns || name != tc.name {
			t.Errorf("round trip of (%q, %q) via %q gave (%q, %q)", tc.ns, tc.name, key, ns, name)
		}
	}
}

func mustAdd(t *testing.T, reg *ShapeRegistry, shape *ShapeDefinition) {
	t.Helper()
	if err := reg.add(shape); err != nil {
		t.Fatalf("registering %s/%s: %v", shape.Origin, shape.Name, err)
	}
}

// ---------------------------------------------------------------------------
// boot loader and sandbox agree -- asserted
// ---------------------------------------------------------------------------

// TestBootAndSandboxResolveThroughTheSameRule holds two paths to one
// resolution rule together. Two paths that implement one rule drift apart:
// constructs compile at boot and an editor refuses them, and the author sees a
// red squiggle on code the engine runs happily, with no way to tell which is
// wrong.
//
// The rule here is ConstructScope. Boot reaches it through NewConstructScope;
// the sandbox reaches it through constructScopeForOrigin, which differs ONLY in
// undecorating a loader origin first. This asserts they agree -- including on a
// decorated origin, which is the input only one of them ever sees and therefore
// the one where a private implementation would hide.
func TestBootAndSandboxResolveThroughTheSameRule(t *testing.T) {
	known := map[string]bool{
		"catalog.widgetFull":    true,
		"probe.widgetFull":      true,
		"common.isActiveRecord": true,
	}
	exists := func(key string) bool { return known[key] }

	uses := []*languageAst.UseDeclaration{
		{Parts: []string{"common", "traits"}, Names: []string{"isActiveRecord"}},
		{
			Parts:   []string{"probe", "shapes"},
			Names:   []string{"widgetFull"},
			Aliases: map[string]string{"widgetFull": "probeWidget"},
		},
	}

	// The same file, spelled the two ways the two paths see it.
	for _, origin := range []string{
		"catalog/queries.memql",
		"unified:catalog/queries.memql:listItems", // what the loader stamps
	} {
		boot := NewConstructScope(undecorateOrigin(origin), uses)
		sandbox := constructScopeForOrigin(origin, uses)

		if boot.Namespace != sandbox.Namespace {
			t.Fatalf("origin %q: boot namespace %q != sandbox %q",
				origin, boot.Namespace, sandbox.Namespace)
		}
		for _, ref := range []string{"widgetFull", "probeWidget", "isActiveRecord", "missing"} {
			bootKey, bootOK := boot.Resolve(ref, exists)
			sbKey, sbOK := sandbox.Resolve(ref, exists)
			if bootKey != sbKey || bootOK != sbOK {
				t.Errorf("origin %q, reference %q: boot resolved (%q,%v) and the sandbox "+
					"resolved (%q,%v). Two paths, one rule -- or they diverge: constructs "+
					"the engine runs and the editor refuses.",
					origin, ref, bootKey, bootOK, sbKey, sbOK)
			}
		}
	}
}

// A decorated origin must not leak into the namespace by either route. This is
// the specific way the two could differ, since only the sandbox is handed one.
func TestADecoratedOriginYieldsThePlainNamespace(t *testing.T) {
	for _, origin := range []string{
		"unified:catalog/traits.memql:recordKindSystem",
		"dryrun:catalog/queries.memql",
		"catalog/queries.memql",
	} {
		scope := constructScopeForOrigin(origin, nil)
		if strings.Contains(scope.Namespace, ":") {
			t.Errorf("origin %q leaked its loader decoration into the namespace %q",
				origin, scope.Namespace)
		}
	}
}

// ---------------------------------------------------------------------------
// a BARE reference is the documented authoring surface and must keep resolving
// ---------------------------------------------------------------------------

// TestBareConjunctResolvesForANamespacedSpec holds, with no database, what
// otherwise only a database test would catch.
//
// `filter ... && isActiveRecord` is the DOCUMENTED authoring surface -- a bare
// spec name is a filter conjunct -- so namespacing the registry must not
// quietly turn it into a language change. Several consumers build a FLAT map
// from the registry and then key into it by the bare name an author wrote, and
// a qualified-only map turns every one of those into "unknown spec" for a
// construct that is registered and healthy:
//
//	engine.go                globalSpecs -> specValidator.globals   -> "unknown spec"
//	engine.go                specs       -> applyShapeTemplate
//	collection_scan_lint.go  functions[call.Name]                   -> lint goes silent
//
// The registry's own Get/Has/Lookup fall back to a unique bare match; these
// bypass it by copying the map out first. LookupIndex is the map that carries
// both spellings, and this asserts the property those consumers depend on
// rather than the call sites, so a NEW consumer built the same wrong way fails
// here, with no database.
func TestBareConjunctResolvesForANamespacedSpec(t *testing.T) {
	reg := newSpecRegistry()
	// A tree mounted under its own domain, so the spec's key is
	// `<domain>.<name>` and never the bare name.
	spec := &Spec{Name: "probeScopedIsActive", Origin: "probe/specs.memql"}
	if err := reg.add(spec); err != nil {
		t.Fatalf("registering the fixture spec: %v", err)
	}

	// What the registry answers directly.
	if !reg.Has("probeScopedIsActive") {
		t.Error("Has must resolve the bare name of an unambiguously-namespaced spec")
	}

	// And what a consumer that copies the map out sees. THIS is the half that
	// matters: Snapshot is keyed only by `<ns>.<name>`.
	if _, ok := reg.Snapshot()["probeScopedIsActive"]; ok {
		t.Error("Snapshot is expected to be qualified-only -- if it starts carrying bare " +
			"keys, LookupIndex is redundant and this test is measuring nothing")
	}
	idx := reg.LookupIndex()
	if idx["probeScopedIsActive"] == nil {
		t.Fatal("a bare spec conjunct is the documented authoring surface (`filter ... && " +
			"isActiveRecord`). A consumer keying a flat map by that name must still find the " +
			"spec, or namespacing the registry has silently become a LANGUAGE change.")
	}
	if idx["probe.probeScopedIsActive"] == nil {
		t.Error("the qualified key must be present too -- it is what a cross-namespace " +
			"reference resolves to")
	}
}
