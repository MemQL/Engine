package memql

import (
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// canonical_id_declared_namespace_test.go
//
// The ambient check for `canonicalId` tests the concept's DECLARED NAMESPACE,
// not its containing directory and not tree-wide UNIQUENESS. The rules are
// not interchangeable, and these tests are built to tell them apart. Under
// uniqueness:
//
//   - a concept declared ONLY in a foreign domain would bind with no import,
//     on the path that derives row ids, which is what the import discipline
//     exists to prevent;
//   - a namespace-remapped pack whose name is AMBIGUOUS tree-wide would be
//     deadlocked -- ambient refuses AND the import the error asks for is the
//     one the same-domain-use gate strips;
//   - a product bundle mounted at MEMQL_DSL_PATH could make this tree's
//     ambient reference ambiguous after the fact, so an unrelated bundle's DSL
//     would cause a boot failure here.
//
// The declared-namespace rule closes all three by construction.
//
// # Why these fixtures carry TWO concepts
//
// With a single concept every assertion resolves by uniqueness, and a flat
// non-remapped fixture would pass identically -- nothing would pin
// namespace-awareness. Ambiguity is exactly where the rules diverge, so the
// fixture has to contain a collision to prove anything.

// ambiguousRemappedResolver models a pack whose DIRECTORY (`zdeploy`) differs
// from its declared namespace (`zcluster`), where the concept short-name
// COLLIDES with one in another namespace.
//
// `widget` is ambiguous tree-wide, so uniqueness cannot resolve it and the
// directory hint filters every candidate to zero. Only the declared namespace
// disambiguates.
func ambiguousRemappedResolver() *ConceptResolver {
	registry := &memoryNodes.MemoryRegistry{}
	registry.ReplaceAll(map[string]*memoryNodes.Concept{
		"v1:zcluster:widget":  {Name: "v1:zcluster:widget"},
		"v1:elsewhere:widget": {Name: "v1:elsewhere:widget"},
	})
	return NewConceptResolver(registry)
}

// TestCanonicalId_RemappedAmbiguousNameResolvesByDeclaredNamespace is the
// headline: the fixture FAILS under the uniqueness rule and PASSES under the
// declared-namespace rule.
//
// The consistency requirement is that for any file, exactly one of "ambient
// works" or "an import is required" is true. Under uniqueness NEITHER is:
// ambient refuses, and the import the error asks for is the one the gate
// strips.
func TestCanonicalId_RemappedAmbiguousNameResolvesByDeclaredNamespace(t *testing.T) {
	got, err := ambiguousRemappedResolver().ResolveCanonicalIdConceptRefsInNamespace(
		`canonicalId(args.x, widget)`, "zdeploy", "zcluster")
	if err != nil {
		t.Fatalf("an ambiguous name in a namespace-remapped pack did not resolve ambiently.\n"+
			"`widget` is ambiguous tree-wide, so the uniqueness rule cannot resolve it, and the "+
			"DIRECTORY hint (\"zdeploy\") filters every candidate to zero -- while the import the "+
			"resulting error asks for is the same-domain one the gate strips. The DECLARED "+
			"namespace (\"zcluster\") disambiguates it; uniqueness cannot by construction.\n  error: %v", err)
	}
	if !strings.Contains(got, `"v1:zcluster:widget"`) {
		t.Errorf("resolved to the wrong concept -- the declared namespace must pick this pack's "+
			"own `widget`, not the colliding one in another namespace.\n  got: %s", got)
	}
	if strings.Contains(got, `"v1:elsewhere:widget"`) {
		t.Errorf("resolved to the FOREIGN concept. On the path that derives row ids, binding a "+
			"same-named concept from another namespace is a silent data defect.\n  got: %s", got)
	}
}

// TestCanonicalId_AmbiguousRemappedPackAgreesWithTheSameDomainGate asserts a
// conjunction: a remapped pack with an ambiguous name has a working spelling,
// AND the same-domain-use gate permits it. Two halves asserted apart, or
// against a single-concept fixture that cannot tell the rules apart, do not
// prove the conjunction, so it is asserted here in one test against the
// fixture that discriminates.
//
// The consistency requirement is about the two MODES, not a count of
// spellings: for any file, exactly one of "ambient works" or "an import is
// required" is true, and the gate permits whichever it is. Note that the
// cross-namespace import `use zcluster.concepts.{ widget }` also works and is
// NOT stripped -- that is deliberate and is asserted in
// TestCanonicalId_ForeignDomainConceptRequiresAnImport, so this test is named
// for the agreement it checks rather than for a uniqueness it does not.
func TestCanonicalId_AmbiguousRemappedPackAgreesWithTheSameDomainGate(t *testing.T) {
	const domain = "zdeploy"

	// 1. The ambient spelling works, so no import is needed.
	if _, err := ambiguousRemappedResolver().ResolveCanonicalIdConceptRefsInNamespace(
		`canonicalId(args.x, widget)`, domain, "zcluster"); err != nil {
		t.Fatalf("ambient resolution fails for an AMBIGUOUS name in a remapped pack, so an "+
			"import IS required -- and step 2 shows the only same-domain spelling is stripped, "+
			"so the file has no working spelling: %v", err)
	}

	// 2. And the SAME-DOMAIN import is unavailable: the gate strips it. (The
	//    cross-namespace `use zcluster.concepts.{ widget }` remains available
	//    and is asserted elsewhere -- this step is about the spelling the gate
	//    bans, not about a count.)
	withImport := []byte("use zdeploy.concepts.{ widget }\n\nmutation widget doThing {\n  insert {\n    id: args.x\n  }\n}\n")
	stripped, err := languageParser.RewriteSameDomainUse(domain, withImport)
	if err != nil {
		t.Fatalf("RewriteSameDomainUse: %v", err)
	}
	if string(stripped) == string(withImport) {
		t.Errorf("the gate does not strip `use %s.concepts.{ widget }`, so the same-domain "+
			"import and the ambient form both work -- the mirror of both failing. The ambient "+
			"rule and the gate must agree.", domain)
	}

	// 3. And the gate positively PERMITS the working spelling: a file with no
	//    same-domain import passes through byte-identical. A gate that mangled
	//    it would leave the pack with no spelling at all.
	ambient := []byte("mutation widget doThing {\n  insert {\n    id: canonicalId(args.x, \"widget\")\n  }\n}\n")
	permitted, err := languageParser.RewriteSameDomainUse(domain, ambient)
	if err != nil {
		t.Fatalf("RewriteSameDomainUse on the ambient spelling: %v", err)
	}
	if string(permitted) != string(ambient) {
		t.Errorf("the gate rewrote the ONE working spelling.\n  want: %q\n  got:  %q",
			ambient, permitted)
	}
}

// TestCanonicalId_ForeignDomainConceptRequiresAnImport: a concept declared only
// in a foreign namespace needs an import, even when its name is unique.
//
// The reason is the blast radius, not tidiness: `canonicalId` derives row ids,
// and the import discipline exists precisely so a cross-domain reference has
// to be written down. A bundle author writing `canonicalId(x, user)` meaning
// THEIR `user` should get a loud failure, not a silent bind to the engine's.
//
// The fixture is remappedPackResolver, whose `widget` is UNIQUE, and that is
// load-bearing rather than incidental. Against ambiguousRemappedResolver,
// where `widget` is declared twice, a uniqueness rule could not bind it
// either, so the test would pass with that rule in place. Only a UNIQUE name
// distinguishes "unique, therefore ambient" from "foreign, therefore an import
// is required".
func TestCanonicalId_ForeignDomainConceptRequiresAnImport(t *testing.T) {
	r := remappedPackResolver()

	// A file in an unrelated domain naming a concept declared only elsewhere.
	// Unique or not, it is not in ambient scope here.
	_, err := r.ResolveCanonicalIdConceptRefsInNamespace(
		`canonicalId(args.x, widget)`, "somewhereElse", "somewhereElse")
	if err == nil {
		t.Fatal("a concept declared only in a FOREIGN namespace bound ambiently, with no import. " +
			"This is the path that derives row ids, so a silent cross-domain bind is a data " +
			"defect rather than a convenience -- the import discipline exists so the " +
			"reference has to be written down.")
	}
	if !strings.Contains(err.Error(), "widget") {
		t.Errorf("the error should name the offending concept so the fix is obvious, got: %v", err)
	}

	// ...and the explicit import is the working spelling.
	got, ierr := r.ResolveCanonicalIdConceptRefsInNamespace(
		"use zcluster.concepts.{ widget }\ncanonicalId(args.x, widget)", "somewhereElse", "somewhereElse")
	if ierr != nil {
		t.Fatalf("the explicit cross-namespace import must be the working spelling, or there is "+
			"no way to reference a foreign concept at all: %v", ierr)
	}
	if !strings.Contains(got, `"v1:zcluster:widget"`) {
		t.Errorf("the import should bind the named namespace's concept.\n  got: %s", got)
	}
}

// TestCanonicalId_SameNamespaceStillResolvesAmbiently guards the direction
// the ambient rule could over-tighten.
//
// A rule too strict refuses shipped DSL and breaks the load. The remapped
// pack's own concept must still need no import.
func TestCanonicalId_SameNamespaceStillResolvesAmbiently(t *testing.T) {
	got, err := ambiguousRemappedResolver().ResolveCanonicalIdConceptRefsInNamespace(
		`canonicalId(args.x, widget)`, "zdeploy", "zcluster")
	if err != nil {
		t.Fatalf("a pack's OWN concept must resolve with no import -- requiring one would ask for "+
			"the same-domain spelling the gate strips, so the file would have no spelling: %v", err)
	}
	if !strings.Contains(got, `"v1:zcluster:widget"`) {
		t.Errorf("wrong id.\n  got: %s", got)
	}
}

// TestCanonicalId_ScannerSkipsComments: the canonicalId scanner skips comments
// as well as string literals. A scanner that skipped only strings would treat
// `canonicalId(...)` written in a `//` comment as a real call and rewrite the
// file's COMMENT TEXT.
//
// It matters under any ambient rule, because a comment naming a resolvable
// concept would silently mutate file text -- and it matters most for a
// comment naming an UNKNOWN concept, which would turn prose into a hard load
// error.
func TestCanonicalId_ScannerSkipsComments(t *testing.T) {
	for name, src := range map[string]string{
		"line comment": "// canonicalId(args.x, widget)\ncanonicalId(args.x, \"v1:zcluster:widget\")",
		"doc comment":  "/// canonicalId(args.x, widget)\ncanonicalId(args.x, \"v1:zcluster:widget\")",
		"trailing":     "canonicalId(args.x, \"v1:zcluster:widget\") // canonicalId(args.x, widget)",

		// BLOCK comments too. The lexer has two comment forms --
		// skipWhitespace dispatches to skipLineComment for `//` and
		// skipBlockComment for `/* */` -- so a scanner that skipped only the
		// line form would leave the identical defect alive in the other.
		"block comment":  "/* canonicalId(args.x, widget) */\ncanonicalId(args.x, \"v1:zcluster:widget\")",
		"block trailing": "canonicalId(args.x, \"v1:zcluster:widget\") /* canonicalId(args.x, widget) */",

		// The wrapped case specifically: the call form written in a comment
		// across a line break, and a block comment is the likeliest place for
		// it.
		"block across a line break": "/*\n canonicalId(args.x,\n   widget)\n*/\ncanonicalId(args.x, \"v1:zcluster:widget\")",

		// An unterminated block runs to end of file, matching skipBlockComment.
		// The parser reports the unterminated comment; this scanner must not
		// rewrite the prose on the way there.
		"unterminated block": "/* canonicalId(args.x, widget)\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ambiguousRemappedResolver().
				ResolveCanonicalIdConceptRefsInNamespace(src, "zdeploy", "zcluster")
			if err != nil {
				t.Fatalf("a commented-out canonicalId must not be resolved at all: %v", err)
			}
			if got != src {
				t.Errorf("the scanner rewrote COMMENT TEXT. A comment is prose, not a call -- "+
					"rewriting it edits what the author wrote.\n"+
					"  want: %q\n  got:  %q", src, got)
			}
		})
	}

	// The sharpest case: a comment naming a concept that does not exist must
	// stay prose rather than becoming a hard load error.
	unknown := "// canonicalId(args.x, thisConceptDoesNotExist)\n"
	got, err := ambiguousRemappedResolver().
		ResolveCanonicalIdConceptRefsInNamespace(unknown, "zdeploy", "zcluster")
	if err != nil {
		t.Fatalf("a comment naming an unknown concept became a LOAD ERROR -- prose cannot be "+
			"allowed to fail the build: %v", err)
	}
	if got != unknown {
		t.Errorf("comment text was rewritten.\n  want: %q\n  got:  %q", unknown, got)
	}

	// And the guard that keeps this honest: a `//` inside a STRING is not a
	// comment, so a real call after it must still resolve.
	withURL := "@description(\"see https://example.com\")\ncanonicalId(args.x, widget)"
	got, err = ambiguousRemappedResolver().
		ResolveCanonicalIdConceptRefsInNamespace(withURL, "zdeploy", "zcluster")
	if err != nil {
		t.Fatalf("a `//` inside a string literal must not start a comment -- treating it as one "+
			"would swallow the rest of the file, including real calls: %v", err)
	}
	if !strings.Contains(got, `"v1:zcluster:widget"`) {
		t.Errorf("the real call after a string containing `//` must still resolve.\n  got: %s", got)
	}
}

// TestCanonicalId_NestedFileDoesNotBindItsSubdirectorysBareName is the guard on
// what a nested file must NOT reach.
//
// A file in catalog/probe has the full path `catalog/probe` as its namespace,
// so it cannot resolve against a foreign domain literally named `probe` -- a
// top-level domain cannot be named `catalog/probe`.
//
// The guard still matters in the other direction: a nested file must not reach
// a foreign namespace ambiently, whatever it is called.
func TestCanonicalId_NestedFileDoesNotBindItsSubdirectorysBareName(t *testing.T) {
	registry := &memoryNodes.MemoryRegistry{}
	registry.ReplaceAll(map[string]*memoryNodes.Concept{
		// A foreign domain whose namespace is the file's SUBDIRECTORY name.
		"v1:probe:widget": {Name: "v1:probe:widget"},
	})
	const origin = "catalog/probe/probeSomething.memql"

	src := `@description("A nested file naming a foreign domain's concept.")
mutation widget nestedForeignRef {
  args {
    x  string  @required
  }
  insert {
    id: canonicalId(args.x, "widget")
  }
}`
	if _, err := tryParseNewFunctionSyntax(
		"nestedForeignRef", "mutation", src, origin, registry); err == nil {
		t.Error("a nested file bound a FOREIGN domain's concept ambiently, with no import.")
	}

	// And its OWN namespace resolves, so the guard above is not refusing
	// everything. `v1:catalog/probe:widget` is what a concept declared in this
	// file's directory assembles as -- the Go-faithful path-in-domain form.
	registry.ReplaceAll(map[string]*memoryNodes.Concept{
		"v1:catalog/probe:widget": {Name: "v1:catalog/probe:widget"},
	})
	got, err := NewConceptResolver(registry).ResolveCanonicalIdConceptRefsInNamespace(
		`canonicalId(args.x, widget)`, NamespaceFromFilePath(origin), declaredNamespaceForOrigin(origin))
	if err != nil {
		t.Fatalf("a nested file must reach a concept declared in its OWN directory: %v", err)
	}
	if !strings.Contains(got, `"v1:catalog/probe:widget"`) {
		t.Errorf("wrong id.\n  got: %s", got)
	}
}
