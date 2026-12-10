package dslgate

import (
	"sort"
	"strings"
	"testing"
)

// imports_test.go -- the cross-namespace import gate.
//
// `use` has two jobs: load-bearing for `concept`, and for the flat kinds the
// statement of what a file takes from another namespace. The gate makes it
// mean one thing -- import what you reference from another namespace -- and
// these tests pin the rule and the two mistakes that make a scan of it report
// what is not there: prose read as references, and comments stripped before
// strings.

// gateOn runs the gate over an in-memory corpus.
//
// Paths are SORTED before the scan, matching what every real caller supplies:
// both entry points source their file set from dslfs.WalkMemqlFiles, which
// returns sorted paths. Pass 1 of the gate resolves a duplicate declaration
// first-wins, so an unordered corpus would make a duplicate's attributed
// namespace depend on Go's map iteration order and flake this suite.
func gateOn(t *testing.T, files map[string]string) []Violation {
	t.Helper()
	return gateOnWith(t, files, Options{})
}

// gateOnWith is gateOn with a verdict on which domains are core.
func gateOnWith(t *testing.T, files map[string]string, opts Options) []Violation {
	t.Helper()
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	corpus := make([]SourceFile, 0, len(paths))
	for _, p := range paths {
		corpus = append(corpus, SourceFile{Path: p, Content: files[p]})
	}
	return scanCrossNamespaceImports(corpus, opts)
}

// TestCrossNamespaceReferenceNeedsAnImport is the rule.
func TestCrossNamespaceReferenceNeedsAnImport(t *testing.T) {
	got := gateOn(t, map[string]string{
		"common/builtins.memql": "builtin recordEvent {\n  x string\n}\n",
		"orders/automations.memql": `automation a {
  s := builtin recordEvent(x: "1")
}
`,
	})
	if len(got) != 1 {
		t.Fatalf("violations = %v, want 1: a call into another namespace with no import is "+
			"exactly what enforcing `use` means", got)
	}
	if !strings.Contains(got[0].Detail, "use common.builtins.{ recordEvent }") {
		t.Errorf("the violation does not spell the import that fixes it, so a reader has the "+
			"finding and no remedy:\n%s", got[0].Detail)
	}
}

// TestCrossNamespaceHintNamesTheDeclaringFile: the import the violation spells
// is the file that declares the name. A query lives in queries.memql and a
// logic in logic.memql, so a hint built from the kind ("querys", "logics")
// names a file that does not exist.
func TestCrossNamespaceHintNamesTheDeclaringFile(t *testing.T) {
	got := gateOn(t, map[string]string{
		"identity/queries.memql": "query user userById {\n  args {\n    userId string\n  }\n  filter row => row.id == args.userId\n}\n",
		"cluster/logic.memql":    "logic nodeLabel {\n  return \"n\"\n}\n",
		"probe/logic.memql": `logic probe {
  user := query userById(userId: "u")
  label := logic nodeLabel()
  return label
}
`,
	})
	want := map[string]bool{"use identity.queries.{ userById }": false, "use cluster.logic.{ nodeLabel }": false}
	for _, v := range got {
		for hint := range want {
			if strings.Contains(v.Detail, hint) {
				want[hint] = true
			}
		}
	}
	for hint, found := range want {
		if !found {
			t.Errorf("no violation spells %q, the file that declares the name:\n%v", hint, got)
		}
	}
}

// TestImportedCrossNamespaceReferenceIsFine is the other direction.
func TestImportedCrossNamespaceReferenceIsFine(t *testing.T) {
	got := gateOn(t, map[string]string{
		"common/traits.memql": "trait isActiveRecord = row => row.active == true\n",
		"orders/queries.memql": `use common.traits.{ isActiveRecord }

query order q {
  filter  row => isActiveRecord(row)
}
`,
	})
	if len(got) != 0 {
		t.Errorf("an IMPORTED cross-namespace reference was flagged: %v", got)
	}
}

// TestSameNamespaceNeedsNoImport is the uniform exception.
func TestSameNamespaceNeedsNoImport(t *testing.T) {
	got := gateOn(t, map[string]string{
		"common/traits.memql": "trait isActiveRecord = row => row.active == true\n",
		"common/queries.memql": `query thing q {
  filter  row => isActiveRecord(row)
}
`,
	})
	if len(got) != 0 {
		t.Errorf("a SAME-namespace reference was flagged, which would make every file in a "+
			"domain import its own siblings: %v", got)
	}
}

// TestNestedDirectoryIsItsOwnNamespace.
//
// Each directory is a namespace, including a nested one: inventory/bins/ is
// `inventory/bins`, not `inventory`. A seed file under inventory/bins/ that
// names a construct of its PARENT directory imports it, as it would import
// one of any other namespace.
func TestNestedDirectoryIsItsOwnNamespace(t *testing.T) {
	got := gateOn(t, map[string]string{
		"inventory/builtins.memql": "builtin mintCode {\n  x string\n}\n",
		"inventory/bins/cold.memql": `seed binKind coldStore {
  code: mintCode(x: "1")
}
`,
	})
	if len(got) != 1 {
		t.Fatalf("a nested directory referencing its PARENT with no import was not flagged "+
			"(%v). Treating inventory/bins as part of inventory makes the subdirectory "+
			"boundary invisible.", got)
	}
}

// TestProseIsNotAReference is the first of the two mistakes.
//
// A word-boundary match over the raw source reads English as references:
// builtins named `error`, `help` or `recall` are ordinary words that appear in
// doc comments and @description text. A gate built that way would refuse boot
// over a sentence.
func TestProseIsNotAReference(t *testing.T) {
	got := gateOn(t, map[string]string{
		"common/builtins.memql": "builtin recall {\n  x string\n}\n",
		"catalog/concepts.memql": `// The catalog can recall (x) earlier entries.
concept entry {
  note string @description("Queries filter rows out via recall (payload.x!=true).")
}
`,
	})
	if len(got) != 0 {
		t.Errorf("a construct name inside a COMMENT or a @description string was read as a "+
			"reference: %v.\nA gate that refuses a boot over prose is worse than no gate.", got)
	}
}

// TestStringsAreStrippedBeforeComments is the second mistake, and the subtler
// one: it is an ORDERING bug, not a missing rule.
//
// Stripping comments first removes a `//` that lives INSIDE a string -- a URL
// in a @description -- which eats that string's closing quote and
// desynchronises every string match after it in the file: a later sentence
// then reads as a call to the builtin it describes.
func TestStringsAreStrippedBeforeComments(t *testing.T) {
	got := gateOn(t, map[string]string{
		"common/builtins.memql": "builtin seedDomainContent {\n  x string\n}\n",
		"articles/concepts.memql": `concept doc {
  a string @description("See https://example.test/docs for details.")
  b string @description("Baseline content from seedDomainContent (catalog bodies).")
}
`,
	})
	if len(got) != 0 {
		t.Errorf("a name inside a @description was read as a reference: %v.\n"+
			"The URL in the FIRST description is the trigger -- its `//` is removed as a "+
			"comment, taking the closing quote with it, so every string after it stops being "+
			"recognised as a string. Strings must be stripped BEFORE comments.", got)
	}
}

// TestAnnotationIsNotACall.
//
// `@enum("a","b")` is an annotation, not a call to a construct named `enum`,
// even where another namespace declares a construct of that name.
func TestAnnotationIsNotACall(t *testing.T) {
	got := gateOn(t, map[string]string{
		"inventory/builtins.memql": "builtin enum {\n  x string\n}\n",
		"orders/concepts.memql": `concept space {
  kind string @enum("a", "b")
}
`,
	})
	if len(got) != 0 {
		t.Errorf("an @annotation was read as a call: %v", got)
	}
}

// TestConceptFieldIsNotADeclaration.
//
// declLineRe is anchored at column 0 because `^\s*` also matches an indented
// concept FIELD. `seed enum("daily", ...)` is a field named `seed` whose type
// is an enum -- not a `seed` construct named `enum`. Read as one, every field
// typed `enum(...)` in another namespace is a call to it.
func TestConceptFieldIsNotADeclaration(t *testing.T) {
	got := gateOn(t, map[string]string{
		"inventory/concepts.memql": `concept schedule {
  seed   enum("daily", "weekly")
}
`,
		"orders/concepts.memql": `concept space {
  kind enum("a", "b")
}
`,
	})
	if len(got) != 0 {
		t.Errorf("an indented concept FIELD was read as a top-level declaration, which makes "+
			"every field typed enum() in another namespace a cross-namespace call: %v", got)
	}
}

// TestConceptsAreNotReportedHere.
//
// Concepts already enforce their own imports through signature resolution, and
// the resolver's refusal names the import better than this gate could. Two
// checks reporting one rule is how they drift.
func TestConceptsAreNotReportedHere(t *testing.T) {
	got := gateOn(t, map[string]string{
		"catalog/concepts.memql": "concept plan {\n  x string\n}\n",
		"inventory/queries.memql": `query plan q {
  filter  row => row.id != ""
}
`,
	})
	if len(got) != 0 {
		t.Errorf("a CONCEPT reference was reported by the flat-kind gate: %v", got)
	}
}

// -- the core tree's late-bound calls -------------------------------------------
//
// A core file may call a name that only a mounted domain declares. On the
// merged tree pass 1 finds the declaration in the mounted namespace, and the
// gate would ask the CORE file to import it -- an import the engine cannot
// write. These cases pin the exemption to exactly that direction.

// coreIs marks the given top-level directories as the engine's own.
func coreIs(domains ...string) Options {
	set := map[string]bool{}
	for _, d := range domains {
		set[d] = true
	}
	return Options{CoreDomain: func(d string) bool { return set[d] }}
}

const lateBoundCaller = `logic onFirstPayment {
  return mutation mutationCreateReceipt(receiptId: "r1", account: "a1")
}
`

const lateBoundDeclaration = `mutation receipt mutationCreateReceipt {
  args {
    receiptId  string
    account    string
  }
  insert {
    id: args.receiptId
    args.account
  }
}
`

// TestCoreReferenceToARuntimeDeclaredNameIsTheLateBindingSeam is the fix: a
// core file calling a name that only a runtime domain declares is not a
// missing import, because the import it would need cannot be written.
func TestCoreReferenceToARuntimeDeclaredNameIsTheLateBindingSeam(t *testing.T) {
	files := map[string]string{
		"orders/logic.memql":      lateBoundCaller,
		"billing/mutations.memql": lateBoundDeclaration,
	}
	if got := gateOnWith(t, files, coreIs("orders")); len(got) != 0 {
		t.Fatalf("violations = %v, want none: the core tree cannot import a mounted "+
			"namespace, so this is the documented late-binding seam, not a missing `use`", got)
	}
	// Without the verdict the rule is what it was: reported. nil is the
	// fail-closed direction, so a caller that has the verdict must pass it.
	if got := gateOn(t, files); len(got) != 1 {
		t.Fatalf("violations without a core-domain verdict = %v, want 1: nil CoreDomain "+
			"must keep the plain rule rather than exempt silently", got)
	}
}

// TestRuntimeReferenceToACoreNameStillNeedsAnImport is the direction that must
// stay refused: a mounted file CAN write `use orders.mutations.{ ... }`, so
// it must.
func TestRuntimeReferenceToACoreNameStillNeedsAnImport(t *testing.T) {
	got := gateOnWith(t, map[string]string{
		"orders/mutations.memql": lateBoundDeclaration,
		"billing/logic.memql":    lateBoundCaller,
	}, coreIs("orders"))
	if len(got) != 1 {
		t.Fatalf("violations = %v, want 1: a runtime file referencing a core name with no "+
			"import is the ordinary rule, and the exemption must not reach it", got)
	}
	if !strings.Contains(got[0].Detail, "use orders.mutations.{ mutationCreateReceipt }") {
		t.Errorf("the violation must still spell the remedy:\n%s", got[0].Detail)
	}
}

// TestRuntimeReferenceToAnotherRuntimeNamespaceStillNeedsAnImport: two mounted
// domains are two namespaces like any other.
func TestRuntimeReferenceToAnotherRuntimeNamespaceStillNeedsAnImport(t *testing.T) {
	got := gateOnWith(t, map[string]string{
		"ledger/mutations.memql": lateBoundDeclaration,
		"billing/logic.memql":    lateBoundCaller,
	}, coreIs("orders"))
	if len(got) != 1 {
		t.Fatalf("violations = %v, want 1: runtime -> runtime is not the seam", got)
	}
}

// TestCoreReferenceToAnotherCoreNamespaceStillNeedsAnImport: the engine's own
// tree keeps the whole rule -- this is the case the gate was written for.
func TestCoreReferenceToAnotherCoreNamespaceStillNeedsAnImport(t *testing.T) {
	got := gateOnWith(t, map[string]string{
		"common/builtins.memql": "builtin recordEvent {\n  x string\n}\n",
		"orders/automations.memql": `automation a {
  s := builtin recordEvent(x: "1")
}
`,
	}, coreIs("common", "orders"))
	if len(got) != 1 {
		t.Fatalf("violations = %v, want 1: core -> core with no import is exactly what "+
			"enforcing `use` means, and the exemption must not widen to it", got)
	}
}

// TestNestedCoreNamespaceIsCore: inventory/bins is `inventory/bins` to
// namespaceOf (a nested directory is its own namespace) and is still the core
// tree.
func TestNestedCoreNamespaceIsCore(t *testing.T) {
	got := gateOnWith(t, map[string]string{
		"inventory/bins/cold.memql": lateBoundCaller,
		"billing/mutations.memql":   lateBoundDeclaration,
	}, coreIs("inventory"))
	if len(got) != 0 {
		t.Fatalf("violations = %v, want none: a nested directory of a core domain is core", got)
	}
}
