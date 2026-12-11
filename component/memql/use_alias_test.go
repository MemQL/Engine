package memql

import (
	"strings"
	"testing"
)

// use_alias_test.go -- an aliased import, `use <ns>.concepts.{ <Name> as
// <alias> }`, lets one file reference two same-named concepts.
//
// Unaliased, an import of a name the importing domain ALSO declares would bind
// every bare use of that name in the file to the import, including constructs
// that wanted the local concept -- with no diagnostic, and every construct
// compiling clean. That binds the wrong concept and reports success, on the
// path that derives row ids and compiles filters -- so every assertion below is
// on the RESOLVED CONCEPT, never on compile success. Compile success is what
// the capture produces.
//
// The namespace in these fixtures is `catalog/items` (nestedForeignOrigin) --
// the file's whole directory path. Aliasing is what these tests are about; the
// origin is only the setting. And the stub registry holds a same-named concept
// in two namespaces, which is the whole shape of the problem in four lines.

// TestAliasedImportLetsOneFileMeanBoth: the aliased name binds the FOREIGN
// concept; the bare name still binds this domain's. Neither is a
// compile-success assertion.
func TestAliasedImportLetsOneFileMeanBoth(t *testing.T) {
	reg := stubRegistry{ids: []string{"v1:items:widget", "v1:catalog/items:widget"}}

	const aliased = `use items.concepts.{ widget as itemsWidget }

mutation itemsWidget probeForeign {
  args {
    widgetId string @required
  }
  insert {
    id: args.widgetId
    createdAt: now
  }
}`
	foreign, err := tryParseNewFunctionSyntax("probeForeign", "mutation", aliased, nestedForeignOrigin, reg)
	if err != nil {
		t.Fatalf("aliased foreign import must load: %v", err)
	}
	if got := foreign.MutationTemplate.Concept; got != "v1:items:widget" {
		t.Errorf("aliased name bound %q, want %q -- the alias is the whole mechanism for "+
			"naming the foreign concept, so binding anything else makes it decorative", got, "v1:items:widget")
	}

	// The SAME file's bare name, in a second construct, must still mean this
	// domain's. Bare-stays-ambient is what makes aliasing fix the capture
	// structurally rather than by adding a check somewhere.
	const bare = `use items.concepts.{ widget as itemsWidget }

mutation widget probeLocal {
  args {
    widgetId string @required
  }
  insert {
    id: args.widgetId
    createdAt: now
  }
}`
	local, err := tryParseNewFunctionSyntax("probeLocal", "mutation", bare, nestedForeignOrigin, reg)
	if err != nil {
		t.Fatalf("bare name alongside an aliased import must still resolve ambiently: %v", err)
	}
	if got := local.MutationTemplate.Concept; got != "v1:catalog/items:widget" {
		t.Errorf("bare name bound %q, want %q -- once a file aliases the foreign concept, a "+
			"bare name means this domain's again. Binding the import here would be the capture "+
			"the alias exists to remove.", got, "v1:catalog/items:widget")
	}
}

// TestUnaliasedCapturingImportIsRefused is the guard.
//
// Without it the capture is writable and silently wins. The refusal has to
// NAME THE ALIAS, because a reader who hits it has no other route to the fix.
func TestUnaliasedCapturingImportIsRefused(t *testing.T) {
	reg := stubRegistry{ids: []string{"v1:items:widget", "v1:catalog/items:widget"}}

	const src = `use items.concepts.{ widget }

mutation widget probeWrite {
  args {
    widgetId string @required
  }
  insert {
    id: args.widgetId
    createdAt: now
  }
}`
	_, err := tryParseNewFunctionSyntax("probeWrite", "mutation", src, nestedForeignOrigin, reg)
	if err == nil {
		t.Fatal("an unaliased import of a name this domain ALSO declares was admitted. That is " +
			"the silent capture: every bare `widget` in the file binds v1:items:widget, " +
			"including constructs that wanted v1:catalog/items:widget, and the compile reports OK.")
	}
	if !strings.Contains(err.Error(), "as <name>") {
		t.Errorf("the refusal does not name the alias as the fix, so a reader has the finding "+
			"and no route to it:\n%v", err)
	}
	if !strings.Contains(err.Error(), "v1:catalog/items:widget") {
		t.Errorf("the refusal does not name the LOCAL concept being captured, which is the "+
			"fact that makes the import ambiguous:\n%v", err)
	}
}

// TestUnaliasedImportOfANonCollidingNameStillWorks is the other direction.
//
// A cross-domain signature binding whose domain declares no concept of that
// name stays unaliased: nothing is being captured, and a guard that fired on it
// would demand an alias for a problem the file does not have.
func TestUnaliasedImportOfANonCollidingNameStillWorks(t *testing.T) {
	// No v1:catalog/items:widget this time -- only the foreign one exists.
	reg := stubRegistry{ids: []string{"v1:items:widget"}}

	const src = `use items.concepts.{ widget }

mutation widget probeWrite {
  args {
    widgetId string @required
  }
  insert {
    id: args.widgetId
    createdAt: now
  }
}`
	fn, err := tryParseNewFunctionSyntax("probeWrite", "mutation", src, nestedForeignOrigin, reg)
	if err != nil {
		t.Fatalf("an unaliased import that captures NOTHING must still load -- this is the "+
			"shape of every legitimate cross-domain binding in the tree: %v", err)
	}
	if got := fn.MutationTemplate.Concept; got != "v1:items:widget" {
		t.Errorf("bound %q, want %q", got, "v1:items:widget")
	}
}
