package memql

// construct_slices_v1_test.go -- slicing an edition-2026 tree.
//
// A brace-less spec or trait (`spec item isX = row => ...`) has no brace for
// a header regexp to anchor on, so a slicer that required one would lose
// every spec and trait of the tree in silence. The loader, the duplicate
// detector and the construct catalog slice through
// constructDeclarationSlices; this pins that the declarations are FOUND.

import (
	"strings"
	"testing"
)

// braceLessFixture keeps one spec in the retired braced form on purpose: the
// slicer still cuts it, so its parse refuses it with the retired-form message
// rather than the construct silently not existing (constructDeclarationSlices).
const braceLessFixture = `use catalog.concepts.{ item }

/// Primary items only.
spec item isPrimary = row => row.role == "primary"
                      && row.kind != "system"   // not the system item

/// Rows marked active.
trait isActiveRecord = row => row.active == true

/// A braced spec beside them, in the retired form.
spec item isBraced {
  return role == "x"
}

/// Reads active primary items.
@unbounded("fixture")
query item activePrimaries {
  filter  row => isPrimary(row) && isActiveRecord(row)
  shape   itemFull
}
`

func TestKeywordSlicesFindBraceLessPredicates(t *testing.T) {
	var specs, traits []string
	for _, s := range ExtractKeywordSlices(braceLessFixture, "spec") {
		specs = append(specs, s.Name)
	}
	for _, s := range ExtractKeywordSlices(braceLessFixture, "trait") {
		traits = append(traits, s.Name)
	}
	if strings.Join(specs, ",") != "isPrimary,isBraced" || strings.Join(traits, ",") != "isActiveRecord" {
		t.Fatalf("spec slices = %v, trait slices = %v; want [isPrimary isBraced] and [isActiveRecord], in source order", specs, traits)
	}
}
