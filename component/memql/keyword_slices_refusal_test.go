package memql

import (
	"strings"
	"testing"
)

// keyword_slices_refusal_test.go -- the slicer must emit a slice AND that
// slice must still parse: a declaration cut short is a valid construct turned
// into a load error.

// TestConceptSlicesAreStringAware: a brace inside a string literal does not
// move conceptSlices' depth, so the declaration is emitted whole and parses to
// its concept. A concept whose slice does not parse is a load error, so a
// slicer that let `@description("a } brace")` close the slice early would
// refuse a valid concept.
func TestConceptSlicesAreStringAware(t *testing.T) {
	for _, src := range []string{
		"concept probeBraceInString {\n  a string @description(\"a } brace\")\n  b string\n}\n",
		"concept probeOpenBraceInString {\n  a string @description(\"opens { here\")\n  b string\n}\n",
	} {
		got := conceptSlices(src)
		if len(got) != 1 || !strings.Contains(got[0].Source, "b string") {
			t.Fatalf("a brace inside a string closed the concept early: %d slice(s)\nsrc:\n%s", len(got), src)
		}
		decls, unparsed := ExtractConceptDecls(src)
		if len(unparsed) != 0 || len(decls) != 1 || len(decls[0].Properties) != 2 {
			t.Fatalf("the slice did not parse to the concept and its two fields: decls=%d unparsed=%v", len(decls), unparsed)
		}
	}
}
