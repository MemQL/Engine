package memql

import (
	"strings"
	"testing"
)

// TestExtractKeywordSlices_HyphenatedSeedNames: the keyword_slices regex
// admits hyphens in the NAME identifier. Without them a seed declaration
// like `seed entry example-seed { ... }` would silently fail to match: the
// slice never extracted, the seed never materialized, and no error raised.
// This test fails LOUDLY if hyphens stop matching.
func TestExtractKeywordSlices_HyphenatedSeedNames(t *testing.T) {
	src := `
@description("An example entry.")
seed entry example-seed {
  id:   "example-seed"
  slug: "example-seed"
}

seed entry multi-part-name {
  id: "multi-part-name"
}

// Single-identifier form (Form A use clause).
use catalog.entry
seed exampleapp-sample-entries {
  id:   "exampleapp-sample-entries"
  slug: "exampleapp-sample-entries"
}

// Sanity: a plain non-hyphenated seed still extracts.
seed entry plain {
  id: "plain"
}
`
	slices := ExtractKeywordSlices(src, "seed")

	wantNames := []string{
		"example-seed",
		"multi-part-name",
		"exampleapp-sample-entries",
		"plain",
	}
	if len(slices) != len(wantNames) {
		t.Fatalf("expected %d slices, got %d (names=%v)", len(wantNames), len(slices), sliceNames(slices))
	}
	for i, want := range wantNames {
		if slices[i].Name != want {
			t.Errorf("slice[%d].Name = %q, want %q", i, slices[i].Name, want)
		}
		// The extracted source should carry the full slice -- a
		// header truncated at the first hyphen would still extract
		// SOMETHING, so we double-check the slice body actually
		// contains the full hyphenated name.
		if !strings.Contains(slices[i].Source, want) {
			t.Errorf("slice[%d].Source must contain %q; got %q", i, want, slices[i].Source)
		}
	}
}

// TestExtractKeywordSlices_NonHyphenatedStillWorks guards the common
// case: plain names extract alongside hyphenated ones.
func TestExtractKeywordSlices_NonHyphenatedStillWorks(t *testing.T) {
	src := `
seed entry first {
  id: "first"
}
seed entry second {
  id: "second"
}
`
	slices := ExtractKeywordSlices(src, "seed")
	if len(slices) != 2 {
		t.Fatalf("expected 2 slices, got %d", len(slices))
	}
	if slices[0].Name != "first" || slices[1].Name != "second" {
		t.Errorf("names = %v, want [first second]", sliceNames(slices))
	}
}

// TestExtractKeywordSlices_KeywordIsolation: the regex's `keyword`
// is matched as a whole token via the trailing `[ \t]+` separator.
// A keyword embedded in a longer identifier (e.g. `seedling`) must
// NOT be extracted as a `seed`.
func TestExtractKeywordSlices_KeywordIsolation(t *testing.T) {
	src := `
seedling entry notARealSeed {
  id: "noise"
}

seed entry actuallyASeed {
  id: "real"
}
`
	slices := ExtractKeywordSlices(src, "seed")
	if len(slices) != 1 {
		t.Fatalf("expected 1 slice, got %d (%v)", len(slices), sliceNames(slices))
	}
	if slices[0].Name != "actuallyASeed" {
		t.Errorf("slice[0].Name = %q, want actuallyASeed", slices[0].Name)
	}
}

// sliceNames is a small helper for failure messages.
func sliceNames(slices []KeywordSlice) []string {
	out := make([]string, len(slices))
	for i, s := range slices {
		out[i] = s.Name
	}
	return out
}
