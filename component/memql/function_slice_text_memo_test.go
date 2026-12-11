package memql

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// TestSliceTextIsReadOncePerText: the text steps run once per distinct text,
// asserted as a count; the position lowering once per (authored, lowered)
// pair, so a lowered text that differs -- a registry that resolved the slice
// differently -- is lowered anew.
func TestSliceTextIsReadOncePerText(t *testing.T) {
	src := "/// " + t.Name() + "\nquery thing q" + strings.ReplaceAll(uniqueSuffix("x"), "-", "") + " {\n  sort \"row.createdAt\", \"desc\"\n  paginate 10\n}\n"
	before := sliceTextReads.Load()
	for i := 0; i < 3; i++ {
		sliceTextFactsOf(src)
	}
	if got := sliceTextReads.Load() - before; got != 1 {
		t.Errorf("three reads of one text ran the text steps %d times, want 1", got)
	}

	lowered := sliceTextFactsOf(src).normalised
	if lowered == "" || lowered == src {
		t.Fatalf("fixture: the rewrite produced %q", lowered)
	}
	authored := languageParser.AnchorSource(src, 7)
	before = positionLowerings.Load()
	first := positionLoweringOf(authored, lowered)
	if positionLoweringOf(authored, lowered) != first {
		t.Fatal("the same pair was lowered two ways")
	}
	if got := positionLowerings.Load() - before; got != 1 {
		t.Errorf("two lowerings of one pair ran PositionLowering %d times, want 1", got)
	}
	other := strings.Replace(lowered, "desc", "asc", 1)
	if got, want := positionLoweringOf(authored, other), languageParser.PositionLowering(authored, other); got != want || got == first {
		t.Error("a different lowered text was answered from the first one's entry")
	}
}

// TestSliceTextRefusalIsPlacedPerCall: a refusal is held unpositioned, so the
// same slice anchored at two lines of its file is refused at each.
func TestSliceTextRefusalIsPlacedPerCall(t *testing.T) {
	src := "func (Query) retiredForm(ctx any) (any, error) {\n  return nil, nil\n}\n"
	_, at10 := tryParseFunctionSlice("retiredForm", "query", src, "probe/queries.memql", nil, 10, 0)
	_, at20 := tryParseFunctionSlice("retiredForm", "query", src, "probe/queries.memql", nil, 20, 0)
	if at10 == nil || at20 == nil {
		t.Fatalf("the retired form was accepted: %v, %v", at10, at20)
	}
	var p10, p20 *languageParser.PositionedRewriteError
	if !errors.As(at10, &p10) || !errors.As(at20, &p20) {
		t.Fatalf("the refusals are not positioned: %v / %v", at10, at20)
	}
	if p10.Parse.Line != 10 || p20.Parse.Line != 20 {
		t.Errorf("refusals placed at lines %d and %d, want 10 and 20 -- one call's position reached the other", p10.Parse.Line, p20.Parse.Line)
	}
}

// TestSliceTextSignatureConceptsAreTheCallersCopy: a caller that edits the
// signature concepts it was handed cannot change the next caller's.
func TestSliceTextSignatureConceptsAreTheCallersCopy(t *testing.T) {
	src := "/// " + t.Name() + "\nquery sigCopyThing sigCopyQuery {\n  sort \"row.createdAt\", \"desc\"\n  paginate 10\n}\n"
	first := sliceTextFactsOf(src)
	if len(first.signatureConcepts) != 1 || first.signatureConcepts[0] != "sigCopyThing" {
		t.Fatalf("fixture: signature concepts %v", first.signatureConcepts)
	}
	first.signatureConcepts[0] = "edited"
	if again := sliceTextFactsOf(src); again.signatureConcepts[0] != "sigCopyThing" {
		t.Errorf("an edit by one caller reached the next: %v", again.signatureConcepts)
	}
}

// TestPairMemoBoundCountsEverythingItHolds: one authored text can meet any
// number of lowered texts (a registry that resolves a slice differently each
// time), so the bound must count both keys and the value of every entry. A
// bound that counted the authored text once, as sourceMemo counts its source,
// would hold them all.
func TestPairMemoBoundCountsEverythingItHolds(t *testing.T) {
	m := &pairMemo{maxBytes: 400}
	authored := strings.Repeat("a", 20)
	for i := 0; i < 200; i++ {
		lowered := fmt.Sprintf("lowered-%04d-%s", i, strings.Repeat("b", 20))
		want := "lexed:" + lowered
		if got := m.get(authored, lowered, func() string { return want }); got != want {
			t.Fatalf("entry %d: got %q, want %q", i, got, want)
		}
		// What is actually held, counted from the entries rather than read
		// off the memo's own counter -- the counter is what a wrong bound
		// gets wrong.
		m.mu.Lock()
		held, entries := 0, len(m.byPair)
		for k, v := range m.byPair {
			held += len(k[0]) + len(k[1]) + len(v)
		}
		m.mu.Unlock()
		if held > m.maxBytes {
			t.Fatalf("after %d entries the memo holds %d bytes in %d entries, over its %d bound", i+1, held, entries, m.maxBytes)
		}
	}
	computed := 0
	m.get("big", strings.Repeat("x", 500), func() string { computed++; return "v" })
	m.get("big", strings.Repeat("x", 500), func() string { computed++; return "v" })
	if computed != 2 {
		t.Errorf("an entry larger than the bound was held (computed %d times, want 2)", computed)
	}
}
