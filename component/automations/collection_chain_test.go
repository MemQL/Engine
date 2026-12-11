package automations

import (
	"testing"
)

// collection_chain_test.go -- collection chains over statement values and
// args (#2317 / #2318), evaluated over the run the way a statement, a return,
// a `for` source and a `for` filter are.

// TestCollectionChain_SourceOuterArgSubstitution pins gap 3b (#2318): a
// collection chain whose lambda body references an outer `args.X` (not the
// bound element) resolves it against the run's args -- the `for`-source
// position.
func TestCollectionChain_SourceOuterArgSubstitution(t *testing.T) {
	members := []any{
		map[string]any{"name": "alice", "score": 5.0},
		map[string]any{"name": "bob", "score": 1.0},
		map[string]any{"name": "carol", "score": 9.0},
	}
	for threshold, want := range map[float64]int{3.0: 2, 6.0: 1} {
		e := NewEvaluator()
		e.SetCustom("args", map[string]any{"members": members, "threshold": threshold})
		val, err := evalV1(e, `args.members.where(m => m.score > args.threshold)`)
		if err != nil {
			t.Fatalf("outer-arg chain (threshold %v): %v", threshold, err)
		}
		items, ok := val.([]any)
		if !ok || len(items) != want {
			t.Errorf("members over threshold %v = %#v, want %d", threshold, val, want)
		}
	}
}

// TestForEachFilter_ChainAndComparison pins gap 3a (#2318): a `for` filter
// that is a collection chain over the loop's row, and one that is a plain
// comparison, both decide over the row.
func TestForEachFilter_ChainAndComparison(t *testing.T) {
	e := NewEvaluator()
	e.enterStatements()
	loop := e.ChildFrame()
	loop.Bind("row", map[string]any{
		"id":      "x",
		"payload": map[string]any{"tags": []any{"vip", "beta"}},
	})

	for cond, want := range map[string]bool{
		`row.tags.any(t => t == "vip")`:  true,
		`row.tags.any(t => t == "gold")`: false,
		`row.id == "x"`:                  true,
	} {
		got, err := evalV1Cond(t, loop, cond)
		if err != nil {
			t.Fatalf("%s: %v", cond, err)
		}
		if got != want {
			t.Errorf("%s = %v, want %v", cond, got, want)
		}
	}
}
