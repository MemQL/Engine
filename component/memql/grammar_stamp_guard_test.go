package memql

// grammar_stamp_guard_test.go -- GrammarVersion must move with the grammar.
//
// GrammarVersion names the grammar this engine speaks, and anything that
// stamps stored source with it relies on that: a stale stamp can only EXPLAIN
// a failure if the engine's epoch can differ from a stored row's.

import (
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// TestGrammarVersionActuallyMoved: the constant is not the stale epoch below,
// which several grammar changes have left behind.
//
// It is not a tautology. A stamp comparison is only meaningful if the engine's
// grammar epoch can differ from a stored row's; set back to the stale value,
// the comparison would be structurally always-equal, and this says so.
func TestGrammarVersionActuallyMoved(t *testing.T) {
	const stuck = "2026.08-doc-comment-descriptions"
	if languageParser.GrammarVersion == stuck {
		t.Errorf("GrammarVersion is back to %q, a stale epoch several grammar changes old. A stamp comparison cannot fire while the engine's epoch never differs from a stored row's.", stuck)
	}
}
