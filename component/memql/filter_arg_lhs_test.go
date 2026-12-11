package memql

import (
	"testing"
)

// The folded flag must reach the RESULT-CACHE KEY, or the widened and the
// narrowed read share one entry and each returns whichever ran first.
//
// This is not a hypothetical: it is what happened the first time the fold
// landed. `canonicalExpression`'s default arm renders an unknown node as "",
// so `clientAccountsAll(includeArchived: true)` and the same call with false
// -- which differ in NOTHING else once the flag is bound -- produced one
// signature. Caching is default-on with a 60s TTL, so the archived client
// appeared in the narrowed list and vanished from the widened one, decided by
// call order within the process.
func TestFoldedCallerFlagIsPartOfTheCacheSignature(t *testing.T) {
	yes := canonicalExpression(&constantBoolExpression{value: true})
	no := canonicalExpression(&constantBoolExpression{value: false})
	if yes == "" || no == "" {
		t.Fatalf("a folded caller flag renders as the empty string (true=%q false=%q), which is "+
			"what the default arm returns for a node it does not know", yes, no)
	}
	if yes == no {
		t.Fatalf("true and false render identically (%q), so a widened and a narrowed read share "+
			"one result-cache entry", yes)
	}
}
