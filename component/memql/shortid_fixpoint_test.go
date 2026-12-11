package memql

import (
	"testing"
)

// TestBareShortIdIsNotIdempotent pins the behaviour itself, so a future change
// that quietly makes it a fixpoint is caught rather than silently widening what
// the @pattern on the id arg is compensating for.
//
// This is deliberately the OPPOSITE of an aspiration: BareShortId's doc comment
// says "NOT idempotent in general", and this test is what makes that claim
// checkable.
func TestBareShortIdIsNotIdempotent(t *testing.T) {
	for _, c := range []struct {
		in, once, twice string
	}{
		{"v1:a:b:v2:c:d:e", "v2:c:d:e", "e"},
		{"v1:cluster:deployment:v2:x:y:z", "v2:x:y:z", "z"},
		{"v1:cluster:deployment: abc", " abc", "abc"},
	} {
		got1 := BareShortId(c.in)
		got2 := BareShortId(got1)
		if got1 != c.once || got2 != c.twice {
			t.Errorf("BareShortId(%q) = %q then %q; want %q then %q.\n"+
				"If it is now a fixed point, the id arg's @pattern may be over-strict "+
				"and BareShortId's doc comment may claim idempotence -- but check the wire-egress "+
				"callers in wire_bareids.go first, because they are why the primitive stays as it is.",
				c.in, got1, got2, c.once, c.twice)
		}
	}
}
