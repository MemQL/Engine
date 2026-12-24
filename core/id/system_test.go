package id

import "testing"

// TestValidateShortId pins the centralized rule (the single source of
// truth that memory-nodes Concept.validateShortId delegates to).
func TestValidateShortId(t *testing.T) {
	cases := []struct {
		name    string
		concept string
		shortId string
		wantErr bool
	}{
		{"bare slug", "v1:catalog:item", "spring-item-30bf", false},
		{"bare uuid", "v1:tasks:task", "474e57df-1234-5678-9abc-def012345678", false},
		{"empty handled downstream", "v1:tasks:task", "", false},
		{"concept-prefixed", "v1:catalog:item", "v1:catalog:item:abc", false},
		{"bare check with no concept context", "", "nightly-abc-def", false},
		// The #1712 failing shape: colon-bearing compound used as shortId.
		{"colon compound rejected", "v1:tasks:task", "nightly:d6ac657f:1781827518721614124", true},
		{"foreign concept prefix rejected", "v1:tasks:task", "v1:catalog:item:abc", true},
		{"with-no-concept colon rejected", "", "sync:abc", true},
		// The #2439 failing shape: concept-qualified but with a compound
		// (colon-bearing) remainder. Previously passed shape (2).
		{"qualified compound remainder rejected", "v1:tasks:task", "v1:tasks:task:abc:retry:ts9", true},
		{"qualified empty remainder rejected", "v1:tasks:task", "v1:tasks:task:", true},
		// Legacy partition-prefixed form (retired in #56 phase 6) does not
		// start with the concept name, so it stays rejected.
		{"partition-prefixed rejected", "v1:tasks:task", "default:v1:tasks:task:abc", true},
		// Whoever compares an id leaves out the blanks around it. Those around the
		// whole id are not stored either, and nobody leaves out one after the prefix.
		{"blanks around a bare id", "v1:tasks:task", " abc\t", false},
		{"blanks around a qualified id", "v1:tasks:task", " v1:tasks:task:abc\n", false},
		{"a blank within a short id", "v1:tasks:task", "v1:tasks:task:a b", false},
		{"blank after the prefix rejected", "v1:tasks:task", "v1:tasks:task: abc", true},
		{"no-break space after the prefix rejected", "v1:tasks:task", "v1:tasks:task:\u00a0abc", true},
		{"line break after the prefix rejected", "v1:tasks:task", "v1:tasks:task:\nabc", true},
		{"nothing but blanks after the prefix rejected", "v1:tasks:task", "v1:tasks:task:  ", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateShortId(tc.concept, tc.shortId)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateShortId(%q, %q) = nil; want error", tc.concept, tc.shortId)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateShortId(%q, %q) = %v; want nil", tc.concept, tc.shortId, err)
			}
		})
	}
}
