package dslgate

// intrinsics.go is the `row.` namespace rule, for filters and for sort keys.
//
// A filter mixes two field surfaces under one syntax. Payload properties are
// BARE (the concept is bound by the construct signature), so
// without the rule a reader cannot tell `id == args.x` (row envelope) from
// `status == args.x` (payload) without memorising the reserved-word list, and
// the two compile to completely different SQL -- a table column versus a JSONB
// path. The same ambiguity decides an ORDER BY: `sort "id"` is either the row
// id or a payload property named `id`.
//
// Detection is sense's scanners, deliberately: a detector of the gate's own
// built on a `&&`-only splitter would let a bare intrinsic joined by `||` or
// wrapped in parens through. One detector, one answer.
//
// Scope is filter predicates and authored sort keys. A spec/trait body reads
// its signature-bound fields BARE and rejects `row.*` outright;
// mutation insert/update blocks write `id:` / `createdAt:` as target keys
// rather than references; the runtime and SDK sort surfaces still accept bare
// keys from callers. None of those are touched.

import (
	"fmt"

	"github.com/MemQL/Engine/component/memql/sense"
)

func scanRowIntrinsics(path, src string) []Violation {
	// The two scans are the text's, run once per process (source_facts.go).
	return stampFile(path, factsOf(src).rowIntrinsicFindings())
}

// rowIntrinsicsIn is the gate's findings from the two scans' hits, reported
// against path.
func rowIntrinsicsIn(path string, filterHits, sortKeyHits []sense.BareRowIntrinsic) []Violation {
	var out []Violation
	for _, hit := range filterHits {
		out = append(out, Violation{
			Gate: GateFilterRowIntrinsic,
			File: path,
			Line: hit.Line,
			Detail: fmt.Sprintf("filter names the row intrinsic %q bare -- write `row.%s`; the bare spelling is a PAYLOAD property and compiles to a different query",
				hit.Text, hit.Name),
		})
	}
	for _, hit := range sortKeyHits {
		out = append(out, Violation{
			Gate: GateSortRowIntrinsic,
			File: path,
			Line: hit.Line,
			Detail: fmt.Sprintf("sort key names the row intrinsic %q bare -- write \"row.%s\"; the bare spelling orders by a payload property of that name",
				hit.Text, hit.Name),
		})
	}
	return out
}
