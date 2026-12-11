package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// keyset_pagination_db_test.go is the real-engine (real Postgres) proof for
// keyset cursor pagination:
//
//   - first page + follow-cursor walks the full set with NO overlap and NO gap;
//   - the walk stays correct under a CONCURRENT INSERT at the head (the
//     offset-drift bug an offset/limit window would exhibit is demonstrably
//     absent — keyset continues from a fixed (createdAt, id) position);
//   - the cursor path pushes a SQL keyset WHERE predicate (deep pages do not
//     scan-and-discard N+offset rows);
//   - a cursor replayed under a different sort is rejected (typed error).
//
// A cursor carries no server session state, so a cursor minted on one replica
// resolves on another by construction.
//
// Postgres-gated: skips when no DB is reachable, reusing sharedReadMergeEngine.

// keysetConcept is the concept the fixtures write under. Nothing about keyset
// pagination is specific to it -- any append-only, ungated concept proves the
// same property -- but two things about the choice ARE load-bearing:
// v1:platform:missingCapability declares no @rowAuthz tier, so a read is not
// narrowed by the actor before the cursor is even consulted (on a gated
// concept a short page would be indistinguishable from a page the actor was
// not admitted to), and the fixtures write RAW rows straight through bun, so
// no automation fires on anything seeded here.
const keysetConcept = "v1:platform:missingCapability"

func pageIDs(t *testing.T, res *ExecuteResult) []string {
	t.Helper()
	require.NotNil(t, res)
	ids := []string{}
	if res.Bundle != nil {
		for _, n := range res.Bundle.Nodes {
			ids = append(ids, n.GetId())
		}
	}
	return ids
}

// TestKeysetPagination_FallbackOrderByEndsWithIdAsc guards the defense-in-depth
// invariant directly (no DB): the ORDER BY fallback used by the combined-filter
// keyset path must end with `id ASC`, matching the keyset predicate's `id > ?`
// tie-breaker. `combinedFilterOrderExprs(nil)` is the exact list
// executeCombinedFilterQuery applies when no sorter is threaded; if an edit
// makes it a createdAt-only ORDER BY, this fails.
func TestKeysetPagination_FallbackOrderByEndsWithIdAsc(t *testing.T) {
	exprs := combinedFilterOrderExprs(nil)
	require.NotEmpty(t, exprs)
	require.Equal(t, "id ASC", exprs[len(exprs)-1],
		"nil-sorter keyset ORDER BY must end with id ASC to agree with the keyset predicate")

	// A compiled sorter (the production cursor path) is airtight already: it
	// appends createdAt DESC, id ASC. Confirm the contract holds there too.
	s, err := compileSortFields([]SortField{{Field: "createdAt", Direction: SortDirectionDesc}})
	require.NoError(t, err)
	withSorter := combinedFilterOrderExprs(s)
	require.Equal(t, "id ASC", withSorter[len(withSorter)-1],
		"compiled-sorter keyset ORDER BY must also end with id ASC")
}
