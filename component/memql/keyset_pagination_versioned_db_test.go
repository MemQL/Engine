package memql

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// keyset_pagination_versioned_db_test.go covers keyset pagination when
// CONSECUTIVE RAW ROWS SHARE AN ID.
//
// MemoryNodes is append-only, so a read that lists "the latest row per id"
// scans RAW rows and collapses them. The SQL LIMIT bounds the RAW window, so a
// window of N rows yields N distinct results only when those N rows happen to
// belong to N different ids. When an id is updated repeatedly -- a node status
// writer, a counter, anything that rewrites the same row -- consecutive raw
// rows share an id, the window collapses to far fewer results, and the page
// comes back short while rows remain.
//
// The caller then reads that short page as "the set is exhausted" (see the
// nextCursor block in engine.go) and withdraws the cursor, so everything past
// the first window becomes unreachable with no error and no cursor.
//
// The existing keyset coverage (keyset_pagination_db_test.go) seeds ONE row per
// id, so its raw window and its result set are the same thing and the collapse
// is a no-op. That is the blind spot these tests fill.
//
// Postgres-gated: skips when no DB is reachable, reusing sharedReadMergeEngine.

// CLUSTERED SEEDING, and why it matters: both tests below write every version
// of an id in a contiguous createdAt run, so consecutive raw rows share an id.
//
// That is the shape a repeatedly-updated row actually has. Interleaving instead
// (id0.v0, id1.v0, ... id0.v1) hands consecutive raw rows to DIFFERENT ids,
// which lets the raw window collapse to a full page by luck and hides the
// defect completely.

// TestKeysetPagination_SortPaginateNestingIsOrderIndependent settles whether
// `paginate` inside `sort` is the intended chain, since the SDK builds
// `sort(paginate(...), ...)` while the DSL struct form compiles to
// `shape(paginate(sort(<filter>), 50), ...)` -- the opposite nesting.
//
// Neither is more correct, because the nesting carries no meaning.
// applyDirectiveWrappers peels the directive wrappers in a loop and lifts each
// one onto a FLAT field of the QueryPlan (plan.Sort, plan.Limit), so both
// spellings produce the same plan and the same execution. The ordering is
// applied once, in SQL, and the window is applied once, as the LIMIT over it.
//
// This is a plan-level assertion rather than a comment because the property is
// worth keeping: if directive nesting ever becomes significant, the SDK's
// documented chain and the DSL's compiled chain would start to disagree
// silently, and this fails first.
func TestKeysetPagination_SortPaginateNestingIsOrderIndependent(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)

	// The SDK's chain, and the DSL struct form's chain.
	sdkChain := fmt.Sprintf(`sort(paginate(concept==%s, 10), "createdAt", "asc")`, keysetConcept)
	dslChain := fmt.Sprintf(`paginate(sort(concept==%s, "createdAt", "asc"), 10)`, keysetConcept)

	sdkPlan, err := eng.Parse(sdkChain)
	require.NoError(t, err)
	dslPlan, err := eng.Parse(dslChain)
	require.NoError(t, err)

	require.Equal(t, dslPlan.Sort, sdkPlan.Sort, "both nestings must lift the same sort onto the plan")
	require.Equal(t, dslPlan.Limit, sdkPlan.Limit, "both nestings must lift the same window onto the plan")
	require.NotNil(t, sdkPlan.Limit)
	require.Equal(t, 10, *sdkPlan.Limit)

	// And the sort signature -- which the cursor is bound to -- is identical,
	// so a cursor minted through one chain replays through the other.
	sdkSorter, err := compileSortFields(sdkPlan.Sort)
	require.NoError(t, err)
	dslSorter, err := compileSortFields(dslPlan.Sort)
	require.NoError(t, err)
	require.Equal(t, dslSorter.signatureValue(), sdkSorter.signatureValue(),
		"a cursor minted under one nesting must replay under the other")
}
