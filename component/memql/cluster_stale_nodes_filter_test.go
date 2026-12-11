package memql

// staleClusterNodes must push its `olderThan` arg down onto a
// `payload.lastSeen < olderThan` filter comparison. A query that took no args
// and applied no lastSeen predicate would return the identical node set for
// every threshold.
//
// Parsing the named query runs resolvePlanFunctions, which binds the call args
// into the loaded filter tree (the exact path engine.Execute takes before SQL
// compile) and unwraps the `when(args.olderThan) { ... }` guard. We then walk
// the comparison tree to prove the lastSeen<olderThan predicate is present when
// olderThan is supplied -- and absent when it is not (the prune cron calls it
// arg-free, so that path must stay an unfiltered latest-per-id scan).

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func loadedStaleNodesEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	// BORROWS THE PACKAGE-SHARED db-less engine rather than booting its own
	// (LoadUnifiedConcepts + New(nil) + Init, ~1.4s, for every test calling
	// it). Read-only, so sharing is safe; see shared_dbless_engine_test.go for
	// which tests may not.
	return sharedDblessEngine(t)
}

// TestQueryStaleClusterNodes_OlderThanPushdown: with olderThan supplied, the
// parsed query carries a `payload.lastSeen < <olderThan>` comparison bound to
// the passed value.
func TestQueryStaleClusterNodes_OlderThanPushdown(t *testing.T) {
	eng := loadedStaleNodesEngine(t)

	const cutoff = "2020-01-01T00:00:00Z"
	plan, err := eng.Parse(`staleClusterNodes(olderThan: "` + cutoff + `")`)
	require.NoError(t, err)
	require.NotNil(t, plan.Root)

	var lastSeenCmp *ComparisonExpression
	walkComparisonExpressions(plan.Root, func(c *ComparisonExpression) {
		if c.Field.Raw == "payload.lastSeen" {
			lastSeenCmp = c
		}
	})

	require.NotNil(t, lastSeenCmp,
		"staleClusterNodes must apply a payload.lastSeen predicate when olderThan is supplied")
	require.Equal(t, OpLt, lastSeenCmp.Operator,
		"the lastSeen predicate must be a strict '<' comparison against olderThan")
	require.Equal(t, cutoff, lastSeenCmp.Value,
		"the lastSeen comparison must bind to the supplied olderThan value")
}

// TestQueryStaleClusterNodes_NoOlderThan_DropsGuard: called arg-free (the prune
// cron path), the when-guard drops, so NO lastSeen predicate remains -- the
// query stays an unfiltered latest-per-id scan.
func TestQueryStaleClusterNodes_NoOlderThan_DropsGuard(t *testing.T) {
	eng := loadedStaleNodesEngine(t)

	plan, err := eng.Parse(`staleClusterNodes()`)
	require.NoError(t, err)
	require.NotNil(t, plan.Root)

	walkComparisonExpressions(plan.Root, func(c *ComparisonExpression) {
		if c.Field.Raw == "payload.lastSeen" {
			t.Errorf("arg-free staleClusterNodes must not carry a lastSeen predicate (when-guard should drop), got %#v", c)
		}
	})
}
