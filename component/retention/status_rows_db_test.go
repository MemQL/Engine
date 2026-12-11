package retention

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// status_rows_db_test.go -- the hourly sweep over a status row whose superseded
// versions expire after a day.
//
// A row rewritten every few seconds while what it reports on is under way, each
// version carrying the whole state, piles up versions nobody reads again. Its
// concept says so: `@retention(ttl="1d", keepLatest=true, archive="none")`,
// beside an owned tier with the cluster-owner arm. These tests drive the
// HANDLER the hourly automation calls, under the maintenance principal it runs
// as, against the real per-row admission: a tier that did not admit the sweeper
// would refuse the whole batch ("row admission refused; records preserved") and
// keep every version for good, which is the failure a declaration-only test
// cannot see.

// statusRowConcept is the status row's concept, declared as above and installed
// in the registry the row gate reads, for the test only.
const statusRowConcept = "v1:harbor:run"

func statusRowSweep(t *testing.T) (*fixture, *Integration) {
	t.Helper()
	f := newFixture(t)
	if _, err := memql.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	c := &memorynodes.Concept{
		Name:      statusRowConcept,
		NodeType:  "run",
		RowAuthz:  &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId", ClusterOwnerBypass: true},
		Retention: &memorynodes.RetentionPolicy{TTL: 24 * time.Hour, KeepLatest: true, Archive: "none"},
	}
	before := memorynodes.All()
	memorynodes.MergeAll(map[string]*memorynodes.Concept{c.Name: c})
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	f.concept = c
	integration := &Integration{context: memql.PluginContext{
		Concepts:          memorynodes.NewRegistry(map[string]*memorynodes.Concept{c.Name: c}),
		BunDB:             func() *bun.DB { return f.db },
		AdmitSourceRow:    memql.AdmitSourceRow,
		InvalidateConcept: func(concept string) { f.invalidated = append(f.invalidated, concept) },
	}}
	return f, integration
}

func (f *fixture) versionsOf(t *testing.T, id string) []time.Time {
	t.Helper()
	var at []time.Time
	if err := f.db.NewSelect().TableExpr(`"MemoryNodes"`).ColumnExpr(`"createdAt"`).Where("id = ?", id).OrderExpr(`"createdAt"`).Scan(context.Background(), &at); err != nil {
		t.Fatal(err)
	}
	return at
}

func TestTheSweepKeepsOnlyTheNewestVersionOfAStatusRowPastADay(t *testing.T) {
	f, integration := statusRowSweep(t)
	payload := func(n int) string {
		return fmt.Sprintf(`{"ownerUserId":"v1:identity:user:the-owner","status":"running","recordedSteps":%d}`, n)
	}
	busy, quiet := statusRowConcept+":busy", statusRowConcept+":quiet"

	// A row still being driven: two versions past a day, two younger.
	f.insert(t, "MemoryNodes", busy, 50*time.Hour, payload(1))
	f.insert(t, "MemoryNodes", busy, 30*time.Hour, payload(2))
	f.insert(t, "MemoryNodes", busy, 2*time.Hour, payload(3))
	f.insert(t, "MemoryNodes", busy, time.Hour, payload(4))
	// A finished row whose only version is a week old.
	f.insert(t, "MemoryNodes", quiet, 7*24*time.Hour, payload(5))

	scheduled := auth.ContextWithAccess(context.Background(), auth.MaintenanceActor(auth.AutomationOriginEngine, "retireDeclaredConceptVersions"))
	nodes, err := integration.sweep(scheduled, map[string]any{}, 0)
	require.NoError(t, err, "the scheduled sweep was refused a status row: its tier does not admit the maintenance principal")
	report := sweepReport(t, nodes)

	require.Equal(t, 2, report.Deleted, "only the two superseded versions older than a day may go: %+v", report)
	require.Zero(t, report.Archived, "archive=\"none\": a superseded status version is not evidence worth a verified copy")
	require.Len(t, f.versionsOf(t, busy), 2, "the busy row lost a version younger than a day, or kept an expired one")
	require.Len(t, f.versionsOf(t, quiet), 1, "keepLatest: the newest version of a row never expires, however old")
	require.Contains(t, f.invalidated, statusRowConcept)

	// The second pass finds nothing more to do: the two younger versions wait for
	// their day, and the newest of each row waits forever.
	nodes, err = integration.sweep(scheduled, map[string]any{}, 0)
	require.NoError(t, err)
	require.Zero(t, sweepReport(t, nodes).Deleted)
}
