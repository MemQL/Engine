package retention

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// plugin_session_db_test.go -- the manual sweep, run by a person.
//
// conceptRetentionSweep may be called by a cluster owner, and the handler admits
// each row it is about to retire (AdmitSourceRow, the same per-row gate a read
// passes). The gate may refuse a person a row it admits the cluster, and one
// refused row refuses the whole batch ("row admission refused; records
// preserved"), so a person's run would fail where the hourly one succeeds.
//
// So once the caller has proved to be a cluster owner, the pass runs as the
// maintenance principal -- the one the scheduled sweep already runs as -- and a
// manual run and the hourly run are the same pass. These tests drive the
// HANDLER, which is where the elevation is, against the real admission, and
// read who each row was admitted for.

// sessionConcept is a session row's concept: owned, with the cluster-owner arm,
// and gone thirty days after it was written. Installed in the registry the row
// gate reads, for the test only.
const sessionConcept = "v1:generalLedger:session"

// admissions records the principal each row was admitted for, and asks the
// real gate.
type admissions struct {
	mu    sync.Mutex
	asked []*auth.AccessContext
}

func (a *admissions) admit(ctx context.Context, node memorynodes.MemoryNode) bool {
	actor, _ := auth.AccessFromContext(ctx)
	a.mu.Lock()
	a.asked = append(a.asked, actor)
	a.mu.Unlock()
	return memql.AdmitSourceRow(ctx, node)
}

// sessionSweepFixture is a fixture whose only retained concept is the session,
// with one row past its TTL and one fresh row, and the handler wired the way the
// plug-in wires it: the real AdmitSourceRow, a live concept registry, the
// fixture's database.
func sessionSweepFixture(t *testing.T) (*fixture, *Integration, *admissions) {
	t.Helper()
	f := newFixture(t)
	if _, err := memql.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	session := &memorynodes.Concept{
		Name:      sessionConcept,
		NodeType:  "session",
		RowAuthz:  &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId", ClusterOwnerBypass: true},
		Retention: &memorynodes.RetentionPolicy{TTL: 30 * 24 * time.Hour, KeepLatest: false, Archive: "none"},
	}
	before := memorynodes.All()
	memorynodes.MergeAll(map[string]*memorynodes.Concept{session.Name: session})
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	f.concept = session

	row := `{"ownerUserId":"v1:identity:user:the-session-owner","generation":1}`
	f.insert(t, "MemoryNodes", sessionConcept+":expired", session.Retention.TTL+15*24*time.Hour, row)
	f.insert(t, "MemoryNodes", sessionConcept+":fresh", time.Hour, row)

	gate := &admissions{}
	integration := &Integration{context: memql.PluginContext{
		Concepts:          memorynodes.NewRegistry(map[string]*memorynodes.Concept{session.Name: session}),
		BunDB:             func() *bun.DB { return f.db },
		AdmitSourceRow:    gate.admit,
		InvalidateConcept: func(concept string) { f.invalidated = append(f.invalidated, concept) },
	}}
	return f, integration, gate
}

func sweepReport(t *testing.T, nodes []memorynodes.MemoryNode) Report {
	t.Helper()
	require.Len(t, nodes, 1)
	var report Report
	require.NoError(t, json.Unmarshal(nodes[0].Payload, &report))
	return report
}

// requireAdmittedAsTheCluster: every row the pass looked at was admitted for
// the maintenance principal, whoever called.
func requireAdmittedAsTheCluster(t *testing.T, gate *admissions) {
	t.Helper()
	gate.mu.Lock()
	defer gate.mu.Unlock()
	require.NotEmpty(t, gate.asked, "the pass admitted no row, so this measures nothing")
	for _, actor := range gate.asked {
		require.True(t, auth.IsMaintenancePrincipalOf(actor, "retireDeclaredConceptVersions"),
			"a row was admitted for %+v, not for the maintenance principal", actor)
	}
}

func TestAPersonRunningTheSweepRetiresAnExpiredRowAsTheCluster(t *testing.T) {
	f, integration, gate := sessionSweepFixture(t)
	person := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "an-operator", Role: auth.RoleOwner})

	// The person is a cluster owner and not the cluster: the premise that makes
	// this a test of the elevation and not of a bypass already there.
	access, _ := auth.AccessFromContext(person)
	require.True(t, access.IsClusterOwner() && !access.Synthetic)

	t.Run("a non-owner is still refused, and nothing is touched", func(t *testing.T) {
		for name, who := range map[string]context.Context{
			"a writer":    auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "w", Role: auth.RoleWriter}),
			"an admin":    auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "a", Role: auth.RoleAdmin}),
			"a developer": auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "d", Role: auth.RoleDeveloper}),
			"a reader":    auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "r", Role: auth.RoleReader}),
			"anonymous":   auth.ContextWithAnonymousActor(context.Background()),
			"no caller":   context.Background(),
		} {
			for _, dry := range []bool{true, false} {
				nodes, err := integration.sweep(who, map[string]any{"dryRun": dry}, 0)
				require.EqualError(t, err, "concept retention requires a cluster owner", "%s dryRun=%v", name, dry)
				require.Nil(t, nodes)
			}
		}
		require.Equal(t, 2, f.count(t, "MemoryNodes"), "a refused caller changed the table")
		require.Empty(t, gate.asked, "a refused caller reached the rows")
	})

	t.Run("a dry run reports the expired row as eligible and changes nothing", func(t *testing.T) {
		nodes, err := integration.sweep(person, map[string]any{"dryRun": true}, 0)
		require.NoError(t, err, "a person running the sweep was refused a row")
		report := sweepReport(t, nodes)
		require.Equal(t, 1, report.Eligible, "the row past its TTL is not reported as eligible: %+v", report)
		require.Zero(t, report.Deleted)
		require.Equal(t, 2, f.count(t, "MemoryNodes"), "a dry run deleted a row")
		requireAdmittedAsTheCluster(t, gate)
	})

	t.Run("the real pass retires it, keeps the fresh one and invalidates the reads", func(t *testing.T) {
		nodes, err := integration.sweep(person, map[string]any{}, 0)
		require.NoError(t, err)
		report := sweepReport(t, nodes)
		require.Equal(t, 1, report.Deleted, "%+v", report)
		require.Equal(t, 1, f.count(t, "MemoryNodes"), "the expired row is still there, or the fresh one went with it")
		require.Contains(t, f.invalidated, sessionConcept)
		requireAdmittedAsTheCluster(t, gate)
	})
}

// The hourly automation runs as the maintenance principal already, and the
// elevation must not change what it is: the same pass, the same result. (The
// authority test in plugin_test.go proves the executor hands the handler the
// maintenance principal and the owner floor; this proves the pass over a
// session row works from it.)
func TestTheScheduledSweepStillRetiresAnExpiredRow(t *testing.T) {
	f, integration, gate := sessionSweepFixture(t)
	scheduled := auth.ContextWithAccess(context.Background(), auth.MaintenanceActor(auth.AutomationOriginEngine, "retireDeclaredConceptVersions"))

	nodes, err := integration.sweep(scheduled, map[string]any{}, 0)
	require.NoError(t, err)
	require.Equal(t, 1, sweepReport(t, nodes).Deleted)
	require.Equal(t, 1, f.count(t, "MemoryNodes"))
	requireAdmittedAsTheCluster(t, gate)
}
