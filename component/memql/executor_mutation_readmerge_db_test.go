package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// executor_mutation_readmerge_db_test.go holds the real-engine helpers for
// read-merge: an update / revoke / delete mutation in the
// `update { id, <changed fields only> }` form reads the latest row,
// shallow-merges the partial on top, validates, and writes -- so a MINIMAL
// revoke/delete/update call (id + the changed field) succeeds AND every
// omitted field is preserved, where a fresh insert-style replacement payload
// would either reject with `'' does not validate ... missing properties` or
// silently wipe omitted fields.
//
// These tests boot a REAL engine against a REAL Postgres (same New + Init
// path app.Run runs), seed a row via the create mutation, then issue the
// MINIMAL update/revoke/delete (only the id + changed field) and assert both
// halves: the call succeeds without re-supplying the record, and the omitted
// fields equal their prior values.
//
// Postgres-gated: skips when no DB is reachable (CI without a DB).

// readMergeTestEngine boots a PRIVATE engine for the calling test: its own
// bun.DB pool, its own LoadUnifiedConcepts + New, and its own copy of the one
// load of the tree (bootPrivateEngine, stock_boot_copy_test.go), closed with the
// test. It exists for two classes of caller. One is a test about replicas, which
// asks for two engines so that nothing crosses between them except the database.
// The other is a test that MUTATES engine-level state, so that
// a stock shared engine would either not serve it or not survive it:
//
//   - fixture DSL domains mounted into the GLOBAL tree via
//     memqldsl.RegisterTree, which an engine only sees when it boots AFTER
//     the registration -- a shared engine boots once, possibly before
//     (relationship_traversal_matrix_db_test.go,
//     relationship_label_traversal_db_test.go,
//     relationship_incoming_target_db_test.go);
//   - pokes at unexported engine internals (the eng.cache disable in
//     relationship_label_traversal_db_test.go), including engine-state
//     toggles a test asserts from BOTH sides: a toggle that outlives its test
//     on a shared engine changes what every test after it sees;
//   - swaps the global concept registry (snapshot/ReplaceAll) around the
//     test. That assumes the next test re-boots: shared, whatever the test
//     loaded outlives the restore and the restore rewinds global state
//     nothing re-loads;
//   - integration registration, or anything else that leaves the engine
//     other than stock for whoever borrows it next.
//
// EVERY OTHER db-gated test -- one that reads/writes DB rows through a stock
// engine -- borrows the package-wide engine via sharedReadMergeEngine below:
// an identical engine boot per call site is the single cost a db-test run
// cannot afford. The concerns are engine-MUTATING (private, this helper) vs
// engine-BORROWING (shared), and the split is enforced here at the seam. A
// private engine boots from a copy of the one load of the tree, which is what
// lets a replica test have two. Borrowing is still cheaper: no pool, no
// concept reload.
//
// A borrower that LAYERS per-test state through a public setter must restore
// the boot state (nil) in a t.Cleanup so no later borrower inherits it.
// Purely ADDITIVE registration under a test-unique name (Functions().Upsert
// of a probe logic) needs no restore: nothing else can name it, so nothing
// else can observe it.
func readMergeTestEngine(t *testing.T) (*MemQLEngine, *bun.DB, context.Context) {
	t.Helper()
	dsn := dbtest.DSN()
	connector := pgdriver.NewConnector(pgdriver.WithDSN(dsn))
	db := bun.NewDB(sql.OpenDB(connector), pgdialect.New())
	if err := db.PingContext(context.Background()); err != nil {
		dbtest.Unreachable(t, "read-merge mutation DB test", dsn, err)
	}

	// Close the pool with the test. A pool left open holds database/sql's
	// default two idle connections for the rest of the package run, and enough
	// of them crowd a stock max_connections of 100 until an unrelated test
	// fails with `FATAL: sorry, too many clients already`, chosen by run order
	// rather than by anything the change touched.
	//
	// The borrowing majority share the ONE package-wide pool in
	// sharedReadMergeEngine (never closed per test), so this per-test close
	// covers just the handful of engine-mutating boots.
	//
	// Registered here, so it runs LAST (t.Cleanup is LIFO) -- after any cleanup
	// the test body registers that still needs the connection.
	t.Cleanup(func() { _ = db.Close() })

	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	registry := concept.DefaultRegistry()
	eng, err := New(db)
	require.NoError(t, err)
	// These fixtures call Init without starting the component lifecycle, so
	// onStop never runs. Retain the original cache even if a test disables it;
	// its workers and retained results must not survive the private engine.
	t.Cleanup(eng.cache.close)
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	require.NoError(t, bootPrivateEngine(eng, registry))

	// A non-empty actor is required by the mutation executor's
	// mutationActor helper; a system subject supplies it.
	//
	// DELIBERATELY NO AccessContext. Tests that WRITE owned rows layer one
	// via runMutation; tests of ambient-predicate semantics
	// depend on this context carrying no caller identity, which
	// is the state they exist to pin. Adding one here would hand a
	// resolved actor to a gate whose whole point is that there isn't one.
	ctx := auth.ContextWithToken(context.Background(),
		&auth.TokenInfo{Subject: "system:readmerge-test"})
	return eng, db, ctx
}

// sharedReadMergeEngineState backs sharedReadMergeEngine: ONE engine and ONE
// bun.DB pool for the whole package, booted lazily by the first borrower.
// The boot VERDICT is recorded alongside the engine, because the Once body
// must not touch any *testing.T: see the helper's doc for why.
var sharedReadMergeEngineState struct {
	once sync.Once
	// boots counts Once-body executions, so
	// TestSharedReadMergeEngine_SharesOneBoot can assert "at most one" as a
	// number instead of inferring it from wall time.
	boots int
	eng   *MemQLEngine
	db    *bun.DB
	dsn   string
	// pingErr records "no database answered" -- the skip-or-fail case.
	pingErr error
	// bootErr records "the database answered but the engine did not come up"
	// -- always a failure, never a skip.
	bootErr error
}

// sharedReadMergeEngine returns the package-wide shared engine, booting it on
// first use. Same return shape as readMergeTestEngine, and the DEFAULT choice
// for a db-gated test that reads/writes rows through a stock engine.
// Tests that mutate engine-level state must keep booting
// privately -- readMergeTestEngine's doc comment is the authority on which is
// which.
//
// Three properties are load-bearing:
//
//   - LAZY, with the verdict re-reported per caller. The boot runs inside a
//     sync.Once whose body never touches a *testing.T: an unreachable
//     database is RECORDED, and every caller re-reports the recorded verdict
//     through dbtest.Unreachable -- the same skip-or-fail seam the private
//     helper uses -- so a DB-less run still skips every borrower
//     individually and MEMQL_REQUIRE_DB=1 still fails every one of them.
//     Skipping or fataling inside the Once instead would let the FIRST
//     caller's t answer for the whole package and hand everyone after it a
//     nil engine.
//
//   - A FRESH context per call. The engine is process state; the context is
//     a per-test value. Token-only, and DELIBERATELY NO AccessContext, for
//     the reason recorded at the same line of readMergeTestEngine: the
//     ambient-predicate tests pin a context carrying no caller
//     identity, and tests that write owned rows layer their own actor via
//     runMutation.
//
//   - The pool is NEVER closed. With ONE pool for the package there is
//     nothing to crowd max_connections, so the pool lives until the test
//     process exits.
func sharedReadMergeEngine(t *testing.T) (*MemQLEngine, *bun.DB, context.Context) {
	t.Helper()
	s := &sharedReadMergeEngineState
	s.once.Do(func() {
		s.boots++
		s.dsn = dbtest.DSN()
		connector := pgdriver.NewConnector(pgdriver.WithDSN(s.dsn))
		db := bun.NewDB(sql.OpenDB(connector), pgdialect.New())
		if err := db.PingContext(context.Background()); err != nil {
			s.pingErr = err
			_ = db.Close()
			return
		}
		if _, err := LoadUnifiedConcepts(nil); err != nil {
			s.bootErr = fmt.Errorf("LoadUnifiedConcepts: %w", err)
			_ = db.Close()
			return
		}
		eng, err := New(db)
		if err != nil {
			s.bootErr = fmt.Errorf("New: %w", err)
			_ = db.Close()
			return
		}
		eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
		if err := eng.Init(concept.DefaultRegistry()); err != nil {
			s.bootErr = fmt.Errorf("Init: %w", err)
			_ = db.Close()
			return
		}
		s.eng, s.db = eng, db
	})
	if s.pingErr != nil {
		dbtest.Unreachable(t, "read-merge mutation DB test (shared engine)", s.dsn, s.pingErr)
		return nil, nil, nil // Unreachable skipped or failed; only a non-stdlib TB reaches this
	}
	if s.bootErr != nil {
		t.Fatalf("shared read-merge engine failed to boot (recorded on first use, reported per caller): %v", s.bootErr)
	}
	ctx := auth.ContextWithToken(context.Background(),
		&auth.TokenInfo{Subject: "system:readmerge-test"})
	return s.eng, s.db, ctx
}

// TestSharedReadMergeEngine_SharesOneBoot pins the mechanism the shared engine
// buys its time with. If sharing silently regressed to a boot per call -- the
// Once moved somewhere per-test, a refactor returning a fresh engine -- every
// borrower would still get a WORKING engine and nothing in the package would
// notice; the only symptom would be the db-test run growing back toward its
// budget, attributed to whoever commits next. So the
// contract is asserted directly: two calls hand back the same engine and the
// same pool, the process-lifetime boot counter reads exactly 1, and the
// contexts still DIFFER, because contexts are per-test values that must not
// leak one test's identity into another.
func TestSharedReadMergeEngine_SharesOneBoot(t *testing.T) {
	eng1, db1, ctx1 := sharedReadMergeEngine(t)
	eng2, db2, ctx2 := sharedReadMergeEngine(t)
	require.Same(t, eng1, eng2, "two sharedReadMergeEngine calls must return ONE engine")
	require.Same(t, db1, db2, "two sharedReadMergeEngine calls must return ONE pool")
	require.False(t, ctx1 == ctx2, "contexts are per-test values and must be built fresh per call")
	require.Equal(t, 1, sharedReadMergeEngineState.boots,
		"the shared engine booted %d times in this process; the whole point of the seam is one boot",
		sharedReadMergeEngineState.boots)
}

// runMutation invokes a named mutation in the kind-prefixed, named-args call
// form (`mutation <name>(k: v, ...)`): each arg value is JSON-encoded
// (valid MemQL for literals/objects/arrays) and the keys are sorted for a
// deterministic call string. Returns the stored (canonical) id of the row.
func runMutation(t *testing.T, ctx context.Context, eng *MemQLEngine, name string, args map[string]any) string {
	t.Helper()
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(args))
	for _, k := range keys {
		vb, err := json.Marshal(args[k])
		require.NoError(t, err)
		parts = append(parts, k+": "+string(vb))
	}
	// The write needs a CALLER, not just claims: these mutations stamp
	// `ownerUserId: actor.userId`, and a token-only context carries no caller
	// identity -- the shape the engine refuses rather than minting a row owned
	// by nobody. Layered here, on the write, so the shared engine context stays
	// actor-free for the ambient-predicate tests that need it that way.
	//
	// ONLY WHEN THE CALLER SUPPLIED NONE. Several tests pass their OWN caller
	// context (rowAuthzCallerCtx) precisely to prove that two callers get two
	// differently-owned rows. Stamping a fixed identity over the top would make
	// both rows belong to the fixture.
	writeCtx := ctx
	if _, ok := auth.AccessFromContext(writeCtx); !ok {
		writeCtx = auth.ContextWithUserActor(writeCtx, "system:readmerge-test")
	}
	res, err := eng.Execute(writeCtx, "mutation "+name+"("+strings.Join(parts, ", ")+")")
	require.NoError(t, err, "mutation %s must succeed with the minimal arg set", name)
	require.NotNil(t, res)
	require.NotNil(t, res.Bundle)
	require.NotEmpty(t, res.Bundle.Nodes, "mutation %s wrote no node", name)
	return res.Bundle.Nodes[0].Id
}

// latestPayload reads the most-recent version of (concept, id) directly off
// the append-only MemoryNodes table and returns its decoded payload.
func latestPayload(t *testing.T, ctx context.Context, db *bun.DB, conceptName, id string) map[string]any {
	t.Helper()
	var node concept.MemoryNode
	err := db.NewSelect().Model(&node).
		Where("concept = ?", conceptName).
		Where("id = ?", id).
		Order("createdAt DESC").
		Limit(1).
		Scan(ctx)
	require.NoError(t, err, "read-back of %s/%s failed", conceptName, id)
	var p map[string]any
	require.NoError(t, json.Unmarshal(node.Payload, &p))
	return p
}

func uniqueSuffix(name string) string {
	// Deterministic-but-unique within a run: the test name + pid. Avoids
	// colliding with rows left by a prior local run of the same test.
	return fmt.Sprintf("%s-%d", name, os.Getpid())
}
