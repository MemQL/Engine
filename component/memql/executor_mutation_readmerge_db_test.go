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
	"time"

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
// These tests boot a REAL engine against a REAL Postgres (the same New + Init
// path a node runs at boot), seed a row via the create mutation, then issue the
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

// runServerMutation is runMutation for a row the server alone writes
// (`@serverWritten` on its concept): the server's own code stamps internal
// origin on that one write, and so does a test that stands in for it.
func runServerMutation(t *testing.T, ctx context.Context, eng *MemQLEngine, name string, args map[string]any) string {
	t.Helper()
	return runMutation(t, auth.ContextWithInternalOrigin(ctx), eng, name, args)
}

// theDeployment is ctx as the node runtime writes a node's row: as a system
// actor, which v1:cluster:node's tier admits as the row's writer.
func theDeployment(ctx context.Context) context.Context {
	return auth.ContextWithSystemActor(ctx, "readmerge-test")
}

// runMutation invokes a named mutation in the kind-prefixed, named-args call
// form (`mutation <name>(k: v, ...)`): each arg value is JSON-encoded
// (valid MemQL for literals/objects/arrays) and the keys are sorted for a
// deterministic call string. Returns the stored (canonical) id of the row.
//
// Whoever a test adds with it is from before places decided, and has no role.
func runMutation(t *testing.T, ctx context.Context, eng *MemQLEngine, name string, args map[string]any) string {
	t.Helper()
	if strings.HasPrefix(name, "createUser") {
		defer auth.SetPlacesDecide(false)()
	}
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

// TestReadMerge_RevokeNodeTokenIdentity_PreservesOmittedFields covers a soft
// delete of a row that carries an object field (v1:identity:identity, a node
// token). revokeNodeTokenIdentity with ONLY the identity id must flip
// active=false while every other field (userId, identityType, label and the
// credentials object) is inherited from the persisted row.
func TestReadMerge_RevokeNodeTokenIdentity_PreservesOmittedFields(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const conceptName = "v1:identity:identity"
	identityId := "ident-" + uniqueSuffix("nodetoken")

	storedId := runServerMutation(t, ctx, eng, "createNodeTokenIdentity", map[string]any{
		"identityId": identityId,
		"userId":     "user-readmerge",
		"nodeId":     "bff-readmerge",
		"nodeType":   "bff",
		"keyHash":    "feedfacecafe",
		"mintedBy":   "user-readmerge",
	})
	before := latestPayload(t, ctx, db, conceptName, storedId)

	// A MINIMAL delete -- id only, no required identity fields.
	runServerMutation(t, ctx, eng, "revokeNodeTokenIdentity", map[string]any{
		"identityId": identityId,
	})

	p := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, false, p["active"], "delete must flip active=false")
	// Omitted required fields inherited from the prior row.
	// Compare against the before-snapshot rather than against the literals
	// passed in, so that any engine-side normalization of a field on the way in
	// is compared like with like instead of tripping the test.
	require.Equal(t, before["label"], p["label"])
	require.Equal(t, before["identityType"], p["identityType"])
	require.Equal(t, before["userId"], p["userId"])
	require.Equal(t, before["credentials"], p["credentials"], "credentials object preserved")
}

// TestReadMerge_RevokePATIdentity_PreservesOmittedFields covers the
// identity/token family (v1:identity:identity). A minimal revoke (id only)
// must flip active=false while the discriminator (identityType=api_key),
// nested credentials.keyHash, and label survive.
func TestReadMerge_RevokePATIdentity_PreservesOmittedFields(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const conceptName = "v1:identity:identity"
	identityId := "ident-" + uniqueSuffix("pat")

	storedId := runServerMutation(t, ctx, eng, "createPATIdentity", map[string]any{
		"identityId": identityId,
		"userId":     "user-readmerge",
		"label":      "ci-token",
		"keyHash":    "deadbeefcafe",
	})

	// A MINIMAL revoke -- id only, no identityType/credentials/label.
	runServerMutation(t, ctx, eng, "revokePATIdentity", map[string]any{
		"identityId": identityId,
	})

	p := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, false, p["active"], "revoke must flip active=false")
	require.Equal(t, "api_key", p["identityType"], "discriminator preserved")
	require.Equal(t, "ci-token", p["label"], "label preserved")
	creds, ok := p["credentials"].(map[string]any)
	require.True(t, ok, "credentials object preserved")
	require.Equal(t, "deadbeefcafe", creds["keyHash"], "credentials.keyHash preserved")
}

// TestReadMerge_UpdateNodeHealth_PreservesAddress covers a health transition:
// updateNodeHealth must not wipe `address` (or capabilities/labels) when they
// are omitted. A minimal health transition (id + health + lastSeen) must update
// those two fields and PRESERVE address + nodeType.
func TestReadMerge_UpdateNodeHealth_PreservesAddress(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	ctx = theDeployment(ctx)
	const conceptName = "v1:cluster:node"
	nodeId := "node-" + uniqueSuffix("health")

	storedId := runMutation(t, ctx, eng, "createNode", map[string]any{
		"id":       nodeId,
		"nodeType": "bff",
		"address":  "10.0.0.7:50051",
		"health":   "healthy",
	})

	// A MINIMAL health transition -- id + health + lastSeen, NO address.
	runMutation(t, ctx, eng, "updateNodeHealth", map[string]any{
		"id":       nodeId,
		"health":   "degraded",
		"lastSeen": "2026-06-18T00:00:00Z",
	})

	p := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "degraded", p["health"], "health must update")
	require.Equal(t, "2026-06-18T00:00:00Z", p["lastSeen"], "lastSeen must update")
	// A replacement write would blank address on every transition.
	require.Equal(t, "10.0.0.7:50051", p["address"], "address must be preserved when omitted")
	require.Equal(t, "bff", p["nodeType"], "nodeType preserved")
}

// ---------------------------------------------------------------------------
// Engine-level read-merge for ALL non-create mutations.
//
// The read-merge lives in ONE engine chokepoint (executeWrite, shared by
// executeInsert + executeUpdate), so a write onto an existing id read-merges
// REGARDLESS of whether the mutation was authored as insert{} or update{}.
//
// Two proofs follow: a decision authored as update{} that forces its terminal
// state, and -- the load-bearing half -- the concept-agnostic proof that a RAW
// insert() onto an existing id read-merges. That one covers the
// authored-as-insert{} arm: it reaches the same executeWrite chokepoint a named
// insert{} mutation does, without depending on any particular mutation staying
// in the tree.
// ---------------------------------------------------------------------------

// TestReadMerge_RejectAccessRequest_PreservesFields covers rejectAccessRequest
// (dsl/identity/mutations.memql). The mutation is authored as an update{}
// (read-merge) that AUTHORITATIVELY forces `status: "rejected"` and stamps the
// decision's time regardless of caller input: the caller supplies only
// requestId, the reviewer and an optional note, never the terminal state. The
// engine-level read-merge inherits every omitted field from the stored request
// while its status turns to rejected.
func TestReadMerge_RejectAccessRequest_PreservesFields(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const conceptName = "v1:identity:accessRequest"
	// The decision is @serverOnly, so it runs the way its callers reach it:
	// with internal origin.
	ctx = auth.ContextWithInternalOrigin(ctx)

	storedId := runMutation(t, ctx, eng, "createAccessRequest", map[string]any{
		"requestId":         "req-" + uniqueSuffix("reject"),
		"email":             "person-a-" + uniqueSuffix("reject") + "@example.com",
		"name":              "Person A",
		"additionalContext": "evaluating the cluster",
		"riskScore":         12,
		"riskSignals":       "velocity_per_ip",
		"sourceIP":          "203.0.113.7",
		"userAgent":         "probe/1.0",
	})
	before := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "pending", before["status"], "seed request starts pending")

	// The caller passes ONLY the reviewer + note; it never supplies `status`.
	// The mutation forces status=rejected itself, so the terminal state cannot
	// depend on (or be subverted by) caller input.
	decidedFrom := time.Now().UTC().Add(-time.Second)
	runMutation(t, ctx, eng, "rejectAccessRequest", map[string]any{
		"requestId":    storedId,
		"reviewedBy":   "reviewer-a",
		"reviewerNote": "not a fit",
	})

	p := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "rejected", p["status"], "reject must authoritatively set status=rejected")
	reviewedAt, ok := p["reviewedAt"].(string)
	require.True(t, ok, "reviewedAt must be stamped, got %v", p["reviewedAt"])
	stamped, err := time.Parse(time.RFC3339Nano, reviewedAt)
	require.NoError(t, err, "reviewedAt must be stamped as a time")
	require.False(t, stamped.Before(decidedFrom), "reviewedAt must be stamped by the decision, got %s", reviewedAt)
	require.Equal(t, "v1:identity:user:reviewer-a", p["reviewedBy"], "reviewedBy must be recorded")
	require.Equal(t, "not a fit", p["reviewerNote"], "reviewerNote must be recorded")
	// Omitted fields inherited from the prior row.
	require.Equal(t, before["email"], p["email"], "email preserved")
	require.Equal(t, before["name"], p["name"], "name preserved")
	require.Equal(t, before["additionalContext"], p["additionalContext"], "additionalContext preserved")
	require.Equal(t, before["riskScore"], p["riskScore"], "riskScore preserved")
	require.Equal(t, before["riskSignals"], p["riskSignals"], "riskSignals preserved")
	require.Equal(t, before["sourceIP"], p["sourceIP"], "sourceIP preserved")
	require.Equal(t, before["userAgent"], p["userAgent"], "userAgent preserved")
}

// TestReadMerge_RawInsertOntoExistingId_ReadMerges is the concept-agnostic
// systemic proof: a RAW insert() (not a named mutation) whose id already names
// a stored row read-merges. This is the engine behaviour that makes the whole
// non-create class safe without touching any mutation's DSL, and it holds
// whichever individual mutations the tree carries. The partial insert omits
// BOTH required node fields (nodeType + address); it must inherit them, rather
// than reject as "missing properties", and only flip health.
func TestReadMerge_RawInsertOntoExistingId_ReadMerges(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	ctx = theDeployment(ctx)
	const conceptName = "v1:cluster:node"

	storedId := runMutation(t, ctx, eng, "createNode", map[string]any{
		"id":       "node-" + uniqueSuffix("rawmerge"),
		"nodeType": "bff",
		"address":  "10.0.0.9:50051",
		"health":   "healthy",
	})
	before := latestPayload(t, ctx, db, conceptName, storedId)

	// A RAW insert() onto the existing canonical id with a partial payload
	// that omits the @required nodeType + address. JSON object literals are
	// valid MemQL call-arg syntax; the id is a plain string literal (the
	// canonical id carries colons but no quotes).
	expr := fmt.Sprintf(`insert("%s", id="%s", payload={"health":"degraded"})`, conceptName, storedId)
	res, err := eng.Execute(ctx, expr)
	require.NoError(t, err,
		"raw insert() onto an existing id with a partial payload must read-merge, not reject")
	require.NotNil(t, res)

	p := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "degraded", p["health"], "the supplied field wins")
	require.Equal(t, before["nodeType"], p["nodeType"], "omitted @required nodeType inherited")
	require.Equal(t, before["address"], p["address"], "omitted @required address inherited")
}
