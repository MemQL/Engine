package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// THE ASSIGNMENT OF EXISTING ROWS, AGAINST REAL TABLES (account_assignment.go).
//
// Every fixture row is written straight into the node table with no accountId,
// the shape of a row the stamp never saw, and the job is then run the
// way the runner runs it, call after call, until every concept has finished a
// pass. The assertions are the exact account of every fixture row, the conflicts
// recorded, and the rows the job must not touch. The rows are of the catalog
// kinds (mountCatalogKinds), mounted before each test's engine boots.
//
// The job walks every engine-managed concept, so rows other tests in this
// package left behind are assigned too. That is the job doing what it does;
// the assertions name only this file's rows. Postgres-gated like their
// neighbours.

// newestPayload is the newest version's payload of one row.
func newestPayload(t *testing.T, db *bun.DB, id string) map[string]any {
	t.Helper()
	var raw []byte
	require.NoError(t, db.QueryRowContext(context.Background(),
		`SELECT payload FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`, id).Scan(&raw))
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

// resetAssignmentProgress starts the job from nothing, as a fresh install does.
func resetAssignmentProgress(t *testing.T, db *bun.DB) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), `DELETE FROM account_assignment_progress`)
	require.NoError(t, err)
}

func TestAccountAssignmentIndexHasItsDefinition(t *testing.T) {
	_, db, _ := readMergeTestEngine(t)
	var def string
	require.NoError(t, db.QueryRowContext(context.Background(),
		`SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_memorynodes_account'`).Scan(&def))
	require.Equal(t, fmt.Sprintf(`CREATE INDEX idx_memorynodes_account ON public."MemoryNodes" USING btree (((payload ->> 'accountId'::text)), concept) WHERE %s`,
		`(((payload ->> 'accountId'::text) IS NOT NULL) AND ((payload ->> 'accountId'::text) <> ''::text))`), def)
}

// assignmentProgressOf reads the fields of one progress row a test asserts on.
type assignmentProgressRow struct {
	passFull  bool
	waiting   int
	batchSize int
	nextAt    time.Time
}

func assignmentProgressOf(t *testing.T, db *bun.DB, concept string) assignmentProgressRow {
	t.Helper()
	var r assignmentProgressRow
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT pass_full, waiting, batch_size, next_at
		FROM account_assignment_progress WHERE concept = ?`, concept).Scan(&r.passFull, &r.waiting, &r.batchSize, &r.nextAt))
	return r
}

// runOnePassOf works one concept until its current pass finishes, and reports
// the ids the pass examined.
func runOnePassOf(t *testing.T, engine *MemQLEngine, db *bun.DB, concept string) int {
	t.Helper()
	examined := 0
	for i := 0; i < 1000; i++ {
		result, err := engine.assignOneBatch(context.Background(), db, []string{concept}, assignmentBatchIds)
		require.NoError(t, err)
		require.Equal(t, concept, result.concept, "the concept was not claimable")
		examined += result.examined
		var open bool
		require.NoError(t, db.QueryRowContext(context.Background(), `SELECT pass_finished_at IS NULL OR pass_finished_at < pass_started_at
			FROM account_assignment_progress WHERE concept = ?`, concept).Scan(&open))
		if !open {
			return examined
		}
	}
	t.Fatal("the pass did not finish")
	return examined
}

// makeDue makes concepts claimable now.
func makeDue(t *testing.T, db *bun.DB, concepts ...string) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), `UPDATE account_assignment_progress SET next_at = clock_timestamp()
		WHERE concept = ANY(?::text[])`, pq.Array(concepts))
	require.NoError(t, err)
}

// A row written without an account inside a transaction that stays open across
// a later pass is invisible to that pass. The pass must not then advance past
// the start of that transaction, or the pass after the commit would begin
// beyond the row and never see it. The slack is set to zero so the test does
// not have to hold the transaction open for longer than the slack.
func TestAccountAssignmentCatchesALateCommit(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet = catalogSheet
	seedPrincipal(t, engine, "late-owner-"+s, auth.RoleOwner)
	saved := assignmentLateCommitSlack
	assignmentLateCommitSlack = 0
	t.Cleanup(func() { assignmentLateCommitSlack = saved })

	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	makeDue(t, db, sheet)
	runOnePassOf(t, engine, db, sheet)

	late := sheet + ":late-" + s
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	var createdAt time.Time
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&createdAt))
	_, err = tx.NewInsert().Model(&memorynodes.MemoryNode{
		ID: late, Concept: sheet, CreatedBy: "assignment-test", CreatedAt: createdAt.UTC(),
		Payload:    json.RawMessage(`{"ownerUserId":"late-owner-` + s + `","title":"late"}`),
		Provenance: json.RawMessage(`{"kind":"direct","name":"late-commit-test"}`),
	}).Exec(ctx)
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)

	makeDue(t, db, sheet)
	runOnePassOf(t, engine, db, sheet)
	require.NoError(t, tx.Commit())

	makeDue(t, db, sheet)
	runOnePassOf(t, engine, db, sheet)
	require.Equal(t, "self", newestPayload(t, db, late)["accountId"], "the row whose transaction committed late was never assigned")
}

// The horizon counts a transaction that has not written yet, because it may
// still insert a row whose createdAt it took before the pass; and it does not
// count the account export's snapshot, which names itself and never writes.
func TestAccountAssignmentHorizonCountsEveryOpenTransactionButTheExport(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet = catalogSheet
	owner := "unwritten-owner-" + s
	seedPrincipal(t, engine, owner, auth.RoleOwner)
	saved := assignmentLateCommitSlack
	assignmentLateCommitSlack = 0
	t.Cleanup(func() { assignmentLateCommitSlack = saved })
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	makeDue(t, db, sheet)
	runOnePassOf(t, engine, db, sheet)

	t.Run("a transaction that has not written yet", func(t *testing.T) {
		late := sheet + ":unwritten-" + s
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback() })
		var createdAt time.Time
		require.NoError(t, tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&createdAt))
		time.Sleep(20 * time.Millisecond)

		makeDue(t, db, sheet)
		runOnePassOf(t, engine, db, sheet)
		_, err = tx.NewInsert().Model(&memorynodes.MemoryNode{
			ID: late, Concept: sheet, CreatedBy: "assignment-test", CreatedAt: createdAt.UTC(),
			Payload:    json.RawMessage(`{"ownerUserId":"` + owner + `","title":"late"}`),
			Provenance: json.RawMessage(`{"kind":"direct","name":"late-commit-test"}`),
		}).Exec(ctx)
		require.NoError(t, err)
		require.NoError(t, tx.Commit())

		makeDue(t, db, sheet)
		runOnePassOf(t, engine, db, sheet)
		require.Equal(t, "self", newestPayload(t, db, late)["accountId"], "a row written after the pass with an earlier createdAt was never assigned")
	})

	t.Run("the export's snapshot is not counted", func(t *testing.T) {
		conn, err := db.Conn(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		_, err = conn.ExecContext(ctx, `SELECT set_config('application_name', ?, false)`, AccountExportApplicationName)
		require.NoError(t, err)
		snapshot, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		t.Cleanup(func() { _ = snapshot.Rollback() })
		var opened time.Time
		require.NoError(t, snapshot.QueryRowContext(ctx, `SELECT now()`).Scan(&opened))
		time.Sleep(20 * time.Millisecond)

		makeDue(t, db, sheet)
		runOnePassOf(t, engine, db, sheet)
		var verified time.Time
		require.NoError(t, db.QueryRowContext(ctx, `SELECT verified_through FROM account_assignment_progress WHERE concept = ?`, sheet).Scan(&verified))
		require.True(t, verified.After(opened), "the export's snapshot held the cursor back: verified %v, snapshot opened %v", verified, opened)
		require.NoError(t, snapshot.Rollback())
	})
}

// A pass whose horizon was held far behind its start logs one WARN naming the
// session holding it, so an operator can find a stalled writer. The age is set
// to zero so the test need not hold a transaction open for ten minutes.
func TestAccountAssignmentWarnsOfAHorizonHeldBack(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	const sheet = catalogSheet
	var logs strings.Builder
	engine.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	savedAge := assignmentHorizonWarnAge
	assignmentHorizonWarnAge = 0
	t.Cleanup(func() { assignmentHorizonWarnAge = savedAge })
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))

	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.ExecContext(ctx, `SELECT set_config('application_name', 'stalled-writer-test', false)`)
	require.NoError(t, err)
	tx, err := conn.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	var pid int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	time.Sleep(20 * time.Millisecond)

	makeDue(t, db, sheet)
	runOnePassOf(t, engine, db, sheet)
	require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), "one WARN per pass:\n%s", logs.String())
	require.Contains(t, logs.String(), "stalled-writer-test")
	require.Contains(t, logs.String(), fmt.Sprintf("pid=%d", pid))
}

// A batch that fails halves its concept's batch size and steps it back, so the
// next call works on another concept; once the cause is gone the concept
// finishes in its smaller batches.
func TestAccountAssignmentFailedBatchShrinksAndStepsAside(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet, bin = catalogSheet, catalogBin
	seedPrincipal(t, engine, "shrink-owner-"+s, auth.RoleOwner)
	row := sheet + ":shrink-" + s
	seedRawRow(t, ctx, db, sheet, row, time.Now().Add(-time.Hour), "assignment-test",
		map[string]any{"ownerUserId": "shrink-owner-" + s, "title": "t"})
	seedRawRow(t, ctx, db, bin, bin+":shrink-"+s, time.Now().Add(-time.Hour), "assignment-test",
		map[string]any{"ownerUserId": "shrink-owner-" + s, "name": "f"})

	resetAssignmentProgress(t, db)
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))

	assignmentWriteFault = func(concept string) error {
		if concept == sheet {
			return fmt.Errorf("a statement timeout, staged")
		}
		return nil
	}
	t.Cleanup(func() { assignmentWriteFault = nil })

	before := time.Now()
	_, err = engine.assignOneBatch(ctx, db, []string{sheet, bin}, assignmentBatchIds)
	require.Error(t, err)
	failed := assignmentProgressOf(t, db, sheet)
	require.Equal(t, assignmentBatchIds/2, failed.batchSize)
	require.True(t, failed.nextAt.After(before.Add(20*time.Second)), "next_at %v was not pushed out", failed.nextAt)

	next, err := engine.assignOneBatch(ctx, db, []string{sheet, bin}, assignmentBatchIds)
	require.NoError(t, err)
	require.Equal(t, bin, next.concept, "the next call should work on another concept")

	assignmentWriteFault = nil
	_, err = db.ExecContext(ctx, `UPDATE account_assignment_progress SET next_at = clock_timestamp() WHERE concept = ?`, sheet)
	require.NoError(t, err)
	for i := 0; i < 1000; i++ {
		size := assignmentProgressOf(t, db, sheet).batchSize
		result, err := engine.assignOneBatch(ctx, db, []string{sheet}, assignmentBatchIds)
		require.NoError(t, err)
		require.Equal(t, sheet, result.concept)
		require.LessOrEqual(t, result.examined, size, "a batch was larger than the concept's batch size")
		var open bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT pass_finished_at IS NULL OR pass_finished_at < pass_started_at
			FROM account_assignment_progress WHERE concept = ?`, sheet).Scan(&open))
		if !open {
			break
		}
	}
	require.Equal(t, "self", newestPayload(t, db, row)["accountId"])
	require.Greater(t, assignmentProgressOf(t, db, sheet).batchSize, assignmentBatchIds/2, "a batch that succeeds grows the size back")
}
