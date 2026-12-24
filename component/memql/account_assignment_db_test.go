package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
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

type assignmentFixture struct {
	suffix                 string
	acme, beta             string
	alice, bob, olga, nora string
	item, entry, part      string
	bin, bookmark          string
	sheetAlice, sheetBob   string
	sheetOlga, sheetNora   string
	preset, board          string
	itemForeignTag         string
	itemOperatorTag        string
	itemOldAt              time.Time
}

func (f assignmentFixture) ids() []string {
	return []string{f.item, f.entry, f.part, f.bin, f.bookmark, f.sheetAlice, f.sheetBob, f.sheetOlga, f.sheetNora,
		f.preset, f.board, f.itemForeignTag, f.itemOperatorTag}
}

// assertAssigned holds every fixture row to its exact end state.
func (f assignmentFixture) assertAssigned(t *testing.T, db *bun.DB) {
	t.Helper()
	want := map[string]string{
		f.item: f.acme, f.entry: f.acme, f.part: f.acme, // the owner's, then each parent's
		f.bin: f.acme, f.bookmark: f.acme, // the owner's account is among the tags
		f.sheetAlice: f.acme, f.sheetBob: f.beta, // one account; the oldest of two
		f.sheetOlga: "self", f.sheetNora: "self", // an operator; a person in no group
		f.preset: "", f.board: "", // shared and nobody's; stated and not ours
		// a tag its owner does not belong to files nothing there, so the owner
		// rule decides; an operator's tag is taken
		f.itemForeignTag: f.acme, f.itemOperatorTag: f.beta,
	}
	for id, account := range want {
		got := newestPayload(t, db, id)
		if account == "" {
			_, has := got["accountId"]
			require.False(t, has, "%s should carry no account, has %v", id, got["accountId"])
			continue
		}
		require.Equal(t, account, got["accountId"], "the account of %s", id)
	}

	var kinds []string
	rows, err := db.QueryContext(context.Background(), `SELECT row_id || ' ' || kind FROM account_assignment_conflict
		WHERE row_id LIKE ? AND resolved_at IS NULL ORDER BY 1`, "%"+f.suffix)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var k string
		require.NoError(t, rows.Scan(&k))
		kinds = append(kinds, k)
	}
	require.Empty(t, kinds, "the rules decide every fixture row, so none is a conflict")
}

// assignmentRolesLoaded installs the seeded role catalog for the rest of the
// test, unless the test installed one of its own: the job judges nothing on a
// node without the catalog (runAccountAssignmentBatch), and every node has it
// once its role rows are read. Installed only where a test calls the job, so
// the writes that seed a fixture are judged as they were.
func assignmentRolesLoaded(t *testing.T) {
	t.Helper()
	if auth.InstalledCapabilityCatalog() != nil {
		return
	}
	installSeededCatalog(t)
}

// callTheJob calls the job once, with the time that the runner gives a call. On a
// busy machine a call can run out of that time, or the database can end it
// because it and another transaction wait for each other. The batch it was at is
// rolled back then, and the job comes back to it by itself when its concept is due
// again (account_assignment.go, One call). callTheJob waits for that, three times
// at most. Any other error is a failure.
//
// atEachTry is for a test that measures the call: it starts the measure again, so
// that a call that was put off is not in it.
func callTheJob(t *testing.T, engine *MemQLEngine, atEachTry ...func()) {
	t.Helper()
	const deadlock = "40P01"
	for try := 0; ; try++ {
		for _, startAgain := range atEachTry {
			startAgain()
		}
		ctx, cancel := context.WithTimeout(context.Background(), accountOwnershipDeadline)
		err := engine.runAccountAssignmentBatch(ctx)
		cancel()
		putOff := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || sqlState(err) == deadlock
		if !putOff || try == 3 {
			require.NoError(t, err)
			return
		}
		t.Logf("the job comes back to a batch it put off: %v", err)
		time.Sleep(assignmentFailureDelay)
	}
}

// runAssignmentUntilSettled calls the job as the runner does until every
// engine-managed concept has finished a pass that began after since.
func runAssignmentUntilSettled(t *testing.T, engine *MemQLEngine, db *bun.DB, since time.Time) {
	t.Helper()
	assignmentRolesLoaded(t)
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	for i := 0; i < 2000; i++ {
		callTheJob(t, engine)
		var open int
		require.NoError(t, db.QueryRowContext(context.Background(), `SELECT count(*) FROM unnest(?::text[]) c(concept)
			LEFT JOIN account_assignment_progress p USING (concept)
			WHERE p.pass_finished_at IS NULL OR p.pass_finished_at < ? OR p.pass_finished_at < p.pass_started_at`,
			pq.Array(order), since).Scan(&open))
		if open == 0 {
			return
		}
	}
	var open []string
	rows, err := db.QueryContext(context.Background(), `SELECT c.concept || ' started=' || COALESCE(p.pass_started_at::text, '-') ||
		' finished=' || COALESCE(p.pass_finished_at::text, '-') || ' next=' || COALESCE(p.next_at::text, '-')
		FROM unnest(?::text[]) c(concept) LEFT JOIN account_assignment_progress p USING (concept)
		WHERE p.pass_finished_at IS NULL OR p.pass_finished_at < ? OR p.pass_finished_at < p.pass_started_at`, pq.Array(order), since)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line))
		open = append(open, line)
	}
	t.Fatalf("the assignment did not settle; still open:\n  %s", strings.Join(open, "\n  "))
}

// forceFullPasses makes every concept due for a full pass now.
func forceFullPasses(t *testing.T, db *bun.DB) time.Time {
	t.Helper()
	var now time.Time
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT clock_timestamp()`).Scan(&now))
	_, err := db.ExecContext(context.Background(), `UPDATE account_assignment_progress SET next_at = ?, full_pass_at = NULL`, now)
	require.NoError(t, err)
	return now
}

func snapshotPayloads(t *testing.T, db *bun.DB, ids []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	rows, err := db.QueryContext(context.Background(), `SELECT id || '@' || "createdAt"::text, payload::text FROM "MemoryNodes"
		WHERE id = ANY(?::text[])`, pq.Array(ids))
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var k, v string
		require.NoError(t, rows.Scan(&k, &v))
		out[k] = v
	}
	return out
}

// ageLastFullPass makes a concept due now with its last full pass two days old,
// which is what a day passing looks like to the scheduler.
func ageLastFullPass(t *testing.T, db *bun.DB, concept string) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), `UPDATE account_assignment_progress
		SET full_pass_at = full_pass_at - interval '2 days', next_at = clock_timestamp() WHERE concept = ?`, concept)
	require.NoError(t, err)
}

// seedWaitingEntry writes, after the job has settled, an item the job has not
// reached and an entry that follows it, both an hour old: behind every later
// pass of their concepts, as a row those passes missed would be. A requested
// full pass of the entries then finds its item unassigned but able to get an
// account (its owner's), so the entry is left WAITING.
func seedWaitingEntry(t *testing.T, engine *MemQLEngine, db *bun.DB, owner, name string) (itemID, entryID string) {
	t.Helper()
	ctx := context.Background()
	itemID, entryID = catalogItem+":"+name+"-item", catalogEntry+":"+name+"-entry"
	seedRawRow(t, ctx, db, catalogItem, itemID, time.Now().Add(-time.Hour), "assignment-test",
		map[string]any{"ownerUserId": owner, "title": "g"})
	seedRawRow(t, ctx, db, catalogEntry, entryID, time.Now().Add(-time.Hour), "assignment-test",
		map[string]any{"ownerUserId": owner, "itemId": itemID})
	require.NoError(t, RequestAccountFullPass(ctx, db, []string{catalogEntry}))
	runOnePassOf(t, engine, db, catalogEntry)
	require.Positive(t, assignmentProgressOf(t, db, catalogEntry).waiting)
	_, has := newestPayload(t, db, entryID)["accountId"]
	require.False(t, has, "the entry of an unassigned item was assigned")
	return itemID, entryID
}

// sharedCountOf reads the rows the concept's last pass left without an account
// on purpose.
func sharedCountOf(t *testing.T, db *bun.DB, concept string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT shared FROM account_assignment_progress WHERE concept = ?`,
		concept).Scan(&n))
	return n
}

// openLateWrite begins a transaction that inserts one sheet without an account
// and stays open, as a stalled write would.
func openLateWrite(t *testing.T, db *bun.DB, id, owner string) bun.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	var createdAt time.Time
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&createdAt))
	_, err = tx.NewInsert().Model(&memorynodes.MemoryNode{
		ID: id, Concept: catalogSheet, CreatedBy: "assignment-test", CreatedAt: createdAt.UTC(),
		Payload:    json.RawMessage(`{"ownerUserId":"` + owner + `","title":"late"}`),
		Provenance: json.RawMessage(`{"kind":"direct","name":"late-commit-test"}`),
	}).Exec(ctx)
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)
	return tx
}

// listsOf is every version's accountIds of one row, oldest first.
func listsOf(t *testing.T, db *bun.DB, id string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT COALESCE(payload->'accountIds', 'null'::jsonb)::text FROM "MemoryNodes"
		WHERE id = ? ORDER BY "createdAt"`, id)
	require.NoError(t, err)
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		require.NoError(t, rows.Scan(&v))
		out = append(out, v)
	}
	return out
}

// slowRequestedPasses gives each listed kind a requested full pass of batch
// size 1, each batch slowed down, and counts its batches.
func slowRequestedPasses(t *testing.T, db *bun.DB, kinds ...string) map[string]int {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, RequestAccountFullPass(ctx, db, kinds))
	_, err := db.ExecContext(ctx, `UPDATE account_assignment_progress SET batch_size = 1 WHERE concept = ANY(?::text[])`, pq.Array(kinds))
	require.NoError(t, err)
	slow := map[string]bool{}
	for _, k := range kinds {
		slow[k] = true
	}
	counts := map[string]int{}
	var mu sync.Mutex
	assignmentWriteFault = func(concept string) error {
		if slow[concept] {
			mu.Lock()
			counts[concept]++
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
		}
		return nil
	}
	t.Cleanup(func() { assignmentWriteFault = nil })
	return counts
}

// onlyDue makes every kind but the given ones not due, until the test ends.
func onlyDue(t *testing.T, db *bun.DB, kinds ...string) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), `UPDATE account_assignment_progress
		SET next_at = CASE WHEN concept = ANY(?::text[]) THEN clock_timestamp() ELSE clock_timestamp() + interval '1 hour' END`,
		pq.Array(kinds))
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `UPDATE account_assignment_progress SET next_at = clock_timestamp()`)
	})
}

// seedRowsInBulk writes n rows of the concept, an hour old and already in an
// account, in one statement, and deletes them when the test ends. Enough of
// them keep a slowed requested pass open for a whole call: its batch size grows
// after each batch (by a quarter, from 1), so twenty batches read about 650
// rows.
func seedRowsInBulk(t *testing.T, db *bun.DB, concept, prefix string, n int) {
	t.Helper()
	ctx := context.Background()
	like := concept + ":" + prefix + "-"
	_, err := db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, concept, "createdAt", "createdBy", type, schema, payload, provenance)
		SELECT ? || i, ?, clock_timestamp() - interval '1 hour', 'assignment-test', 'object', '{}'::jsonb,
		       '{"title":"t","accountId":"self"}'::jsonb, '{"kind":"direct","name":"assignment-test"}'::jsonb
		  FROM generate_series(1, ?) AS i`, like, concept, n)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept = ? AND id LIKE ? || '%'`, concept, like)
	})
}

// closePassesAround finishes any pass of the kinds left open, now and again
// when the test ends (after its other cleanups, being registered first), so a
// test measuring a requested pass starts it fresh and leaves none open behind.
func closePassesAround(t *testing.T, engine *MemQLEngine, db *bun.DB, kinds ...string) {
	t.Helper()
	closeAll := func() {
		for _, k := range kinds {
			makeDue(t, db, k)
			runOnePassOf(t, engine, db, k)
		}
	}
	t.Cleanup(closeAll)
	closeAll()
}

// requirePassOpen fails unless the concept's current pass is still open: a
// pass that finished inside the call it measures says nothing about how the
// call shares its time.
func requirePassOpen(t *testing.T, db *bun.DB, concept string) {
	t.Helper()
	var open bool
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT pass_finished_at IS NULL OR pass_finished_at < pass_started_at
		FROM account_assignment_progress WHERE concept = ?`, concept).Scan(&open))
	require.True(t, open, "fixture: the requested pass of %s finished inside the call", concept)
}

func newAssignmentFixture(t *testing.T, engine *MemQLEngine, db *bun.DB, name string) assignmentFixture {
	t.Helper()
	ctx := context.Background()
	s := uniqueSuffix(name)
	f := assignmentFixture{suffix: s, acme: "acme-" + s, beta: "beta-" + s,
		alice: "alice-" + s, bob: "bob-" + s, olga: "olga-" + s, nora: "nora-" + s}

	// The people. alice is in acme; bob joined beta before acme; olga is a
	// cluster operator; nora is in no group.
	seedGroup(t, engine, "g-"+f.acme, f.acme, "account", f.acme)
	seedGroup(t, engine, "g-"+f.beta, f.beta, "account", f.beta)
	for _, p := range []struct {
		id   string
		role auth.Role
	}{{f.alice, auth.RoleWriter}, {f.bob, auth.RoleWriter}, {f.olga, auth.RoleOwner}, {f.nora, auth.RoleWriter}} {
		seedPrincipal(t, engine, p.id, p.role)
	}
	seedMembership(t, engine, "g-"+f.acme, f.alice, "active")
	seedMembership(t, engine, "g-"+f.beta, f.bob, "active")
	betweenMembershipWrites()
	seedMembership(t, engine, "g-"+f.acme, f.bob, "active")

	now := time.Now().UTC().Truncate(time.Microsecond)
	at := func(back time.Duration) time.Time { return now.Add(-back) }
	raw := func(concept, id string, when time.Time, payload map[string]any) string {
		full := concept + ":" + id
		seedRawRow(t, ctx, db, concept, full, when, "assignment-test", payload)
		return full
	}

	// A chain: an item with an older version, an entry under it and a part
	// under the entry.
	f.itemOldAt = at(3 * time.Hour)
	f.item = raw(catalogItem, "item-"+s, f.itemOldAt, map[string]any{"ownerUserId": f.alice, "title": "old"})
	raw(catalogItem, "item-"+s, at(2*time.Hour), map[string]any{"ownerUserId": f.alice, "title": "new", "accountId": ""})
	f.entry = raw(catalogEntry, "entry-"+s, at(time.Hour), map[string]any{"ownerUserId": f.alice, "itemId": "item-" + s})
	f.part = raw(catalogPart, "part-"+s, at(time.Hour), map[string]any{"ownerUserId": f.alice, "entryId": f.entry})

	// A person's own row, and a bookmark of it tagged for two accounts.
	f.bin = raw(catalogBin, "bin-"+s, at(time.Hour), map[string]any{"ownerUserId": f.alice, "name": "contract.pdf"})
	f.bookmark = raw(catalogBookmark, "bookmark-"+s, at(time.Hour), map[string]any{
		"ownerUserId": f.alice, "sourceRef": f.bin, "accountIds": []any{f.beta, f.acme},
	})

	// Tags are held to the accounts their owner may place a row in. alice is in
	// acme only, so her item tagged for beta alone is not filed under beta; olga
	// is a cluster operator, so her item tagged for beta is.
	f.itemForeignTag = raw(catalogItem, "item-foreign-"+s, at(time.Hour), map[string]any{
		"ownerUserId": f.alice, "title": "tagged elsewhere", "accountIds": []any{f.beta},
	})
	f.itemOperatorTag = raw(catalogItem, "item-operator-"+s, at(time.Hour), map[string]any{
		"ownerUserId": f.olga, "title": "tagged for a client", "accountIds": []any{f.beta},
	})

	// The two accounts exist, as every account an id was written for does.
	for _, account := range []string{f.acme, f.beta} {
		raw(conceptAccountsAccount, account, at(4*time.Hour), map[string]any{"name": account, "status": "active"})
	}

	// Sheets owned by each kind of person.
	f.sheetAlice = raw(catalogSheet, "sheet-alice-"+s, at(time.Hour), map[string]any{"ownerUserId": f.alice, "title": "a"})
	f.sheetBob = raw(catalogSheet, "sheet-bob-"+s, at(time.Hour), map[string]any{"ownerUserId": f.bob, "title": "b"})
	f.sheetOlga = raw(catalogSheet, "sheet-olga-"+s, at(time.Hour), map[string]any{"ownerUserId": f.olga, "title": "o"})
	f.sheetNora = raw(catalogSheet, "sheet-nora-"+s, at(time.Hour), map[string]any{"ownerUserId": f.nora, "title": "n"})

	// A seeded-style shared row, and a stated kind's row, neither with an
	// account.
	f.preset = raw(catalogPreset, "preset-"+s, at(time.Hour), map[string]any{"ownerUserId": "", "slug": "preset-" + s})
	f.board = raw(catalogBoard, "board-"+s, at(time.Hour), map[string]any{"title": "Launch"})
	return f
}

func TestAccountAssignmentAssignsRowsWithNoAccount(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	bus := events.NewBus()
	engine.SetEventBus(bus)
	t.Cleanup(bus.Close)

	f := newAssignmentFixture(t, engine, db, t.Name())
	itemOld := snapshotPayloads(t, db, []string{f.item})

	// Nothing the job does is news: no graph event for any row.
	var published atomic.Int64
	var seen atomic.Value
	t.Cleanup(bus.Subscribe("graph.node.#", func(ev events.Event) {
		published.Add(1)
		seen.Store(ev.Topic)
	}))

	resetAssignmentProgress(t, db)
	start := forceFullPasses(t, db).Add(-time.Hour)
	runAssignmentUntilSettled(t, engine, db, start)
	f.assertAssigned(t, db)
	time.Sleep(100 * time.Millisecond) // the bus delivers on goroutines
	require.Zero(t, published.Load(), "the job published %v", seen.Load())

	t.Run("only the newest version changed", func(t *testing.T) {
		after := snapshotPayloads(t, db, []string{f.item})
		require.Len(t, after, 2)
		for key, payload := range itemOld {
			if strings.HasPrefix(key, f.item+"@") && !strings.Contains(payload, `"new"`) {
				require.Equal(t, payload, after[key], "the older version of the item was rewritten")
				require.NotContains(t, after[key], "accountId")
			}
		}
	})

	t.Run("a second run to completion changes nothing", func(t *testing.T) {
		before := snapshotPayloads(t, db, f.ids())
		since := forceFullPasses(t, db)
		runAssignmentUntilSettled(t, engine, db, since)
		require.Equal(t, before, snapshotPayloads(t, db, f.ids()))
		f.assertAssigned(t, db)
	})
}

func TestAccountAssignmentResumesAfterAnInterruptedRun(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	f := newAssignmentFixture(t, engine, db, t.Name())
	resetAssignmentProgress(t, db)
	start := forceFullPasses(t, db).Add(-time.Hour)

	// One batch of one row, then a call whose deadline has already passed:
	// the second loses only its own transaction.
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(context.Background(), db, order))
	_, err = engine.assignOneBatch(context.Background(), db, order, 1)
	require.NoError(t, err)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	_ = engine.runAccountAssignmentBatch(gone)

	runAssignmentUntilSettled(t, engine, db, start)
	f.assertAssigned(t, db)
}

// A concept is walked in full again only while its last full pass left rows
// waiting on a parent that can still get an account, a day after that pass;
// one with nothing waiting is never re-walked, and its later passes look only
// at what was written since. A row following a parent that will never get an
// account from the job is left alone, not waiting.
func TestAccountAssignmentRewalksOnlyWhileRowsWait(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet, dispatch, entry = catalogSheet, catalogDispatch, catalogEntry
	owner := "rewalk-owner-" + s
	seedPrincipal(t, engine, owner, auth.RoleOwner)
	seedRawRow(t, ctx, db, sheet, sheet+":rewalk-"+s, time.Now().Add(-time.Hour), "assignment-test",
		map[string]any{"ownerUserId": owner, "title": "t"})
	// A group, of a stated concept, with no account, and a dispatch that
	// follows it.
	group := conceptIdentityGroup + ":rewalk-group-" + s
	seedRawRow(t, ctx, db, conceptIdentityGroup, group, time.Now().Add(-time.Hour), "assignment-test",
		map[string]any{"name": "rewalk", "ownerUserId": "", "kind": "custom", "status": "active"})
	child := dispatch + ":rewalk-dispatch-" + s
	seedRawRow(t, ctx, db, dispatch, child, time.Now().Add(-time.Hour), "assignment-test",
		map[string]any{"groupId": "rewalk-group-" + s})

	resetAssignmentProgress(t, db)
	runAssignmentUntilSettled(t, engine, db, forceFullPasses(t, db).Add(-time.Hour))
	require.Equal(t, "self", newestPayload(t, db, sheet+":rewalk-"+s)["accountId"])
	_, has := newestPayload(t, db, child)["accountId"]
	require.False(t, has, "the child of a parent that states no account was assigned")

	t.Run("a row following a parent that cannot get an account is left alone", func(t *testing.T) {
		require.Zero(t, assignmentProgressOf(t, db, dispatch).waiting, "a row the job leaves alone counted as waiting")
		require.Positive(t, sharedCountOf(t, db, dispatch), "the row left alone is counted with the rows kept without an account")
		ageLastFullPass(t, db, dispatch)
		runOnePassOf(t, engine, db, dispatch)
		require.False(t, assignmentProgressOf(t, db, dispatch).passFull, "a row left alone brought a full pass")
	})

	t.Run("nothing waiting: a day later the pass is incremental", func(t *testing.T) {
		require.Zero(t, assignmentProgressOf(t, db, sheet).waiting)
		ageLastFullPass(t, db, sheet)
		// "Nothing written since": the verified point is moved past the slack,
		// so a sheet another test of the package wrote a moment ago is not
		// counted as this pass's work.
		_, err := db.ExecContext(ctx, `UPDATE account_assignment_progress
			SET verified_through = clock_timestamp() + interval '2 minutes' WHERE concept = ?`, sheet)
		require.NoError(t, err)
		examined := runOnePassOf(t, engine, db, sheet)
		require.False(t, assignmentProgressOf(t, db, sheet).passFull, "a concept with nothing waiting was walked in full")
		require.Zero(t, examined, "nothing was written since, so nothing is examined")
	})

	t.Run("a row waiting: a day later the pass is full and assigns it", func(t *testing.T) {
		itemID, entryID := seedWaitingEntry(t, engine, db, owner, "rewalk-"+s)
		// An owner places the item in between, a write the entry never sees.
		_, err := db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', '"rewalk-acct"')
			WHERE id = ?`, itemID)
		require.NoError(t, err)

		// Before the day is up the later pass does not reach the entry.
		makeDue(t, db, entry)
		runOnePassOf(t, engine, db, entry)
		require.False(t, assignmentProgressOf(t, db, entry).passFull)
		_, has := newestPayload(t, db, entryID)["accountId"]
		require.False(t, has)

		ageLastFullPass(t, db, entry)
		runOnePassOf(t, engine, db, entry)
		require.True(t, assignmentProgressOf(t, db, entry).passFull, "rows were waiting, so the pass should be full")
		require.Equal(t, "rewalk-acct", newestPayload(t, db, entryID)["accountId"])
	})
}

// A pass of several batches: the write is open while the first batch reads
// past its row, and commits before the last batch begins. The horizon the
// first batch read is kept on the progress row, so the pass still does not
// advance past the write's start, and the next pass reads the row. Batch size
// 1, slack 0.
func TestAccountAssignmentHorizonHoldsAcrossBatches(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet = catalogSheet
	owner := "horizon-owner-" + s
	seedPrincipal(t, engine, owner, auth.RoleOwner)
	saved := assignmentLateCommitSlack
	assignmentLateCommitSlack = 0
	t.Cleanup(func() { assignmentLateCommitSlack = saved })
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	smallBatches := func() {
		_, err := db.ExecContext(ctx, `UPDATE account_assignment_progress SET batch_size = 1, next_at = clock_timestamp()
			WHERE concept = ?`, sheet)
		require.NoError(t, err)
	}

	t.Run("a later pass", func(t *testing.T) {
		makeDue(t, db, sheet)
		runOnePassOf(t, engine, db, sheet)

		late := sheet + ":late-later-" + s
		tx := openLateWrite(t, db, late, owner)
		// Two committed rows after it, so the pass takes more than one batch.
		for i := 0; i < 2; i++ {
			var now time.Time
			require.NoError(t, db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now))
			seedRawRow(t, ctx, db, sheet, fmt.Sprintf("%s:after-%d-%s", sheet, i, s), now, "assignment-test",
				map[string]any{"ownerUserId": owner, "title": "after"})
		}
		smallBatches()
		first, err := engine.assignOneBatch(ctx, db, []string{sheet}, assignmentBatchIds)
		require.NoError(t, err)
		require.Equal(t, 1, first.examined)
		require.False(t, assignmentProgressOf(t, db, sheet).passFull)
		require.NoError(t, tx.Commit())
		runOnePassOf(t, engine, db, sheet)

		makeDue(t, db, sheet)
		runOnePassOf(t, engine, db, sheet)
		require.Equal(t, "self", newestPayload(t, db, late)["accountId"], "the row committed between batches was never assigned")
	})

	t.Run("a full pass", func(t *testing.T) {
		// The id sorts before every id the tree writes, so the first batch
		// of the full pass, which reads the lowest committed id, passes it
		// while it is still uncommitted. It is deleted afterwards, or the next
		// run's row would sort after this one; the cursor check below says so
		// should the order ever not hold.
		late := "!late-full-" + s
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, late)
		})
		tx := openLateWrite(t, db, late, owner)
		require.NoError(t, RequestAccountFullPass(ctx, db, []string{sheet}))
		smallBatches()
		first, err := engine.assignOneBatch(ctx, db, []string{sheet}, assignmentBatchIds)
		require.NoError(t, err)
		require.Equal(t, 1, first.examined)
		require.True(t, assignmentProgressOf(t, db, sheet).passFull)
		var passed bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT cursor_id > ? FROM account_assignment_progress WHERE concept = ?`,
			late, sheet).Scan(&passed))
		require.True(t, passed, "the first batch did not read past the open write's row")
		require.NoError(t, tx.Commit())
		runOnePassOf(t, engine, db, sheet)

		makeDue(t, db, sheet)
		runOnePassOf(t, engine, db, sheet)
		require.Equal(t, "self", newestPayload(t, db, late)["accountId"], "the row committed between batches of a full pass was never assigned")
	})
}

// The job leaves a stored list empty or exactly the row's own account, on the
// newest version and on every older one, so no version carries another
// account's id through the list.
func TestAccountAssignmentTrimsAccountLists(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const item = catalogItem
	a, b, c := "la-"+s, "lb-"+s, "lc-"+s
	older, newer := time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	version := func(id string, at time.Time, payload map[string]any) {
		seedRawRow(t, ctx, db, item, id, at, "assignment-test", payload)
	}
	// In a, and its list names a among others: a stays, the others go.
	kept := item + ":kept-" + s
	version(kept, older, map[string]any{"title": "k", "accountIds": []string{a, c}})
	version(kept, newer, map[string]any{"title": "k", "accountId": a, "accountIds": []string{b, a}})
	// In a, and its list names only others: the list empties.
	elsewhere := item + ":elsewhere-" + s
	version(elsewhere, older, map[string]any{"title": "e", "accountIds": []string{b, c}})
	version(elsewhere, newer, map[string]any{"title": "e", "accountId": a, "accountIds": []string{b}})
	// No account yet: the job assigns it from its list, and trims to it.
	assigned := item + ":assigned-" + s
	version(assigned, older, map[string]any{"title": "a", "accountIds": []string{b, c}})
	version(assigned, newer, map[string]any{"title": "a", "accountIds": []string{b}})
	// Already as the rule leaves it: nothing is rewritten.
	settled := item + ":settled-" + s
	version(settled, newer, map[string]any{"title": "s", "accountId": a, "accountIds": []string{a}})
	settledBefore := snapshotPayloads(t, db, []string{settled})

	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	require.NoError(t, RequestAccountFullPass(ctx, db, []string{item}))
	runOnePassOf(t, engine, db, item)

	require.Equal(t, a, newestPayload(t, db, kept)["accountId"])
	require.Equal(t, []string{`["` + a + `"]`, `["` + a + `"]`}, listsOf(t, db, kept))
	require.Equal(t, []string{`[]`, `[]`}, listsOf(t, db, elsewhere))
	require.Equal(t, b, newestPayload(t, db, assigned)["accountId"])
	require.Equal(t, []string{`["` + b + `"]`, `["` + b + `"]`}, listsOf(t, db, assigned))
	require.Equal(t, settledBefore, snapshotPayloads(t, db, []string{settled}))
}

// Older versions' lists are trimmed by a full pass only, once per row, and a
// batch that only trims lists counts as a change, so the kind's cached reads
// are invalidated: the list decides who may read the row.
func TestAccountAssignmentTrimsOlderListsOnFullPassesOnly(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const item = catalogItem
	a, b := "ta-"+s, "tb-"+s
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	require.NoError(t, RequestAccountFullPass(ctx, db, []string{item}))
	runOnePassOf(t, engine, db, item) // every other item settled first

	row := item + ":trim-" + s
	seedRawRow(t, ctx, db, item, row, time.Now().Add(-2*time.Hour), "assignment-test",
		map[string]any{"title": "old", "accountIds": []string{b, a}})
	seedRawRow(t, ctx, db, item, row, time.Now(), "assignment-test",
		map[string]any{"title": "new", "accountId": a, "accountIds": []string{a}})

	makeDue(t, db, item)
	runOnePassOf(t, engine, db, item)
	require.False(t, assignmentProgressOf(t, db, item).passFull)
	require.Equal(t, []string{`["` + b + `", "` + a + `"]`, `["` + a + `"]`}, listsOf(t, db, row),
		"an incremental pass trimmed an older version")

	require.NoError(t, RequestAccountFullPass(ctx, db, []string{item}))
	changed := false
	for i := 0; i < 1000; i++ {
		result, err := engine.assignOneBatch(ctx, db, []string{item}, assignmentBatchIds)
		require.NoError(t, err)
		changed = changed || result.changed
		var open bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT pass_finished_at IS NULL OR pass_finished_at < pass_started_at
			FROM account_assignment_progress WHERE concept = ?`, item).Scan(&open))
		if !open {
			break
		}
	}
	require.Equal(t, []string{`["` + a + `"]`, `["` + a + `"]`}, listsOf(t, db, row))
	require.True(t, changed, "a batch that only trimmed lists did not count as a change, so no cached read was invalidated")
}

// A requested full pass runs its batches back to back within one call's time
// budget, instead of one batch a tick: 2,000 rows in batches from 100 finish
// in one call when the budget allows.
func TestAccountAssignmentRequestedPassRunsBackToBack(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet = catalogSheet
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	seedRowsInBulk(t, db, sheet, "bulk-"+s, 2000)
	// Only the sheets are due, with a pass asked for and batches of 100.
	_, err = db.ExecContext(ctx, `UPDATE account_assignment_progress SET next_at = clock_timestamp() + interval '1 hour' WHERE concept <> ?`, sheet)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `UPDATE account_assignment_progress SET next_at = clock_timestamp()`)
	})
	require.NoError(t, RequestAccountFullPass(ctx, db, []string{sheet}))
	_, err = db.ExecContext(ctx, `UPDATE account_assignment_progress SET batch_size = 100 WHERE concept = ?`, sheet)
	require.NoError(t, err)

	assignmentRolesLoaded(t)
	callTheJob(t, engine)
	var open bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT pass_finished_at IS NULL OR pass_finished_at < pass_started_at
		FROM account_assignment_progress WHERE concept = ?`, sheet).Scan(&open))
	require.False(t, open, "a requested pass of 2,000 rows did not finish in one call")
}

// A kind in a long requested pass may use at most half of a call while
// another kind is due: a kind after it in the order, due for an incremental
// pass, still gets its batch in the same call.
func TestAccountAssignmentRequestedPassLeavesHalfTheCallToOthers(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet = catalogSheet
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	seedRowsInBulk(t, db, sheet, "half-"+s, 2000)
	second := ""
	for i, name := range order {
		if name == sheet && i+1 < len(order) {
			second = order[i+1]
		}
	}
	require.NotEmpty(t, second, "fixture: a kind after the sheets in the order")
	// The second kind has finished a pass and is due for an incremental one.
	makeDue(t, db, second)
	runOnePassOf(t, engine, db, second)
	var finishedBefore time.Time
	require.NoError(t, db.QueryRowContext(ctx, `SELECT pass_finished_at FROM account_assignment_progress WHERE concept = ?`, second).Scan(&finishedBefore))

	// Only these two are due; the sheets' requested pass is slow, a batch at
	// a time, so it could take the whole call.
	_, err = db.ExecContext(ctx, `UPDATE account_assignment_progress SET next_at = clock_timestamp() + interval '1 hour' WHERE concept <> ALL(?::text[])`,
		pq.Array([]string{sheet, second}))
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `UPDATE account_assignment_progress SET next_at = clock_timestamp()`)
	})
	makeDue(t, db, second)
	require.NoError(t, RequestAccountFullPass(ctx, db, []string{sheet}))
	_, err = db.ExecContext(ctx, `UPDATE account_assignment_progress SET batch_size = 1 WHERE concept = ?`, sheet)
	require.NoError(t, err)
	assignmentWriteFault = func(concept string) error {
		if concept == sheet {
			time.Sleep(150 * time.Millisecond)
		}
		return nil
	}
	t.Cleanup(func() { assignmentWriteFault = nil })

	assignmentRolesLoaded(t)
	callTheJob(t, engine)
	var finishedAfter time.Time
	require.NoError(t, db.QueryRowContext(ctx, `SELECT pass_finished_at FROM account_assignment_progress WHERE concept = ?`, second).Scan(&finishedAfter))
	require.True(t, finishedAfter.After(finishedBefore), "the sheets' requested pass took the whole call; %s got no batch", second)
	var open bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT pass_finished_at IS NULL OR pass_finished_at < pass_started_at
		FROM account_assignment_progress WHERE concept = ?`, sheet).Scan(&open))
	require.True(t, open, "fixture: the sheets' pass was meant to outlast the call")
}

// Several kinds in requested passes share at most half of a call between them
// while another kind is due, in turns of one batch each; the kind due for an
// incremental pass still gets its batch.
func TestAccountAssignmentRequestedPassesTakeTurnsAndLeaveHalfTheCall(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet, item = catalogSheet, catalogItem
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	closePassesAround(t, engine, db, sheet, item)
	seedRowsInBulk(t, db, sheet, "turns-"+s, 2000)
	seedRowsInBulk(t, db, item, "turns-"+s, 2000)
	third := ""
	for i, name := range order {
		if (name == sheet || name == item) && i+1 < len(order) && order[i+1] != sheet && order[i+1] != item {
			third = order[i+1]
		}
	}
	require.NotEmpty(t, third)
	makeDue(t, db, third)
	runOnePassOf(t, engine, db, third)
	var finishedBefore time.Time
	require.NoError(t, db.QueryRowContext(ctx, `SELECT pass_finished_at FROM account_assignment_progress WHERE concept = ?`, third).Scan(&finishedBefore))

	onlyDue(t, db, sheet, item, third)
	counts := slowRequestedPasses(t, db, sheet, item)
	assignmentRolesLoaded(t)
	callTheJob(t, engine, func() { clear(counts) })

	var finishedAfter time.Time
	require.NoError(t, db.QueryRowContext(ctx, `SELECT pass_finished_at FROM account_assignment_progress WHERE concept = ?`, third).Scan(&finishedAfter))
	require.True(t, finishedAfter.After(finishedBefore), "%s, due for an incremental pass, got no batch", third)
	require.Positive(t, counts[sheet])
	require.Positive(t, counts[item])
	diff := counts[sheet] - counts[item]
	require.True(t, diff <= 1 && diff >= -1, "the requested kinds did not take turns: %v", counts)
	requirePassOpen(t, db, sheet)
	requirePassOpen(t, db, item)
}

// One requested kind and nothing else due: it takes the whole call.
func TestAccountAssignmentALoneRequestedPassUsesTheWholeCall(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet = catalogSheet
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	closePassesAround(t, engine, db, sheet)
	seedRowsInBulk(t, db, sheet, "alone-"+s, 2000)
	onlyDue(t, db, sheet)
	counts := slowRequestedPasses(t, db, sheet)
	var lastBatch time.Time
	slowed := assignmentWriteFault
	assignmentWriteFault = func(concept string) error {
		lastBatch = time.Now()
		return slowed(concept)
	}
	assignmentRolesLoaded(t)
	var called time.Time
	callTheJob(t, engine, func() { called = time.Now() })
	// Judged by when the last batch begins, not by how many there were: that
	// number depends on how fast the database answers. A pass that uses the
	// whole call begins batches until its 2 s are up, one that stopped halfway
	// would begin none in the second half.
	began := lastBatch.Sub(called)
	require.GreaterOrEqual(t, began, assignmentCallBudget*3/4,
		"a requested pass with nothing else due stopped short of the call: the last of its %d batches began %s into it", counts[sheet], began)
	requirePassOpen(t, db, sheet)
}

// A full pass asked for is the next pass of that concept, whatever its last
// full pass's age; a concept nobody asked about keeps its schedule; and a
// requested pass waits for no other kind's.
func TestAccountAssignmentFullPassOnRequest(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const sheet, entry = catalogSheet, catalogEntry
	owner := "request-owner-" + s
	seedPrincipal(t, engine, owner, auth.RoleOwner)

	resetAssignmentProgress(t, db)
	runAssignmentUntilSettled(t, engine, db, forceFullPasses(t, db).Add(-time.Hour))
	itemID, entryID := seedWaitingEntry(t, engine, db, owner, "request-"+s)
	_, err := db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', '"request-acct"')
		WHERE id = ?`, itemID)
	require.NoError(t, err)

	// Both have rows waiting and a full pass an hour old: neither is due a
	// full pass by the schedule alone.
	_, err = db.ExecContext(ctx, `UPDATE account_assignment_progress
		SET full_pass_at = clock_timestamp() - interval '1 hour', next_at = clock_timestamp(),
		    waiting = GREATEST(waiting, 1) WHERE concept = ANY(?::text[])`, pq.Array([]string{entry, sheet}))
	require.NoError(t, err)
	require.NoError(t, RequestAccountFullPass(ctx, db, []string{entry}))

	runOnePassOf(t, engine, db, entry)
	require.True(t, assignmentProgressOf(t, db, entry).passFull, "the requested pass was not full")
	require.Equal(t, "request-acct", newestPayload(t, db, entryID)["accountId"])

	runOnePassOf(t, engine, db, sheet)
	require.False(t, assignmentProgressOf(t, db, sheet).passFull, "a concept nobody asked about was walked in full")

	makeDue(t, db, entry)
	runOnePassOf(t, engine, db, entry)
	require.False(t, assignmentProgressOf(t, db, entry).passFull, "a request already honored was honored again")

	t.Run("a child kind does not wait on its parent kind's requested pass", func(t *testing.T) {
		// A stream of requests on a parent kind must not starve the kinds
		// below it (incremental passes included): order is put right by the
		// change records a carrying pass writes, not by holding kinds back.
		const item, entry = catalogItem, catalogEntry
		require.NoError(t, RequestAccountFullPass(ctx, db, []string{item, entry}))
		managed, order, err := assignmentConcepts()
		require.NoError(t, err)
		candidates, err := assignmentCandidates(ctx, db, managed, order)
		require.NoError(t, err)
		require.Contains(t, candidates, item)
		require.Contains(t, candidates, entry, "a child kind waited on its parent kind's requested pass")
		runOnePassOf(t, engine, db, entry)
		require.True(t, assignmentProgressOf(t, db, entry).passFull)
		runOnePassOf(t, engine, db, item)
	})
}

// The export's judge counts, without writing, the recent rows the job would
// still assign or would leave waiting on a parent that can still get one, and
// leaves out the rows the job leaves alone on purpose.
func TestAccountAssignmentRowsStillAssignable(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	const item, entry, sheet, dispatch, preset = catalogItem, catalogEntry, catalogSheet, catalogDispatch, catalogPreset
	owner := "judge-owner-" + s
	seedPrincipal(t, engine, owner, auth.RoleOwner)

	var since time.Time
	require.NoError(t, db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&since))
	at := since.Add(time.Second)
	raw := func(concept, id string, payload map[string]any) string {
		full := concept + ":" + id
		seedRawRow(t, ctx, db, concept, full, at, "assignment-test", payload)
		return full
	}
	// An item the owner rule assigns, and an entry waiting on it: the item can
	// still get an account, so the entry counts.
	g := raw(item, "judge-item-"+s, map[string]any{"ownerUserId": owner, "title": "g"})
	raw(entry, "judge-entry-"+s, map[string]any{"ownerUserId": owner, "itemId": g})
	// A dispatch following a group that states no account: left alone.
	raw(conceptIdentityGroup, "judge-group-"+s, map[string]any{"name": "judge", "ownerUserId": "", "kind": "custom", "status": "active"})
	raw(dispatch, "judge-dispatch-"+s, map[string]any{"groupId": "judge-group-" + s})
	// A cluster-provided row of a shared kind: left alone.
	raw(preset, "judge-preset-"+s, map[string]any{"ownerUserId": "", "slug": "judge-preset-" + s})
	// Sheets the owner rule would assign, one with a recorded conflict and one
	// an owner left out: only the plain one counts.
	raw(sheet, "judge-sheet-"+s, map[string]any{"ownerUserId": owner, "title": "t"})
	conflicted := raw(sheet, "judge-sheet-conflicted-"+s, map[string]any{"ownerUserId": owner, "title": "c"})
	_, err := db.ExecContext(ctx, `INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, candidates)
		VALUES (?, ?, 'planted', 'test', '{self}')`, sheet, conflicted)
	require.NoError(t, err)
	// A sheet whose conflict an owner left out: left alone for good.
	leftOut := raw(sheet, "judge-sheet-left-out-"+s, map[string]any{"ownerUserId": owner, "title": "l"})
	_, err = db.ExecContext(ctx, `INSERT INTO account_assignment_conflict
		(concept, row_id, kind, detail, candidates, resolved_at, left_out_at, left_out_by)
		VALUES (?, ?, 'planted', 'test', '{self}', clock_timestamp(), clock_timestamp(), 'an-owner')`, sheet, leftOut)
	require.NoError(t, err)

	counts, err := engine.AccountRowsStillAssignable(ctx, db.DB, since, []string{item, entry, sheet, dispatch, preset, conceptIdentityGroup})
	require.NoError(t, err)
	require.Equal(t, map[string]int64{item: 1, entry: 1, sheet: 1}, counts)
	_, has := newestPayload(t, db, g)["accountId"]
	require.False(t, has, "the judge wrote")

	t.Run("an assigned row is no longer counted", func(t *testing.T) {
		_, err := db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', '"self"')
			WHERE id = ANY(?::text[])`, pq.Array([]string{g, sheet + ":judge-sheet-" + s}))
		require.NoError(t, err)
		counts, err := engine.AccountRowsStillAssignable(ctx, db.DB, since, []string{item, entry, sheet})
		require.NoError(t, err)
		require.Equal(t, map[string]int64{entry: 1}, counts, "the entry now takes its item's account")
	})
}

func TestAccountAssignmentStates(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx := context.Background()
	_, order, err := assignmentConcepts()
	require.NoError(t, err)

	resetAssignmentProgress(t, db)
	states, err := engine.AccountAssignmentStates(ctx, db.DB)
	require.NoError(t, err)
	require.Len(t, states, len(order))
	for i, st := range states {
		require.Equal(t, order[i], st.Concept, "the states are in assignment order")
		require.False(t, st.FirstPassFinished, "%s has no progress row and reads finished", st.Concept)
		require.True(t, st.VerifiedThrough.IsZero())
	}

	start := forceFullPasses(t, db).Add(-time.Hour)
	runAssignmentUntilSettled(t, engine, db, start)
	_, err = db.ExecContext(ctx, `UPDATE account_assignment_progress SET waiting = 3 WHERE concept = ?`, catalogSheet)
	require.NoError(t, err)
	states, err = engine.AccountAssignmentStates(ctx, db.DB)
	require.NoError(t, err)
	for _, st := range states {
		require.True(t, st.FirstPassFinished, st.Concept)
		require.False(t, st.VerifiedThrough.IsZero(), st.Concept)
		if st.Concept == catalogSheet {
			require.EqualValues(t, 3, st.Waiting)
		}
	}
}
