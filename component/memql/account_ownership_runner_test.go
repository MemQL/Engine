package memql

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// A runner missing one of its parts would start, tick, and either panic five
// seconds later or sit there doing nothing.
func TestAccountOwnershipRunnerRefusesToBeBuiltWithoutItsParts(t *testing.T) {
	provider := func() *bun.DB { return nil }
	_, err := NewAccountOwnershipRunner(nil, provider, nil)
	require.Error(t, err)
	_, err = NewAccountOwnershipRunner(&MemQLEngine{}, nil, nil)
	require.Error(t, err)
}

// startTestAccountOwnershipRunner starts the component as the app starts it and
// waits for it as the app waits for every dependency before the node takes
// requests.
func startTestAccountOwnershipRunner(t *testing.T, ctx context.Context, r *AccountOwnershipRunner) {
	t.Helper()
	r.Start(ctx)
	t.Cleanup(func() { r.Stop(context.Background()) })
	select {
	case <-r.Ready():
	case <-time.After(30 * time.Second):
		t.Fatal("the runner never reported ready: the app waits on every dependency before the node serves")
	}
}

// runnerStore is a schema of its own holding what the runner reads: the row
// table, where the primary owner is read, and the assignment job's progress. A
// schema of its own because a case below breaks the progress table on purpose.
func runnerStore(t *testing.T) (*bun.DB, context.Context) {
	t.Helper()
	db := primaryOwnerDB(t)
	ctx := context.Background()
	_, err := db.ExecContext(ctx, `CREATE TABLE account_assignment_progress (LIKE public.account_assignment_progress INCLUDING ALL)`)
	require.NoError(t, err)
	return db, ctx
}

// newTestAccountOwnershipRunner builds one node's runner as the app does. The
// assignment job is replaced by the caller where a test counts its batches.
func newTestAccountOwnershipRunner(t *testing.T, e *MemQLEngine, db *bun.DB) *AccountOwnershipRunner {
	t.Helper()
	r, err := NewAccountOwnershipRunner(e, func() *bun.DB { return db }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	return r
}

// The component, started as the app starts it: nothing calls tick but its own
// loop. A runner whose loop was never installed is ready, running and silent,
// and the assignment job never moves on that node.
func TestAccountOwnershipRunnerTicksOnItsOwnOnceStarted(t *testing.T) {
	db, ctx := runnerStore(t)
	r := newTestAccountOwnershipRunner(t, &MemQLEngine{}, db)
	require.Equal(t, 5*time.Second, r.interval, "the runner ticks every five seconds")
	r.interval = 20 * time.Millisecond
	var batches atomic.Int32
	r.assign = func(context.Context) error { batches.Add(1); return nil }

	startTestAccountOwnershipRunner(t, ctx, r)
	// Batches run on ticks only, so more than one is the loop going round.
	require.Eventually(t, func() bool { return batches.Load() >= 2 }, 10*time.Second, 10*time.Millisecond,
		"a started runner never got to the assignment job")

	r.Stop(context.Background())
	require.False(t, r.IsRunning())
}

// The rule for rows with no account decides on this node's copy of how far the
// assignment job has judged each kind (unplaced_rows.go), and the runner is
// what keeps the copy. It reads it on every tick, so every replica holds the
// same snapshot within a tick of the others; before it reports ready, so a
// node restarting does not serve its first seconds without it, and with no
// batch of the assignment job standing between the node and serving; and a
// read that fails keeps the snapshot, is logged, and stops neither the tick
// nor the batch, while a batch that fails fails the tick.
func TestATickRefreshesTheUnplacedRowState(t *testing.T) {
	const sheet = catalogSheet
	vt := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	progress := func(t *testing.T, db *bun.DB, ctx context.Context) {
		t.Helper()
		_, err := db.ExecContext(ctx, `INSERT INTO account_assignment_progress (concept, verified_through) VALUES (?, ?)`, sheet, vt)
		require.NoError(t, err)
	}
	verified := func(e *MemQLEngine) (time.Time, bool) {
		state := e.unplacedRows.Load()
		if state == nil {
			return time.Time{}, false
		}
		at, ok := state.verifiedThrough[sheet]
		return at, ok
	}

	t.Run("on every tick", func(t *testing.T) {
		db, ctx := runnerStore(t)
		progress(t, db, ctx)
		e := &MemQLEngine{}
		r := newTestAccountOwnershipRunner(t, e, db)

		require.NoError(t, r.tick(ctx))
		at, ok := verified(e)
		require.True(t, ok, "a tick did not read the state")
		require.True(t, at.Equal(vt))
	})

	t.Run("a read that fails stops nothing", func(t *testing.T) {
		db, ctx := runnerStore(t)
		progress(t, db, ctx)
		e := &MemQLEngine{}
		var logs bytes.Buffer
		r, err := NewAccountOwnershipRunner(e, func() *bun.DB { return db }, slog.New(slog.NewTextHandler(&logs, nil)))
		require.NoError(t, err)
		batches := 0
		r.assign = func(context.Context) error { batches++; return nil }

		require.NoError(t, r.tick(ctx))
		require.Equal(t, 1, batches)
		before := e.unplacedRows.Load()
		require.NotNil(t, before)

		_, err = db.ExecContext(ctx, `ALTER TABLE account_assignment_progress RENAME COLUMN verified_through TO verified_through_moved`)
		require.NoError(t, err)
		require.NoError(t, r.tick(ctx), "a failed read for the rule failed the tick")
		require.Equal(t, 2, batches, "a failed read for the rule stopped the assignment")
		require.Same(t, before, e.unplacedRows.Load(), "a failed read replaced the snapshot")
		require.True(t, strings.Contains(logs.String(), "level=WARN") && strings.Contains(logs.String(), "rows with no account"),
			"the failure was not logged as a warning: %s", logs.String())

		// The next failure inside the backoff is not logged again.
		lines := strings.Count(logs.String(), "level=WARN")
		require.NoError(t, r.tick(ctx))
		require.Equal(t, lines, strings.Count(logs.String(), "level=WARN"), "the same failure was logged on every tick")

		// A batch that fails is reported, so the loop backs off.
		failed := errors.New("batch failed")
		r.assign = func(context.Context) error { return failed }
		require.ErrorIs(t, r.tick(ctx), failed)
	})

	// The database handle is resolved on every tick, and a node whose database
	// is not connected yet, or is reconnecting, has nothing to ask: it waits for
	// the next tick with the snapshot as it was.
	t.Run("with no database to ask", func(t *testing.T) {
		db, ctx := runnerStore(t)
		progress(t, db, ctx)
		e := &MemQLEngine{}
		connected := db
		r, err := NewAccountOwnershipRunner(e, func() *bun.DB { return connected }, slog.New(slog.NewTextHandler(io.Discard, nil)))
		require.NoError(t, err)

		require.NoError(t, r.tick(ctx))
		before := e.unplacedRows.Load()
		require.NotNil(t, before)
		connected = nil
		require.NoError(t, r.tick(ctx), "a tick with no database failed")
		require.Same(t, before, e.unplacedRows.Load(), "a tick with no database replaced the snapshot")
	})

	t.Run("before the runner reports ready", func(t *testing.T) {
		db, ctx := runnerStore(t)
		progress(t, db, ctx)
		e := &MemQLEngine{}
		r := newTestAccountOwnershipRunner(t, e, db)
		r.interval = time.Hour // nothing here waits for a tick
		var batches atomic.Int32
		r.assign = func(context.Context) error { batches.Add(1); return nil }

		startTestAccountOwnershipRunner(t, ctx, r)
		at, ok := verified(e)
		require.True(t, ok, "the node reported ready without the state the rule decides on")
		require.True(t, at.Equal(vt))
		// Maintenance does not stand between a node and serving.
		require.Zero(t, batches.Load(), "a batch of the assignment job ran before the node was ready")
	})
}
