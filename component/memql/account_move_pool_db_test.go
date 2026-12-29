package memql

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database/dbtest"
)

// A MOVE ASKS WHO MAY HANDLE THE ACCOUNT ON ITS OWN TRANSACTION.
//
// The move holds accountAuthorityLock on one connection of the engine's
// request pool for its whole length, and every writer of a user, account,
// group or membership row waits for that lock holding a connection of its own.
// So the move's second ask of AccountBulkAccess, under the lock, reads who is
// in which account through the move's own transaction. Were it to read on
// ANOTHER connection of the same pool, writers waiting on the lock could hold
// every other connection: the move would wait for a connection while they
// wait for its lock, until their statement timeout failed them. The test
// builds that shape with two connections and one writer.

// authorityLockWaiters is how many sessions are waiting for accountAuthorityLock
// now, read on a connection outside the engine's pool.
func authorityLockWaiters(t *testing.T, side *bun.DB) int {
	t.Helper()
	var n int
	require.NoError(t, side.QueryRowContext(context.Background(), `SELECT count(*) FROM pg_locks
		WHERE locktype = 'advisory' AND classid = 1297173610 AND objid = 0 AND objsubid = 2 AND NOT granted
		  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&n))
	return n
}

func awaitAuthorityLockWaiters(t *testing.T, side *bun.DB, want int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if authorityLockWaiters(t, side) >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("fixture: %d sessions never waited on the authority lock", want)
}

// Both of the asks' reads are covered: the developer's own session reads the
// accounts they are in (readClientAccountRoles), and a bare actor, which is how
// a token's request reaches a preview, also reads their stored role
// (storedUserRole), because its role is not shown to be the person's own.
func TestAMoveUnderTheAuthorityLockAsksOnItsOwnTransaction(t *testing.T) {
	authtest.RolesDecide(t)
	e, db := recordingEngine(t)
	for _, c := range []struct {
		name    string
		ctx     func(t *testing.T, cast bulkMoveCast) context.Context
		preview bool
	}{
		{"the developer's own session, moving", func(t *testing.T, cast bulkMoveCast) context.Context {
			return ownSession(t, e, cast.dev, auth.RoleDeveloper)
		}, false},
		{"a bare actor of the developer, previewing", func(t *testing.T, cast bulkMoveCast) context.Context {
			return rankActorCtx(cast.dev, auth.RoleDeveloper)
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cast := newBulkMoveCast(t, e)
			moveUnderAFullPool(t, e, db, cast, c.ctx(t, cast), c.preview)
		})
	}
}

// moveUnderAFullPool runs one move of an item from the primary account into the
// cast's client account while the engine's pool holds two connections and a
// writer waits on the lock in the second.
func moveUnderAFullPool(t *testing.T, e *MemQLEngine, db *bun.DB, c bulkMoveCast, ctx context.Context, preview bool) {
	t.Helper()
	g := c.item(t, db, "pool", "self")
	require.True(t, e.AccountBulkAccess(ctx, c.acme), "fixture: the cast's developer may handle acme in bulk")

	// The lock's first holder, and the watching, on a pool outside the
	// engine's.
	side := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	t.Cleanup(func() { _ = side.Close() })

	// The engine's own pool, which the move is handed as production hands it
	// (the request pool the engine reads from), cut to two connections: the
	// move's transaction and one writer.
	previous := db.DB.Stats().MaxOpenConnections
	db.SetMaxOpenConns(2)
	t.Cleanup(func() { db.SetMaxOpenConns(previous) })

	holder, err := side.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Rollback() })
	_, err = holder.ExecContext(context.Background(), accountAuthorityLock)
	require.NoError(t, err)

	done := make(chan moveOutcome, 1)
	go func() {
		res, err := e.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogItem, ID: g}}, To: c.acme, By: c.dev, Preview: preview})
		done <- moveOutcome{res: res, err: err}
	}()
	awaitAuthorityLockWaiters(t, side, 1)

	// A writer of the same replica, queued on the lock behind the move and
	// holding the pool's other connection while it waits. Its statement
	// timeout stands in for the request pool's.
	writer := make(chan error, 1)
	go func() {
		writer <- func() error {
			tx, err := db.BeginTx(context.Background(), nil)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(context.Background(), `SET LOCAL statement_timeout = '5s'`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(context.Background(), accountAuthorityLock); err != nil {
				return err
			}
			return tx.Commit()
		}()
	}()
	awaitAuthorityLockWaiters(t, side, 2)

	require.NoError(t, holder.Commit())
	out := awaitMove(t, done)
	require.NoError(t, out.err)
	require.Equal(t, []MoveLine{{Concept: catalogItem, Rows: 1}}, out.res.Moved, "refused: %v", out.res.Refused)
	want := c.acme
	if preview {
		want = "self"
	}
	require.Equal(t, want, newestPayload(t, db, g)["accountId"])
	select {
	case err := <-writer:
		require.NoError(t, err, "the writer waiting on the lock was failed: the move needed the connection it held")
	case <-time.After(30 * time.Second):
		t.Fatal("the writer never got the authority lock")
	}
}
