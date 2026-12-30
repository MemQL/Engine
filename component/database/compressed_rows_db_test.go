package database_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/database"
)

// THE LIMIT IS LIFTED FOR ONE TRANSACTION. The connection goes back to the pool, and whoever gets
// it next has the limit again, however the transaction ended.
func TestTheLimitIsBackAfterTheTransaction(t *testing.T) {
	db := openScratch(t, scratchDatabase(t))
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	_, err := db.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS timescaledb`)
	require.NoError(t, err)
	limit := func(q bun.IDB) (backend int, limit string) {
		t.Helper()
		require.NoError(t, q.NewRaw(`SELECT pg_backend_pid(), current_setting(?)`, database.MigrationDecompressionCapParam).Scan(ctx, &backend, &limit))
		return backend, limit
	}
	connection, before := limit(db)
	require.NotEqual(t, "0", before)
	inside := func(end error) func(context.Context, bun.Tx) error {
		return func(ctx context.Context, tx bun.Tx) error {
			require.NoError(t, database.LiftUnpackingLimit(ctx, tx))
			_, lifted := limit(tx)
			require.Equal(t, "0", lifted)
			return end
		}
	}
	same := func(when string) {
		t.Helper()
		on, after := limit(db)
		require.Equal(t, connection, on, "another connection says nothing about this one")
		require.Equal(t, before, after, when)
	}
	require.NoError(t, db.RunInTx(ctx, nil, inside(nil)))
	same("after a commit")
	stopped := errors.New("stopped")
	require.ErrorIs(t, db.RunInTx(ctx, nil, inside(stopped)), stopped)
	same("after a rollback")
	_, err = database.ChangeOldRows(ctx, db.DB, `SELECT 1`)
	require.NoError(t, err)
	same("after a statement of its own")
	_, err = database.ChangeOldRows(ctx, db.DB, `SELECT nothing`)
	require.Error(t, err)
	same("after a statement that failed")
}
