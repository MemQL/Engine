package memql

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// fenceConcept is the concept the fenced rows are written in. It is owned
// (@rowAuthz(owner="ownerUserId")), so the write guard refuses an update of a
// row the actor does not own, and updateAccount is a read-merge update.
const fenceConcept = "v1:identity:account"

func fenceAccount(t *testing.T, eng *MemQLEngine, ctx context.Context, suffix string) string {
	t.Helper()
	return runMutation(t, ctx, eng, "createAccount", map[string]any{"accountId": "fence-" + suffix + "-" + testRunNonce, "name": "Before"})
}
func fenceAccountVersion(t *testing.T, db *bun.DB, id string) time.Time {
	t.Helper()
	var at time.Time
	require.NoError(t, db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).Column("createdAt").Where("concept = ?", fenceConcept).Where("id = ?", id).OrderExpr(`"createdAt" DESC`).Limit(1).Scan(context.Background(), &at))
	return at
}
func updateFencedAccount(id, name string) string {
	return fmt.Sprintf(`mutation updateAccount(accountId: %s, name: %s)`, langparser.QuoteString(id), langparser.QuoteString(name))
}

// The same primitive protects any decision derived from a row it read; it
// knows nothing about what the rows are for.
func TestRowVersionFenceRefusesAStaleDecisionAndDoesNotGrantAuthority(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	ctx = auth.ContextWithUserActor(ctx, "fence-owner")
	source := fenceAccount(t, eng, ctx, "source")
	target := fenceAccount(t, eng, ctx, "result")
	observed := fenceAccountVersion(t, db, source)
	stale := ContextWithRowVersionFence(ctx, fenceConcept, source, observed)
	_, err := eng.Execute(stale, updateFencedAccount(source, "New source"))
	require.NoError(t, err)
	_, err = eng.Execute(stale, updateFencedAccount(target, "Derived from old source"))
	require.ErrorIs(t, err, ErrRowVersionChanged)
	require.Equal(t, "Before", latestPayload(t, ctx, db, fenceConcept, target)["name"])
	other := auth.ContextWithUserActor(context.Background(), "somebody-else")
	other = ContextWithRowVersionFence(other, fenceConcept, target, fenceAccountVersion(t, db, target))
	_, err = eng.Execute(other, updateFencedAccount(target, "Not mine"))
	require.Error(t, err)
	require.Equal(t, "Before", latestPayload(t, ctx, db, fenceConcept, target)["name"])
	// Refreshing a later fence cannot remove an earlier, stale witness.
	refreshed := ContextWithRowVersionFence(stale, fenceConcept, source, fenceAccountVersion(t, db, source))
	_, err = eng.Execute(refreshed, updateFencedAccount(target, "Erased old guard"))
	require.ErrorIs(t, err, ErrRowVersionChanged)
}

func TestRowVersionFenceLetsOnlyOneConcurrentDecisionCommit(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	ctx = auth.ContextWithUserActor(ctx, "fence-race-owner")
	row := fenceAccount(t, eng, ctx, "concurrent")
	fenced := ContextWithRowVersionFence(ctx, fenceConcept, row, fenceAccountVersion(t, db, row))
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, title := range []string{"First", "Second"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := eng.Execute(fenced, updateFencedAccount(row, title))
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	successes := 0
	for err := range errs {
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, ErrRowVersionChanged)
		}
	}
	require.Equal(t, 1, successes)
}

func TestRowVersionFenceSurvivesAReplacementClocksSkew(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	ctx = auth.ContextWithUserActor(ctx, "fence-clock-owner")
	row := fenceAccount(t, eng, ctx, "clock")
	var future memorynodes.MemoryNode
	require.NoError(t, db.NewSelect().Model(&future).Where("id = ?", row).OrderExpr(`"createdAt" DESC`).Limit(1).Scan(ctx))
	future.CreatedAt = time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	_, err := db.NewInsert().Model(&future).Exec(ctx)
	require.NoError(t, err)
	fenced := ContextWithRowVersionFence(ctx, fenceConcept, row, future.CreatedAt)
	_, err = eng.Execute(fenced, updateFencedAccount(row, "Replacement"))
	require.NoError(t, err)
	require.True(t, fenceAccountVersion(t, db, row).After(future.CreatedAt))
	require.Equal(t, "Replacement", latestPayload(t, ctx, db, fenceConcept, row)["name"])
}

func TestRowVersionFenceRollsBackWhenTheWriterConnectionDies(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	ctx = auth.ContextWithUserActor(ctx, "fence-rollback-owner")
	source := fenceAccount(t, eng, ctx, "rollback-source")
	fenced := ContextWithRowVersionFence(ctx, fenceConcept, source, fenceAccountVersion(t, db, source))
	target := "fence-uncommitted-" + testRunNonce
	metadata, err := eng.concepts.Get(fenceConcept)
	require.NoError(t, err)
	err = eng.runInWriteTx(fenced, func(store memorynodes.Store) error {
		_, err := metadata.Create(fenced, store, memorynodes.CreateParams{Actor: "fence-rollback-owner", ID: target, Payload: map[string]any{"name": "Uncommitted", "status": "active", "ownerUserId": "fence-rollback-owner"}})
		if err != nil {
			return err
		}
		tx := store.(*bunStore).db
		var pid int
		if err := tx.QueryRowContext(fenced, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		var statement, idle string
		if err := tx.QueryRowContext(fenced, `SELECT current_setting('statement_timeout'), current_setting('idle_in_transaction_session_timeout')`).Scan(&statement, &idle); err != nil {
			return err
		}
		if statement == "0" || idle == "0" {
			return fmt.Errorf("fenced critical section has no database timeout")
		}
		var terminated bool
		if err := db.QueryRowContext(ctx, `SELECT pg_terminate_backend(?)`, pid).Scan(&terminated); err != nil {
			return err
		}
		if !terminated {
			return fmt.Errorf("test writer session was not terminated")
		}
		return nil
	})
	require.Error(t, err, "a lost transaction connection reported success")
	count, err := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).Where("concept = ?", fenceConcept).Where("id = ?", fenceConcept+":"+target).Count(ctx)
	require.NoError(t, err)
	require.Zero(t, count, "a receipt survived the loss of its fence transaction")
}
