package memql

import (
	"context"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
)

// THE GOVERNED MOVE, AGAINST REAL TABLES (account_move.go). Postgres-gated like
// their neighbours.

// moveAsTheCluster is the cluster acting for itself, which may handle every
// account in bulk (AccountBulkAccess). These tests are about what the move does
// once it may; whose accounts a person may move is
// account_move_boundary_db_test.go's.
func moveAsTheCluster() context.Context {
	return auth.ContextWithSystemActor(context.Background(), "account-move-test")
}

type moveFixture struct {
	s       string
	a, b, c string
	owner   string
}

func newMoveFixture(t *testing.T, db *bun.DB, name string) moveFixture {
	t.Helper()
	s := uniqueSuffix(name)
	f := moveFixture{s: s, a: "ma-" + s, b: "mb-" + s, c: "mc-" + s, owner: "move-owner-" + s}
	for _, account := range []string{f.a, f.b, f.c} {
		seedRawRow(t, context.Background(), db, conceptAccountsAccount, conceptAccountsAccount+":"+account,
			time.Now().Add(-2*time.Hour), "move-test", map[string]any{"name": account, "status": "active"})
	}
	return f
}

// row writes one row an hour old and returns its id.
func (f moveFixture) row(t *testing.T, db *bun.DB, concept, id string, payload map[string]any) string {
	t.Helper()
	full := concept + ":" + id + "-" + f.s
	seedRawRow(t, context.Background(), db, concept, full, time.Now().Add(-time.Hour), "move-test", payload)
	return full
}

func (f moveFixture) item(t *testing.T, db *bun.DB, id, account string) string {
	t.Helper()
	payload := map[string]any{"ownerUserId": f.owner, "title": id}
	if account != "" {
		payload["accountId"] = account
	}
	return f.row(t, db, "v1:catalog:item", id, payload)
}

func (f moveFixture) entry(t *testing.T, db *bun.DB, id, item, account string) string {
	t.Helper()
	return f.row(t, db, "v1:catalog:entry", id, map[string]any{"ownerUserId": f.owner, "itemId": item, "accountId": account})
}

func moveLedger(t *testing.T, db *bun.DB, ids ...string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT row_id || ' ' || from_account || '>' || to_account || ' ' || followers::text
		FROM account_row_moves WHERE row_id = ANY(?::text[]) ORDER BY row_id`, pq.Array(ids))
	require.NoError(t, err)
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line))
		out = append(out, line)
	}
	return out
}

func pendingFor(t *testing.T, db *bun.DB, account string) int64 {
	t.Helper()
	n, err := AccountFollowPending(context.Background(), db.DB, account)
	require.NoError(t, err)
	return n
}

// A row whose account changed between the move's read and its write is left
// as the other writer left it, and nothing records a move of it.
func TestAccountMoveGuardSkipsARowChangedMeanwhile(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	g := f.item(t, db, "item", f.a)
	accountMoveBeforeWrite = func() {
		_, err := db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', to_jsonb(?::text)) WHERE id = ?`, f.c, g)
		require.NoError(t, err)
	}
	t.Cleanup(func() { accountMoveBeforeWrite = nil })

	res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: "v1:catalog:item", ID: g}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Empty(t, res.Moved)
	require.Equal(t, f.c, newestPayload(t, db, g)["accountId"])
	require.Empty(t, moveLedger(t, db, g))
	require.Zero(t, pendingFor(t, db, f.b))
}

// The move writes no row of the job's progress: its change records are the
// requests, and the job folds them in itself.
func TestAccountMoveWritesNoProgressRow(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	g := f.item(t, db, "item", f.a)
	before := progressXmins(t, db)
	_, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: "v1:catalog:item", ID: g}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Equal(t, before, progressXmins(t, db))
}
