package memql

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// WHAT IS OLD CAN STILL BE CHANGED. Rows older than 90 days are compressed, and a statement that
// changes one of them unpacks what the kind has there (component/database/compressed_rows.go).
// TimescaleDB stops a transaction that unpacks more than 100,000 versions.

// aLargeOldKind gives the catalog's items 100,001 old versions more, of one row in account, over
// about 100 days, and compresses all that is old.
func aLargeOldKind(t *testing.T, db *bun.DB, account string) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DO $$ BEGIN SET LOCAL timescaledb.max_tuples_decompressed_per_dml_transaction = 0;
			DELETE FROM "MemoryNodes" WHERE concept = 'v1:catalog:item' AND "createdAt" < now() - interval '90 days'; END $$`)
	})
	_, err := db.ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept)
		SELECT 'v1:catalog:item:many-' || ?::text, now() - interval '200 days' + i * interval '86 seconds', 'move-test', '{}',
			jsonb_build_object('title', 'one of many', 'accountId', ?::text), '{}', 'object', 'v1:catalog:item'
		FROM generate_series(0, 100000) i`, account, account)
	require.NoError(t, err)
	_, err = db.ExecContext(context.Background(), `SELECT compress_chunk(c, if_not_compressed => true) FROM show_chunks('"MemoryNodes"', older_than => interval '90 days') c`)
	require.NoError(t, err)
}

func daysAgo(days int) time.Time { return time.Now().Add(-time.Duration(days) * 24 * time.Hour) }

func TestAccountMoveMovesAnOldRowOfALargeKind(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	id := catalogItem + ":old-" + f.s
	seedRawRow(t, context.Background(), db, catalogItem, id, daysAgo(195), "move-test", map[string]any{"ownerUserId": f.owner, "title": "old", "accountId": f.a})
	aLargeOldKind(t, db, f.a)
	_, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogItem, ID: id}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Equal(t, f.b, newestPayload(t, db, id)["accountId"])
}

// The nightly assignment gives old rows their account, and holds the lists of all their versions.
func TestAccountAssignmentAssignsOldRowsOfALargeKind(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	ctx, s := context.Background(), uniqueSuffix(t.Name())
	a, b, id := "oa-"+s, "ob-"+s, catalogItem+":old-"+s
	seedRawRow(t, ctx, db, catalogItem, id, daysAgo(190), "assignment-test", map[string]any{"title": "o", "accountIds": []string{b, a}})
	seedRawRow(t, ctx, db, catalogItem, id, daysAgo(120), "assignment-test", map[string]any{"title": "o", "accountIds": []string{b}})
	aLargeOldKind(t, db, a)
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, order))
	require.NoError(t, RequestAccountFullPass(ctx, db, []string{catalogItem}))
	runOnePassOf(t, engine, db, catalogItem)
	require.Equal(t, b, newestPayload(t, db, id)["accountId"])
	require.Equal(t, []string{`["` + b + `"]`, `["` + b + `"]`}, listsOf(t, db, id))
}

// A BATCH UNPACKS THE DAYS OF ITS ROWS AND NO MORE, so it passes even under the limit.
func TestAnAssignmentDoesNotUnpackTheWholeKind(t *testing.T) {
	_, db, _ := readMergeTestEngine(t)
	ctx, s := context.Background(), uniqueSuffix(t.Name())
	a, b := "da-"+s, "db-"+s
	var writes []assignmentWrite
	var trims []listTrim
	for i, days := range []int{195, 150, 100, 1} {
		id, at := catalogItem+":"+string(rune('a'+i))+"-"+s, daysAgo(days).Truncate(time.Microsecond)
		seedRawRow(t, ctx, db, catalogItem, id, at, "assignment-test", map[string]any{"title": "o"})
		seedRawRow(t, ctx, db, catalogItem, id, at.Add(-time.Minute), "assignment-test", map[string]any{"title": "o", "accountIds": []string{a, b}})
		writes, trims = append(writes, assignmentWrite{ID: id, At: versionKey(at), Account: a}), append(trims, listTrim{ID: id, Account: a})
	}
	aLargeOldKind(t, db, a)
	require.NoError(t, db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		changed, _, err := writeAssignments(ctx, tx, catalogItem, writes)
		require.NoError(t, err)
		require.Equal(t, len(writes), changed)
		changed, err = trimAccountLists(ctx, tx, catalogItem, trims)
		require.NoError(t, err)
		require.Equal(t, len(trims), changed)
		return nil
	}))
	for _, w := range writes {
		require.Equal(t, a, newestPayload(t, db, w.ID)["accountId"])
	}
}
