package memql

import (
	"context"
	"testing"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

func TestLatestPointReadVersionsAndSnapshot(t *testing.T) {
	e, db, _ := sharedReadMergeEngine(t)
	ctx := context.Background()
	id := "v1:aepoint:row:" + uniqueSuffix("point")
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE id=?`, id)
	})
	_, err := db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",payload,schema) VALUES (?,'v1:aepoint:row',?,'point-fixture','{"status":"old"}','{}')`, id, at)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",payload,schema) VALUES (?,'v1:aepoint:row',?,'point-fixture','{"status":"new"}','{}')`, id, at.Add(time.Minute))
	require.NoError(t, err)
	read := func(cutoff *time.Time) memorynodes.MemoryNode {
		t.Helper()
		rows, err := e.loadLatestNodes(ctx, []string{id, id}, cutoff)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		return rows[id]
	}
	require.JSONEq(t, `{"status":"new"}`, string(read(nil).Payload))
	require.JSONEq(t, `{"status":"old"}`, string(read(&at).Payload))
	before := at.Add(-time.Second)
	rows, err := e.loadLatestNodes(ctx, []string{id}, &before)
	require.NoError(t, err)
	require.Empty(t, rows)
	rows, err = e.loadLatestNodes(ctx, []string{"missing-' OR true --"}, nil)
	require.NoError(t, err)
	require.Empty(t, rows, "ID is always a bound value")
	// No stale cached data, and no concept inferred from the ID prefix.
	_, err = db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",payload,schema) VALUES (?,'v1:test:changed',?,'point-fixture','{"status":"changed"}','{}')`, id, at.Add(2*time.Minute))
	require.NoError(t, err)
	require.Equal(t, "v1:test:changed", read(nil).Concept)

	var volatility string
	var definer bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT provolatile, prosecdef FROM pg_proc WHERE oid='public.memql_latest_node(text,timestamptz)'::regprocedure`).Scan(&volatility, &definer))
	require.Equal(t, "s", volatility, "both internal reads must share the statement snapshot")
	require.False(t, definer, "the function must never elevate database privileges")
}
