package node

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A BACKLOG THAT HAS BEEN COMPRESSED IS STILL PURGED.
func TestStatusHistoryPurgeDeletesACompressedBacklog(t *testing.T) {
	f := newStatusHistoryFixture(t)
	if f == nil {
		return
	}
	id := f.id(clusterNodeConcept, "old")
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(f.ctx, `DO $$ BEGIN SET LOCAL timescaledb.max_tuples_decompressed_per_dml_transaction = 0;
			DELETE FROM "MemoryNodes" WHERE concept = 'v1:cluster:node' AND "createdAt" < now() - interval '90 days'; END $$`)
	})
	_, err := f.db.ExecContext(f.ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept)
		SELECT ?::text, now() - interval '200 days' + i * interval '86 seconds', 'system:test', '{}', '{}', '{}', 'object', ?::text FROM generate_series(0, 100000) i`, id, clusterNodeConcept)
	require.NoError(t, err)
	_, err = f.db.ExecContext(f.ctx, `SELECT compress_chunk(c, if_not_compressed => true) FROM show_chunks('"MemoryNodes"', older_than => interval '90 days') c`)
	require.NoError(t, err)
	n, err := sqlStatusHistoryPurger{db: f.db}.purgeSuperseded(f.ctx, clusterNodeConcept, f.now.Add(-time.Hour), statusHistoryBatch)
	require.NoError(t, err)
	require.EqualValues(t, statusHistoryBatch, n)
	var left int
	require.NoError(t, f.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE id = ?`, id).Scan(f.ctx, &left))
	require.GreaterOrEqual(t, left, 100001-statusHistoryBatch)
}
