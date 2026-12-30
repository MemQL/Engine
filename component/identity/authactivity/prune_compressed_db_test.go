package authactivity

import (
	"context"
	"testing"
	"time"
)

// A LOG THAT GREW OLD BEFORE ITS SWEEP IS STILL SWEPT, for which it has to be unpacked.
func TestTheSweepDeletesACompressedLog(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	for _, statement := range []string{
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept)
			SELECT 'old-activity-' || i, now() - interval '200 days' + i * interval '86 seconds', 'test', '{}', '{}', '{}', 'object', 'v1:identity:authActivity'
			FROM generate_series(1, 100001) i`,
		`SELECT compress_chunk(c, if_not_compressed => true) FROM show_chunks('"MemoryNodes"', older_than => interval '90 days') c`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept = 'v1:identity:authActivity' AND "createdAt" < now() - interval '90 days'`)
	})
	rows, versions, err := (&pgDeleter{db: db}).deleteOlderThan(ctx, time.Now().Add(-30*24*time.Hour), DefaultBatchSize)
	if err != nil || rows != DefaultBatchSize || versions < rows {
		t.Fatalf("the first batch: %d rows, %d versions, %v", rows, versions, err)
	}
}
