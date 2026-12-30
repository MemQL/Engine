package authactivity

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/database"
)

// aBacklog writes rows of the log, one every so often from 200 days ago. Their ids say nothing
// about their time. packed compresses them.
func aBacklog(t *testing.T, db *sql.DB, rows int, every string, packed bool, before ...string) {
	t.Helper()
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DO $$ BEGIN SET LOCAL timescaledb.max_tuples_decompressed_per_dml_transaction = 0;
			DELETE FROM "MemoryNodes" WHERE concept = 'v1:identity:authActivity' AND "createdAt" < now() - interval '30 days'; END $$`)
	})
	for _, concept := range append(before, ConceptID) {
		if _, err := db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept)
			SELECT $3::text || ':' || md5(i::text), now() - interval '200 days' + i * $2::text::interval, 'test', '{}', '{}', '{}', 'object', $3::text
			FROM generate_series(1, $1::int) i`, rows, every, concept); err != nil {
			t.Fatal(err)
		}
	}
	statement := `ANALYZE "MemoryNodes"`
	if packed {
		statement = `SELECT compress_chunk(c, if_not_compressed => true) FROM show_chunks('"MemoryNodes"', older_than => interval '90 days') c`
	}
	if _, err := db.ExecContext(ctx, statement); err != nil {
		t.Fatal(err)
	}
}

// A BATCH COSTS WHAT IT DELETES, and not what the backlog holds. Otherwise a large one would run
// into the statement timeout in every sweep, and never get smaller.
func TestABatchDoesNotReadTheWholeBacklog(t *testing.T) {
	for _, packed := range []bool{false, true} { // a chunk that was compressed once stays marked so
		t.Run(fmt.Sprintf("compressed %t", packed), func(t *testing.T) {
			db := testDB(t)
			ctx := context.Background()
			const backlog = 60000
			// Rows of another kind lie before them, and stay.
			t.Cleanup(func() {
				_, _ = db.ExecContext(ctx, `DO $$ BEGIN SET LOCAL timescaledb.max_tuples_decompressed_per_dml_transaction = 0;
					DELETE FROM "MemoryNodes" WHERE concept = 'v1:test:before'; END $$`)
			})
			aBacklog(t, db, backlog, "30 seconds", packed, "v1:test:before")
			cutoff := time.Now().Add(-30 * 24 * time.Hour)
			for batch := 1; batch <= 40; batch++ {
				if batch != 1 && batch != 2 && batch != 40 {
					if rows, _, err := (&pgDeleter{db: db}).deleteOlderThan(ctx, cutoff, DefaultBatchSize); err != nil || rows != DefaultBatchSize {
						t.Fatalf("batch %d: %d rows, %v", batch, rows, err)
					}
					continue
				}
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				read, found, statements := 0, 0, 0
				err = expired(ctx, tx, cutoff, DefaultBatchSize, func(query string, args ...any) (int, error) {
					statements++
					var plan []byte
					if err := tx.QueryRowContext(ctx, "EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) "+query, args...).Scan(&plan); err != nil {
						return 0, err
					}
					var plans []struct{ Plan planNode }
					if err := json.Unmarshal(plan, &plans); err != nil {
						return 0, err
					}
					read += plans[0].Plan.read()
					found += int(plans[0].Plan.Rows)
					return int(plans[0].Plan.Rows), nil
				})
				_ = tx.Rollback()
				if err != nil {
					t.Fatal(err)
				}
				if found != DefaultBatchSize || read > 5*DefaultBatchSize {
					t.Errorf("batch %d finds %d rows with %d statements that read %d, of a backlog of %d", batch, found, statements, read, backlog)
				}
				if rows, _, err := (&pgDeleter{db: db}).deleteOlderThan(ctx, cutoff, DefaultBatchSize); err != nil || rows != DefaultBatchSize {
					t.Fatalf("batch %d: %d rows, %v", batch, rows, err)
				}
			}
		})
	}
}

// planNode is what EXPLAIN says about one step of a statement.
type planNode struct {
	Rows    float64    `json:"Actual Rows"`
	Loops   float64    `json:"Actual Loops"`
	Removed float64    `json:"Rows Removed by Filter"`
	Plans   []planNode `json:"Plans"`
}

// read is the most rows that any step of it handled.
func (n planNode) read() int {
	most := int((n.Rows + n.Removed) * max(n.Loops, 1))
	for _, below := range n.Plans {
		most = max(most, below.read())
	}
	return most
}

// A LOG THAT GREW OLD BEFORE ITS SWEEP IS STILL SWEPT, for which it has to be unpacked.
func TestTheSweepDeletesACompressedLog(t *testing.T) {
	db := testDB(t)
	aBacklog(t, db, 100001, "86 seconds", true)
	rows, versions, err := (&pgDeleter{db: db}).deleteOlderThan(context.Background(), time.Now().Add(-30*24*time.Hour), DefaultBatchSize)
	if err != nil || rows != DefaultBatchSize || versions != rows {
		t.Fatalf("the first batch: %d rows, %d versions, %v", rows, versions, err)
	}
}

// The whole backlog goes, chunk by chunk, and what is within the window stays.
func TestTheSweepGoesThroughEveryChunk(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	aBacklog(t, db, 4500, "1 hour", true) // over 187 days: compressed, plain and young
	p := &Pruner{DB: func() *sql.DB { return db }, Retention: 30 * 24 * time.Hour, Logger: discard()}
	if _, err := p.PruneOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var old, young int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE "createdAt" < now() - interval '30 days'), count(*) FILTER (WHERE "createdAt" >= now() - interval '30 days')
		FROM "MemoryNodes" WHERE concept = $1 AND payload = '{}'`, ConceptID).Scan(&old, &young); err != nil {
		t.Fatal(err)
	}
	if old != 0 || young < 400 {
		t.Errorf("%d old rows and %d young ones are left", old, young)
	}
	chunks, err := database.MemoryNodesChunks(ctx, db)
	if err != nil || len(chunks) < 3 || !chunks[0].Compressed {
		t.Errorf("the chunks: %v, %v", chunks, err)
	}
}
