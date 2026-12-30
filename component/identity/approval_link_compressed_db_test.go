package identity

import (
	"context"
	"testing"
	"time"
)

// LINKS THAT WAITED UNTIL THEY WERE COMPRESSED are taken and swept like any other.
func TestOldLinksAreTakenAndSwept(t *testing.T) {
	store, db, person := linkStore(t)
	if store == nil {
		return
	}
	ctx := context.Background()
	run := func(statements ...string) {
		t.Helper()
		for _, statement := range statements {
			if _, err := db.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	const compress = `SELECT compress_chunk(c, if_not_compressed => true) FROM show_chunks('"MemoryNodes"', older_than => interval '90 days') c`
	t.Cleanup(func() {
		run(`DO $$ BEGIN SET LOCAL timescaledb.max_tuples_decompressed_per_dml_transaction = 0;
			DELETE FROM "MemoryNodes" WHERE concept = 'v1:identity:approvalLink' AND "createdAt" < now() - interval '90 days'; END $$`)
	})
	request := takenRequest(t, store, db, person)
	if err := store.LeaveApprovalLink(asServer(), request, exampleLink(request)); err != nil {
		t.Fatal(err)
	}
	run(`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept)
			SELECT id, now() - interval '200 days', "createdBy", schema, payload, metadata, "type", concept FROM "MemoryNodes" WHERE concept = 'v1:identity:approvalLink' AND "createdAt" > now() - interval '90 days'`,
		`DELETE FROM "MemoryNodes" WHERE concept = 'v1:identity:approvalLink' AND "createdAt" > now() - interval '90 days'`,
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept)
			SELECT 'old-link-' || i, now() - interval '200 days' + i * interval '1 millisecond', 'test', '{}', '{"expiresAt": "2020-01-01T00:00:00Z"}', '{}', 'object', 'v1:identity:approvalLink'
			FROM generate_series(1, 100001) i`, compress)
	if link, err := store.TakeApprovalLink(ctx, request); err != nil || link == nil || *link != exampleLink(request) {
		t.Errorf("an old link: %v, %v", link, err)
	}
	run(compress)
	if deleted, err := store.SweepApprovalLinks(ctx, time.Now()); err != nil || deleted < 100001 {
		t.Errorf("the sweep of old links: %d, %v", deleted, err)
	}
}
