package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// THE ASSIGNMENT OF EXISTING ROWS, AGAINST REAL TABLES (account_assignment.go).
//
// Every fixture row is written straight into the node table with no accountId,
// the shape of a row the stamp never saw, and the job is then run the
// way the runner runs it, call after call, until every concept has finished a
// pass. The assertions are the exact account of every fixture row, the conflicts
// recorded, and the rows the job must not touch.
//
// The job walks every engine-managed concept of the database, so rows other
// tests in this package left behind are assigned too. That is the job doing
// what it does; the assertions name only this file's rows. Postgres-gated like
// their neighbours.

// newestPayload is the newest version's payload of one row.
func newestPayload(t *testing.T, db *bun.DB, id string) map[string]any {
	t.Helper()
	var raw []byte
	require.NoError(t, db.QueryRowContext(context.Background(),
		`SELECT payload FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`, id).Scan(&raw))
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func TestAccountAssignmentIndexHasItsDefinition(t *testing.T) {
	_, db, _ := readMergeTestEngine(t)
	var def string
	require.NoError(t, db.QueryRowContext(context.Background(),
		`SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_memorynodes_account'`).Scan(&def))
	require.Equal(t, fmt.Sprintf(`CREATE INDEX idx_memorynodes_account ON public."MemoryNodes" USING btree (((payload ->> 'accountId'::text)), concept) WHERE %s`,
		`(((payload ->> 'accountId'::text) IS NOT NULL) AND ((payload ->> 'accountId'::text) <> ''::text))`), def)
}
