package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// FOLLOWERS FOLLOW, AGAINST REAL TABLES (account_follow.go, and the follow and
// re-apply rules of account_assignment_rules.go).
//
// A goal is moved through the governed move, which records the change and asks
// the job for full passes of the kinds below a goal. The job is then called as
// the runner calls it until those passes have finished. Postgres-gated like
// their neighbours.

// recordingEngine is an engine that records accounts, put back when the test ends.
func recordingEngine(t *testing.T) (*MemQLEngine, *bun.DB) {
	t.Helper()
	engine, db, _ := readMergeTestEngine(t)
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(context.Background(), db, order))
	return engine, db
}

// progressXmins is each progress row's xmin: a row any statement updated has a
// new one.
func progressXmins(t *testing.T, db *bun.DB) map[string]string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT concept, xmin::text FROM account_assignment_progress`)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var concept, xmin string
		require.NoError(t, rows.Scan(&concept, &xmin))
		out[concept] = xmin
	}
	return out
}

func changeRecordsFor(t *testing.T, db *bun.DB, id string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT from_account || '>' || to_account FROM account_follow_tasks
		WHERE parent_id = ? ORDER BY id`, id)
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
