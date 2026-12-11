package accounts

// internal_origin_db_test.go -- what this package sends the engine under
// internal origin.
//
// The package stamps one statement: the move's audit event, the argument of
// one Execute, handed to nothing else. These tests hold the stamp to that one
// statement, and show that a caller the person gate refuses reaches the engine
// with no statement at all.

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// originRecorder stands in for the engine: it records every statement with
// the origin it arrived under, and answers nothing.
type originRecorder struct {
	mu      sync.Mutex
	stamped []string
	plain   []string
}

func (r *originRecorder) Execute(ctx context.Context, query string) (*memql.ExecuteResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if auth.OriginFromContext(ctx) == auth.OriginInternal {
		r.stamped = append(r.stamped, query)
	} else {
		r.plain = append(r.plain, query)
	}
	return nil, nil
}

func (r *originRecorder) sent() (stamped, plain []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.stamped...), append([]string(nil), r.plain...)
}

// countAudits counts the stamped statements that are the audit event, and
// fails on one that is not.
func countAudits(t *testing.T, stamped []string) (audits int) {
	t.Helper()
	for _, q := range stamped {
		if strings.HasPrefix(q, "mutation createAuditEvent(") {
			audits++
			continue
		}
		t.Errorf("a statement that is not the audit event carried internal origin:\n%s", q)
	}
	return audits
}

func TestMoveStampsOnlyItsAuditEvents(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	rec := &originRecorder{}
	inv := New(func() *bun.DB { return db }, memorynodes.List, nil)
	inv.accountAccess = eng.AccountBulkAccess // as the plug-in wires it
	m := NewMoves(inv, rec, eng, nil)
	g := f.voyage(t, db, "g", f.a, "stamp")
	rows := []any{map[string]any{"concept": harborVoyage, "id": g}}

	// A caller the person gate refuses reaches the engine with nothing.
	_, err := m.handleRowsMove(mvPAT(f.owner), map[string]any{"rows": rows, "toAccountId": f.b}, 0)
	require.Error(t, err)
	require.True(t, auth.IsPersonSessionRequired(err), "%v", err)
	_, err = m.handleConflictLeaveOut(mvPAT(f.owner), map[string]any{"concept": harborVoyage, "rowId": g, "conflict": "several_accounts"}, 0)
	require.Error(t, err)
	require.True(t, auth.IsPersonSessionRequired(err), "%v", err)
	stamped, plain := rec.sent()
	require.Empty(t, stamped)
	require.Empty(t, plain)
	require.Equal(t, f.a, mvNewestAccount(t, db, g))

	// A preview is no act and writes no event.
	_, err = m.handleRowsMove(mvPerson(f.owner), map[string]any{"rows": rows, "toAccountId": f.b, "preview": true}, 0)
	require.NoError(t, err)
	stamped, _ = rec.sent()
	require.Empty(t, stamped, "a preview wrote an audit event")

	// A person's move writes one, and it is the only statement under the stamp.
	_, err = m.handleRowsMove(mvPerson(f.owner), map[string]any{"rows": rows, "toAccountId": f.b, "note": "why"}, 0)
	require.NoError(t, err)
	require.Equal(t, f.b, mvNewestAccount(t, db, g))
	stamped, _ = rec.sent()
	require.Equal(t, 1, countAudits(t, stamped), "%v", stamped)
}

func TestMoveRefusesANoteLongerThanItsLimit(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	g := f.voyage(t, db, "g", f.a, "note")
	rows := []any{map[string]any{"concept": harborVoyage, "id": g}}

	// The note is stored once with every row moved, so its length is bounded
	// before anything is read. Counted in characters, not bytes.
	atLimit := strings.Repeat("é", moveNoteMax)
	for _, preview := range []bool{true, false} {
		_, err := mvCall(mvPerson(f.owner), eng, "accountRowsMove",
			map[string]any{"rows": rows, "toAccountId": f.b, "note": atLimit + "x", "preview": preview})
		require.Error(t, err, "preview=%v", preview)
		require.Contains(t, err.Error(), "A note is at most")
	}
	require.Equal(t, f.a, mvNewestAccount(t, db, g))
	require.Empty(t, mvLedger(t, db, g))

	mvMust(t, mvPerson(f.owner), eng, "accountRowsMove", map[string]any{"rows": rows, "toAccountId": f.b, "note": atLimit})
	require.Equal(t, f.b, mvNewestAccount(t, db, g))
}
