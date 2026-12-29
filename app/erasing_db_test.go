package app

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A NODE ERASES NOBODY AS IT STARTS, and only once its first time is over.
func TestANodeErasesNobodyAsItStarts(t *testing.T) {
	n := newStandingNode(t, newStandingCluster(t))
	user := n.person(t, "viewer")
	for concept, row := range map[string][2]string{
		"v1:accounts:account":         {"self", `{"name": "Ours", "status": "active", "ownerUserId": "somebody"}`},
		"v1:identity:groupMembership": {"acct-self-gone", `{"groupId": "acct-self", "accountId": "self", "userId": "` + user + `", "status": "removed", "origin": "added"}`},
	} {
		at := time.Now().UTC().Truncate(time.Microsecond)
		_, err := n.db.ExecContext(t.Context(), `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept) VALUES (?, ?, 'test', '{}', ?::jsonb, ?)`, concept+":"+row[0], at, row[1], concept)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := n.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ? AND "createdAt" = ?`, concept+":"+row[0], at)
			require.NoError(t, err)
		})
	}
	n.change(t, user, map[string]any{"active": false, "removedAt": time.Now().Add(-40 * 24 * time.Hour).UTC().Format(time.RFC3339Nano)})
	// What was stored of them before the removal is older than it.
	const columns = `id, "createdBy", schema, payload, metadata, "type", concept, provenance`
	_, err := n.db.ExecContext(t.Context(), `WITH gone AS (DELETE FROM "MemoryNodes" WHERE id = ? AND coalesce(payload->>'removedAt', '') = '' RETURNING *)
		INSERT INTO "MemoryNodes" ("createdAt", `+columns+`) SELECT "createdAt" - interval '41 days', `+columns+` FROM gone`, user)
	require.NoError(t, err)
	erased := func() bool {
		var erased bool
		require.NoError(t, n.db.QueryRowContext(t.Context(), `SELECT payload->>'primaryEmail' = '' AND payload->>'erasedAt' <> '' FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`, user).Scan(&erased))
		return erased
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ended := make(chan struct{})
	go func() { n.app.erasesWhoeverIsDue(ctx, 2*time.Second); close(ended) }()
	time.Sleep(time.Second)
	require.False(t, erased())
	if !assert.Eventually(t, erased, 30*time.Second, 100*time.Millisecond) {
		_, err := n.app.engine.EraseWhoeverIsDue(ctx)
		t.Fatalf("a pass says: %v", err)
	}
	stop()
	<-ended
}
