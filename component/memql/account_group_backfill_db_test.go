package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// The pass at start gives every active account its group, and ends the groups of every
// account that is archived. It reads the accounts as the server, because no query that
// lists them all is a client's to call, and it asks for each one: the oldest too, of more
// than one answer has. The groups themselves are the groups integration's to make and to
// end, which this engine runs without, so each asking comes back as the account's own
// failure.
func TestTheSweepAtStartAsksForEveryAccountsGroup(t *testing.T) {
	eng, db, _ := sharedReadMergeEngine(t)
	ctx := context.Background()
	account := "v1:accounts:account:" + uniqueSuffix("group-sweep")
	t.Cleanup(func() {
		_, _ = db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where("id LIKE ?", account+"-%").Exec(context.Background())
	})
	const each = 501
	begins, ends := map[string]bool{}, map[string]bool{}
	var rows []*memorynodes.MemoryNode
	for i := range each {
		for status, asked := range map[string]map[string]bool{"active": begins, "archived": ends} {
			id := fmt.Sprintf("%s-%s-%d", account, status, i)
			asked[id] = true
			payload, err := json.Marshal(map[string]any{"name": "An account of long ago", "status": status})
			require.NoError(t, err)
			rows = append(rows, &memorynodes.MemoryNode{ID: id, Concept: "v1:accounts:account", CreatedBy: "group-sweep-test",
				CreatedAt: time.Date(2024, 1, 1, 0, 0, i, 0, time.UTC), Payload: payload})
		}
	}
	_, err := db.NewInsert().Model(&rows).Exec(ctx)
	require.NoError(t, err)

	report, err := eng.SeedMaterializer().reconcileAccountGroups(ctx)
	require.NoError(t, err)
	require.GreaterOrEqual(t, report.Scanned, each)
	for _, failed := range report.Errors {
		if !strings.Contains(failed, account) {
			continue
		}
		_, id, _ := strings.Cut(failed, " of ")
		id, why, _ := strings.Cut(id, ": ")
		switch {
		case strings.Contains(why, "groupEnsureForAccount"):
			require.True(t, begins[id], failed)
			delete(begins, id)
		case strings.Contains(why, "groupArchiveForAccount"):
			require.True(t, ends[id], failed)
			delete(ends, id)
		default:
			require.Fail(t, failed)
		}
	}
	require.Empty(t, begins, "accounts whose group nobody asked for")
	require.Empty(t, ends, "archived accounts whose groups nobody asked to end")
}
