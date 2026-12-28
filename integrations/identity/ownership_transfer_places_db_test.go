package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	componentAuth "github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/memql"
)

// badge is a row of the leaver's of the kind that comes first.
func (c transferCast) badge(t *testing.T, name, account string) string {
	return c.row(t, badgeConcept, name+"-"+c.s, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "label": name, "accountId": account,
	})
}

func detailOf(t *testing.T, entry map[string]any) map[string]any {
	t.Helper()
	detail, _ := entry["detail"].(map[string]any)
	require.NotNil(t, detail)
	return detail
}

func asJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	require.NoError(t, err)
	return string(encoded)
}

// Where places decide, rows of a personal kind stay with whoever they are of. They are
// counted, and nothing says which they are.
func TestATransferLeavesPersonalRowsAndCountsThem(t *testing.T) {
	c := newTransferCast(t)
	badge, sheet := c.badge(t, "self-badge", "self"), c.sheet(t, "self-sheet", "self")
	bins := []string{c.bin(t, "first-bin", "self"), c.bin(t, "second-bin", "self")}
	memql.RegisterPersonal(binConcept)
	t.Cleanup(func() { memql.UnregisterShown(binConcept) })
	standings, grants := componentAuth.InstalledStandingSource(), componentAuth.InstalledGrantSource()
	c.eng.InstallGrantResolution()
	t.Cleanup(func() { componentAuth.SetStandingSource(standings); componentAuth.SetGrantSource(grants) })
	t.Cleanup(componentAuth.SetPlacesDecide(true))

	i := NewIdentityIntegrationWithEngine(c.eng, func() *bun.DB { return c.db }, nil)
	nodes, err := i.handleTransferRowOwnership(personCall(c.owner, componentAuth.RoleOwner), map[string]any{"fromUserId": c.leaver, "toUserId": c.heir}, 0)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, c.heir, c.storedOwner(t, badge))
	require.Equal(t, c.heir, c.storedOwner(t, sheet), "the row after the personal ones")
	var answer map[string]any
	require.NoError(t, json.Unmarshal(nodes[0].Payload, &answer))
	const left = `[{"concept": "v1:handover:bin", "reason": "personal", "count": 2}]`
	require.EqualValues(t, 2, answer["moved"])
	require.JSONEq(t, left, asJSON(t, answer["skipped"]))

	entries := c.auditEntries(t)
	require.Len(t, entries, 1)
	require.Equal(t, "success", entries[0]["outcome"])
	detail := detailOf(t, entries[0])
	require.JSONEq(t, left, asJSON(t, detail["skipped"]))
	require.EqualValues(t, 2, detail["skippedCount"])
	require.EqualValues(t, 2, detail["personalCount"])
	require.NotEmpty(t, detail["skippedReason"])
	for _, bin := range bins {
		require.Equal(t, c.leaver, c.storedOwner(t, bin))
		require.NotContains(t, string(nodes[0].Payload)+asJSON(t, entries), bareTail(bin))
	}
}

// stoppingEngine does something of its own in place of the write to one row.
type stoppingEngine struct {
	memql.IntegrationEngineAccess
	at      string
	instead func(ctx context.Context, query string) (*memql.ExecuteResult, error)
}

func (s *stoppingEngine) Execute(ctx context.Context, query string) (*memql.ExecuteResult, error) {
	if strings.HasPrefix(query, "insert(") && strings.Contains(query, s.at) {
		return s.instead(ctx, query)
	}
	return s.IntegrationEngineAccess.Execute(ctx, query)
}

// However a transfer stops in the middle, an audit entry has what moved before.
func TestATransferThatStopsLeavesAnEntryOfWhatMoved(t *testing.T) {
	broken := errors.New("the row store is not answering")
	gone := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	require.NoError(t, gone.Close())
	for name, stop := range map[string]struct {
		written    bool // the row at which it stops was written
		unreadable bool // and nobody can say whether
		leaves     bool // whoever asked has left
	}{
		"the write fails":                       {},
		"the write fails after it was stored":   {written: true},
		"whoever asked has left":                {leaves: true},
		"what was written cannot be read again": {written: true, unreadable: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := newTransferCast(t)
			badge, bin, sheet := c.badge(t, "self-badge", "self"), c.bin(t, "self-bin", "self"), c.sheet(t, "self-sheet", "self")
			ctx, leave := context.WithCancel(personCall(c.owner, componentAuth.RoleOwner))
			defer leave()
			db := c.db
			engine := &stoppingEngine{IntegrationEngineAccess: c.eng, at: bin, instead: func(ctx context.Context, query string) (*memql.ExecuteResult, error) {
				if stop.written {
					if _, err := c.eng.Execute(ctx, query); err != nil {
						return nil, err
					}
				}
				if stop.unreadable {
					db = gone
				}
				if stop.leaves {
					leave()
				}
				return nil, broken
			}}
			i := NewIdentityIntegrationWithEngine(engine, func() *bun.DB { return db }, nil)
			_, err := i.handleTransferRowOwnership(ctx, map[string]any{"fromUserId": c.leaver, "toUserId": c.heir}, 0)
			require.ErrorIs(t, err, broken)
			require.Equal(t, c.leaver, c.storedOwner(t, sheet), "it went on")

			rows := []transferRow{moved(badgeConcept, badge)}
			if stop.written && !stop.unreadable {
				rows = append(rows, moved(binConcept, bin))
			}
			entries := c.auditEntries(t)
			require.Len(t, entries, 1)
			require.Equal(t, "failure", entries[0]["outcome"])
			require.Equal(t, "stopped", entries[0]["failureReason"])
			detail := detailOf(t, entries[0])
			require.JSONEq(t, asJSON(t, rows), asJSON(t, detail["rows"]))
			require.EqualValues(t, len(rows), detail["rowCount"])
			require.Equal(t, map[string]any{"concept": binConcept, "rowId": bin}, detail["stoppedAt"])
			require.Equal(t, stop.unreadable, detail["stoppedAtUnknown"] == true)
			require.NotContains(t, asJSON(t, entries), broken.Error())
		})
	}
}
