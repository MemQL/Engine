package groups

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// entriesOf answers what the log holds of account, but for what it has answered before.
func entriesOf(t *testing.T, db *bun.DB, account string) func() []string {
	heard := 0
	return func() (lines []string) {
		t.Helper()
		var stored []string
		require.NoError(t, db.NewRaw(`SELECT payload::text FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' ORDER BY "createdAt"`).Scan(context.Background(), &stored))
		for _, row := range stored[heard:] {
			var entry struct {
				Action, ActorUserID, TargetType, TargetID, Outcome string
				Detail                                             map[string]any
			}
			require.NoError(t, json.Unmarshal([]byte(row), &entry))
			d := entry.Detail
			require.Equal(t, []any{"success", "v1:accounts:account:" + account}, []any{entry.Outcome, d["accountId"]}, row)
			by, _ := d["actor"].(string)
			line := fmt.Sprintf("%s%s: %s", memql.BareShortId(entry.ActorUserID), by, entry.Action)
			if entry.TargetType == auditTargetMembership {
				line += fmt.Sprintf(" %s in %s, by %s", d["userId"], d["groupId"], d["origin"])
				require.Equal(t, MembershipID(d["groupId"].(string), d["userId"].(string)), memql.BareShortId(entry.TargetID), row)
			} else {
				line += fmt.Sprint(" ", d["name"])
				if removed, ends := d["membershipsRemoved"]; ends {
					line += fmt.Sprint(" with ", removed)
				}
			}
			lines = append(lines, line)
		}
		heard = len(stored)
		return lines
	}
}

// TestAPlaceThatNobodyGivesByHandIsInTheLog: somebody comes by the domain of an account or by an
// invitation, and an account ends. The entry names whoever invited them, and otherwise the engine.
func TestAPlaceThatNobodyGivesByHandIsInTheLog(t *testing.T) {
	eng, db := connectionLocalEngine(t, "the log of places")
	i := New(setupDBEngine{eng}, nil)
	ctx := SystemActorContext(context.Background())
	writeJoinAccount(t, eng, "client", "client.test", StatusActive, "verified", true)
	for _, g := range []Group{
		{ID: AccountGroupID("client"), Name: "Client", Kind: KindAccount, AccountID: "client", Status: StatusActive},
		{ID: "team", Name: "Team", Kind: KindCustom, AccountID: "client", Status: StatusActive},
	} {
		require.NoError(t, i.store.WriteGroup(ctx, g))
	}
	said := entriesOf(t, db, "client")

	_, err := i.ApplyDomainJoin(ctx, "by-domain", "by-domain@client.test", true)
	require.NoError(t, err)
	require.Equal(t, []string{"engine: group_member_added by-domain in acct-client, by domain"}, said())
	for range 2 {
		require.NoError(t, i.PlaceInvitedMember(ctx, "team", "invited", "client-owner"))
	}
	require.Equal(t, []string{"client-owner: group_member_added invited in team, by invitation"}, said())

	_, err = eng.Execute(ctx, `mutation archiveClientAccount(accountId: "client")`)
	require.NoError(t, err)
	for range 2 {
		_, _, err = i.ArchiveGroupsForAccount(ctx, "client")
		require.NoError(t, err)
	}
	require.ElementsMatch(t, []string{
		"engine: group_member_removed by-domain in acct-client, by domain", "engine: group_archived Client with 1",
		"engine: group_member_removed invited in team, by invitation", "engine: group_archived Team with 1",
	}, said())
}

// TestWhatTheEngineWritesOfAnAccountsOwnGroupIsInTheLog: the group itself, its name, which goes by the
// account's, and the place of whoever owns the account. In the organization that is also the place of
// whoever helps run the instance. What is there already is neither written nor said again.
func TestWhatTheEngineWritesOfAnAccountsOwnGroupIsInTheLog(t *testing.T) {
	eng, db := connectionLocalEngine(t, "the log of an account's own group")
	i := New(setupDBEngine{eng}, nil)
	ctx := SystemActorContext(context.Background())
	twice := func(call func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error), args map[string]any) {
		t.Helper()
		for range 2 {
			_, err := call(ctx, args, 0)
			require.NoError(t, err)
		}
	}

	writeJoinAccount(t, eng, "client", "", StatusActive, "unverified", false)
	said := entriesOf(t, db, "client")
	twice(i.handleGroupEnsureForAccount, map[string]any{"accountId": "client"})
	require.Equal(t, []string{"engine: group_created client", "engine: group_member_added client-owner in acct-client, by added"}, said())
	_, err := eng.Execute(ctx, `mutation updateClientAccount(accountId: "client", name: "Renamed")`)
	require.NoError(t, err)
	twice(i.handleGroupEnsureForAccount, map[string]any{"accountId": "client"})
	require.Equal(t, []string{"engine: group_updated Renamed"}, said())

	_, err = db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent'`)
	require.NoError(t, err)
	said = entriesOf(t, db, "self")
	for id, role := range map[string]string{"owner": "owner", "developer": "developer"} {
		_, err := eng.Execute(ctx, fmt.Sprintf(`insert("v1:identity:user", id=%q, payload={"displayName":%[1]q, "primaryEmail":"%[1]s@example.test", "role":%[2]q, "active":true})`, id, role))
		require.NoError(t, err)
	}
	twice(i.handleConfigureSelfAccount, map[string]any{"name": "Example", "ownerUserId": "owner"})
	require.Equal(t, []string{"engine: group_created Example", "engine: group_member_added owner in acct-self, by added"}, said())
	twice(i.handleGroupEnsureOperatorMembership, map[string]any{"userId": "developer"})
	require.Equal(t, []string{"engine: group_member_added developer in acct-self, by added"}, said())
}
