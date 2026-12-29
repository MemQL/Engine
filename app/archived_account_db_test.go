package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// goesOnFor names what is active of a client's account: its groups, and the places in them.
func (n *ruleNode) goesOnFor(t *testing.T, client string) (active []string) {
	t.Helper()
	for _, kind := range []string{groupKind, membershipKind} {
		for id, row := range n.stored(t, kind) {
			if account, _ := row["accountId"].(string); memqlengine.BareShortId(account) == client && row["status"] == groups.StatusActive {
				active = append(active, id)
			}
		}
	}
	return active
}

// manages has somebody change something in a client's account.
func (p *rulePerson) manages(t *testing.T, client, operation string, args map[string]any) {
	t.Helper()
	args["accountId"], args["operation"] = client, operation
	args["revision"] = p.oneRow(t, fmt.Sprintf("builtin accountAccess(accountId: %q)", client))["revision"]
	got := p.overTheStream(t, rendered("builtin", "accountAccessUpdate", args))
	require.Empty(t, got.refused, operation)
}

// ofItsOwn runs a test again in a process of its own while the tests after it go on, and
// says whether this is the other one. All nodes of a process together may run so many
// automations in a minute and no more, so a test that waits for one has a process to
// itself. One that waits for a token to end has one too, and keeps no other test waiting.
// Where it is skipped there, because no database can be reached, it is skipped here.
func ofItsOwn(t *testing.T) (other bool) {
	t.Helper()
	const env = "MEMQL_TEST_PROCESS_OF"
	if os.Getenv(env) == t.Name() {
		return false
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), env+"="+t.Name())
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	require.NoError(t, cmd.Start())
	t.Parallel() // the tests after this one go on
	err := cmd.Wait()
	said := ofTheLog.ReplaceAllString(out.String(), "")
	require.NoError(t, err, said)
	if strings.Contains(said, "--- SKIP: "+t.Name()+" (") {
		t.Skip(said)
	}
	require.Contains(t, said, "--- PASS: "+t.Name()+" (")
	return true
}

// AN ACCOUNT THAT IS ARCHIVED LEAVES NOBODY ANYTHING.
//
// A client's account has an owner, a manager and a member. The manager has made a group
// in it, put the member in, and given the group a right that the member has by nothing
// else. Then the account is archived, which is all that anybody does: the node ends the
// account's groups by itself, the one that goes with the account and the one that was
// made in it, and everybody's place in them. The member has the right no more.
func TestAnArchivedAccountLeavesNobodyAnything(t *testing.T) {
	if ofItsOwn(t) {
		return
	}
	rolesDecide(t)
	const client, right = "client", "app:cluster/automations"
	n := startRuleNode(t)
	owner, member := n.someone(t, "viewer"), n.someone(t, "user")
	n.owns(t, owner.user, client)
	_, err := n.app.engine.Execute(groups.SystemActorContext(context.Background()), rendered("builtin", "groupEnsureForAccount", map[string]any{"accountId": client}))
	require.NoError(t, err)
	own := groups.AccountGroupID(client)
	for user, as := range map[string]auth.AccountRole{n.admin.user: auth.AccountAdmin, member.user: auth.AccountMember} {
		payload, err := json.Marshal(map[string]any{"groupId": groupKind + ":" + own, "userId": user, "accountId": client, "ownerUserId": "", "origin": "added",
			"status": "active", "organizationRole": string(as), "addedBy": memqlengine.BareShortId(owner.user), "clientApprovedBy": memqlengine.BareShortId(owner.user)})
		require.NoError(t, err)
		_, err = n.db.NewInsert().Model(&concept.MemoryNode{
			ID: membershipKind + ":" + groups.MembershipID(own, user), Concept: membershipKind, Type: concept.NodeTypeObject, CreatedAt: time.Now(),
			CreatedBy: "system:test", Schema: json.RawMessage(`{}`), Payload: payload,
		}).Exec(context.Background())
		require.NoError(t, err)
	}
	n.app.engine.InvalidateCacheForConcept(membershipKind)

	n.admin.manages(t, client, "createGroup", map[string]any{"name": "Team"})
	var team string
	for id, row := range n.stored(t, groupKind) {
		if row["name"] == "Team" {
			team = memqlengine.BareShortId(id)
		}
	}
	require.NotEmpty(t, team)
	n.admin.manages(t, client, "groupMembers", map[string]any{"groupId": team, "userIds": []string{memqlengine.BareShortId(member.user)}})
	require.False(t, member.may(t, "read", right))
	given, reply := decided(t, n.admin.overHTTP(t, rendered("builtin", "grantSet", map[string]any{
		"subjectKind": "group", "subjectId": team, "verb": "read", "resourceType": right, "effect": "allow"})))
	require.True(t, given, "%v", reply)
	require.True(t, member.may(t, "read", right), "what their group was given")
	require.Len(t, n.goesOnFor(t, client), 6, "two groups, three people in the one and the member in the other")

	require.Empty(t, n.owner.overTheStream(t, rendered("mutation", "archiveClientAccount", map[string]any{"accountId": client})).refused)
	until(t, func() string { return strings.Join(n.goesOnFor(t, client), ", ") })
	require.False(t, member.may(t, "read", right), "what their group was given")
}
