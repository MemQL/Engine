package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// WHOEVER SUSPENDS SOMEBODY TAKES THEM OUT OF THEIR GROUPS, AND WITHDRAWS WHAT THEY
// WERE INVITED TO.
//
// Three administrators ask a node about a person of each role below the owner, over
// the stream and over HTTP in turn. They take the person out of a group that belongs
// to no account, out of one in the instance's own account and out of that account,
// and withdraw an invitation to the person's address. Whether the person is suspended
// makes no difference to any answer: whoever outranks them takes them out, and
// whoever lets people in withdraws the invitation.
func TestASuspendedPersonIsTakenOutOfWhatTheyWereIn(t *testing.T) {
	rolesDecide(t)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", "https://identity.example.test")
	n := startRuleNode(t)
	routes := []func(*rulePerson, *testing.T, string) ruleAnswer{(*rulePerson).overTheStream, (*rulePerson).overHTTP}
	administers := func(by *rulePerson, msg *memqlv1.IdentityAdminMsg) {
		t.Helper()
		require.Empty(t, by.administers(t, msg), "the %s", by.role)
	}
	own, team, loose := groups.AccountGroupID(primaryAccount), "a-team-of-the-instance", "a-group-of-no-account"
	waitForStartupRow(t, context.Background(), n.db, "v1:identity:group", own)
	for group, account := range map[string]string{team: primaryAccount, loose: ""} {
		require.NoError(t, groups.NewStore(placerEngine{n.app.engine}).WriteGroup(context.Background(), groups.Group{
			ID: group, Name: group, Kind: groups.KindCustom, AccountID: account, Status: groups.StatusActive}))
	}

	// The place in the instance's own account that goes with a role.
	places := map[string]string{"writer": "member", "admin": "admin", "developer": "developer"}
	asked := 0
	for _, suspended := range []bool{false, true} {
		for _, role := range []string{"writer", "admin", "developer"} {
			for _, by := range []*rulePerson{n.admin, n.developer, n.owner} {
				who := fmt.Sprintf("a person of role %s, suspended=%t, asked by the %s", role, suspended, by.role)
				user := memqlengine.BareShortId(n.person(t, role))
				person := n.stored(t, personKind)[personKind+":"+user]
				email, _ := person["primaryEmail"].(string)
				require.NotEmpty(t, email, who)

				// The owner puts them in, and invites their address.
				is := replyOf(t, n.owner.overTheStream(t, fmt.Sprintf(`builtin accountAccess(accountId: %q)`, primaryAccount)))
				replyOf(t, n.owner.overTheStream(t, rendered("builtin", "accountAccessUpdate", map[string]any{
					"accountId": primaryAccount, "revision": is["revision"], "operation": "members", "userIds": []string{user}, "role": places[role]})))
				has, _ := n.stored(t, personKind)[personKind+":"+user]["role"].(string)
				require.Equal(t, auth.RoleRank(auth.Role(role)), auth.RoleRank(auth.Role(has)), "%s: they are a %s once they are in", who, has)
				for _, group := range []string{team, loose} {
					replyOf(t, n.owner.overTheStream(t, rendered("builtin", "groupMemberAdd", map[string]any{"groupId": group, "userId": user})))
				}
				administers(n.owner, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_IssueUserInvitation{
					IssueUserInvitation: &memqlv1.IssueUserInvitationRequest{Email: email, Role: "reader", AccountId: primaryAccount, AccountRole: "viewer"}}})
				if suspended {
					administers(n.owner, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{
						SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: user, Suspended: true, Reason: "left"}}})
				}

				may := slices.Contains(outranks[role], by.role)
				for group, refusal := range map[string]string{loose: groups.CodeRankNotBelowCaller, team: "account_member_refused"} {
					asked++
					n.takesOut(t, routes[asked%2], by, group, user, may, refusal, who)
				}
				asked++
				n.takesOut(t, routes[asked%2], by, own, user, may, "account_member_refused", who)

				open := rendered("query", "pendingUserInvitations", map[string]any{"search": email})
				found := by.overTheStream(t, open)
				require.Len(t, found.rows, 1, "%s: the invitations to their address: %s", who, found.text)
				administers(by, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_RevokeUserInvitation{
					RevokeUserInvitation: &memqlv1.RevokeUserInvitationRequest{InvitationId: fmt.Sprint(found.rows[0]["id"])}}})
				assert.Empty(t, by.overTheStream(t, open).rows, "%s: the invitations to their address", who)
			}
		}
	}
}

// takesOut has somebody take a person out of a group, and holds the answer and the
// stored membership to whether they may.
func (n *ruleNode) takesOut(t *testing.T, over func(*rulePerson, *testing.T, string) ruleAnswer, by *rulePerson, group, user string, may bool, refusal, who string) {
	t.Helper()
	got := over(by, t, rendered("builtin", "groupMemberRemove", map[string]any{"groupId": group, "userId": user}))
	status := groups.StatusActive
	if may {
		status = groups.StatusRemoved
		assert.Empty(t, got.refused, "%s: out of %s, over %s", who, group, got.route)
	} else {
		assert.Contains(t, got.refused, refusal, "%s: out of %s, over %s", who, group, got.route)
	}
	assert.Equal(t, status, n.stored(t, membershipKind)[membershipKind+":"+group+"-"+user]["status"], "%s: their place in %s", who, group)
}

// administers has somebody ask for one of the things that an administrator does, and gives
// the node's own line about a refusal, nothing where it was done.
func (p *rulePerson) administers(t *testing.T, msg *memqlv1.IdentityAdminMsg) string {
	t.Helper()
	reply := p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: msg}}).GetIdentityAdminResult()
	require.NotNil(t, reply, "%v", msg)
	if reply.GetOk() {
		return ""
	}
	return p.node.reason(t, reply.GetErrorId(), msg.String())
}

// letsIn has somebody lift a person's suspension, and gives what administers does.
func (p *rulePerson) letsIn(t *testing.T, whom *rulePerson) string {
	t.Helper()
	return p.administers(t, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{
		SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: whom.user}}})
}

// isIn says whether somebody's row has them active, and with no suspension left on it.
func (n *ruleNode) isIn(t *testing.T, whom *rulePerson) bool {
	t.Helper()
	row := n.stored(t, personKind)[whom.user]
	in := row["active"] == true
	require.Equal(t, in, fmt.Sprint(cmp.Or(row["suspendedAt"], any(""))) == "", "%v", row)
	return in
}

// WHOEVER IS SUSPENDED LETS NOBODY IN, OVER A STREAM THAT WAS OPEN BEFORE EITHER.
//
// A developer and an admin, or where places decide a manager, are suspended while they are
// connected. Over one stream they
// ask to be let in themselves, and over another to have somebody else let in. Nothing is
// done, and the stream ends. The owner lets them in again, and then they let in whoever
// they stand above.
func TestASuspendedAdministratorLetsNobodyIn(t *testing.T) {
	bothWays(t, aSuspendedAdministratorLetsNobodyIn)
}

func aSuspendedAdministratorLetsNobodyIn(t *testing.T) {
	n := startRuleNode(t)
	them := n.someone(t, "writer")
	n.suspend(t, them, true)
	for _, by := range n.administrators()[1:] {
		another := *by
		another.opensAStream(t)
		n.suspend(t, by, true)
		for _, asks := range []struct{ over, about *rulePerson }{{by, by}, {&another, them}} {
			about := fmt.Sprintf("the %s, about the %s", by.role, asks.about.role)
			assert.Contains(t, asks.over.letsIn(t, asks.about), "nothing was done: account not active", about)
			asks.over.isCutOff(t, about)
			assert.False(t, n.isIn(t, asks.about), about)
		}

		n.suspend(t, by, false)
		by.opensAStream(t)
		assert.Empty(t, by.letsIn(t, them), "the %s, who is in again", by.role)
		assert.True(t, n.isIn(t, them), "the %s let them in", by.role)
		n.suspend(t, them, true)
	}
}

// SOMEBODY COMES BACK ONCE THE DELETION OF THEIR ACCOUNT IS CALLED OFF.
//
// What deletes accounts passes over whoever is suspended. A deletion that they asked for
// before that would be carried out in the night after they are let in, so they are not let
// in while it is pending. Then the sign-in that they had works as before.
func TestSomebodyIsLetInOnceTheirDeletionIsCalledOff(t *testing.T) {
	bothWays(t, somebodyIsLetInOnceTheirDeletionIsCalledOff)
}

func somebodyIsLetInOnceTheirDeletionIsCalledOff(t *testing.T) {
	n := startRuleNode(t)
	them := n.someone(t, "writer")
	n.change(t, them.user, map[string]any{"deletionScheduledAt": time.Now().UTC().Format(time.RFC3339)})
	n.suspend(t, them, true)
	for _, by := range n.administrators() {
		assert.Contains(t, by.letsIn(t, them), "the deletion of this account is pending and would be carried out, so call it off first", "the %s", by.role)
		assert.False(t, n.isIn(t, them), "the %s", by.role)
	}

	got := n.admin.overTheStream(t, rendered("builtin", "cancelUserDeletion", map[string]any{"userId": them.user}))
	require.Empty(t, got.refused, got.text)
	require.Empty(t, n.admin.letsIn(t, them))
	assert.True(t, n.isIn(t, them))
	them.opensAStream(t)
	for _, got := range them.everyRoute(t, "query currentUser()") {
		assert.Empty(t, got.refused, "over %s", got.route)
	}
}
