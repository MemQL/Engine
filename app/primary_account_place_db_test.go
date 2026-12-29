package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// ownRole is a role the owner makes for the instance, once the node answers by it.
func (n *ruleNode) ownRole(t *testing.T, slug string, rank int) {
	t.Helper()
	made, reply := decided(t, n.owner.overTheStream(t, rendered("builtin", "roleCreate", map[string]any{
		"slug": slug, "name": slug, "rank": rank, "grants": []any{map[string]any{"verb": "read", "resource": "data"}}})))
	require.True(t, made, "%v", reply)
	require.Eventually(t, func() bool { return auth.RoleRank(auth.Role(slug)) == rank }, patient, 10*time.Millisecond, "the node has not read the role %s", slug)
}

// setsRole has somebody change a person's role on the people page, and answers
// why it was refused.
func (p *rulePerson) setsRole(t *testing.T, user, role string) (refused string) {
	t.Helper()
	did := p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: &memqlv1.IdentityAdminMsg{
		Request: &memqlv1.IdentityAdminMsg_SetUserRole{SetUserRole: &memqlv1.SetUserRoleRequest{UserId: user, Role: role}}}}}).GetIdentityAdminResult()
	require.NotNil(t, did)
	if did.GetOk() {
		return ""
	}
	return p.node.reason(t, did.GetErrorId(), "a change of the role")
}

// changesPlaces has somebody change the people of the primary account.
func (p *rulePerson) changesPlaces(t *testing.T, args map[string]any, users ...string) ruleAnswer {
	t.Helper()
	is := p.node.stored(t, "v1:accounts:account")["v1:accounts:account:"+primaryAccount]
	args["accountId"], args["revision"], args["userIds"] = primaryAccount, is["accessRevision"], users
	return p.overHTTP(t, rendered("builtin", "accountAccessUpdate", args))
}

// rolesGiven is what the log says of a person's role, oldest first: who changed it,
// as what, and from which to which.
func (n *ruleNode) rolesGiven(t *testing.T, user string) []string {
	t.Helper()
	var entries []concept.MemoryNode
	require.NoError(t, n.db.NewSelect().Model(&entries).Where("concept = ?", "v1:identity:auditEvent").
		Where("payload->>'action' = ? AND payload->>'targetId' = ? AND payload->>'outcome' = ?", "user_role_changed", user, "success").
		OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
	given := make([]string, 0, len(entries))
	for _, entry := range entries {
		var is struct {
			ActorUserID, ActorRole string
			Detail                 struct{ OldRole, NewRole string }
		}
		require.NoError(t, json.Unmarshal(entry.Payload, &is))
		given = append(given, fmt.Sprintf("%s, %s: %s to %s", is.ActorUserID, is.ActorRole, is.Detail.OldRole, is.Detail.NewRole))
	}
	return given
}

// A PLACE IN THE PRIMARY ACCOUNT IS CHANGED BY WHOEVER MAY CHANGE THE ROLE.
//
// The instance has three roles of its own: one below an administrator, one
// between them and a developer, and one above a developer. Somebody who has one is
// in the primary account and in a group of it. Their place is changed, and they are
// put into the group and taken out of it and of the account, by whoever ranks above
// them and by nobody else, whether they are suspended or not. The log has every role
// that was changed, there and on the people page, and nothing of what was refused.
func TestAPlaceInThePrimaryAccountIsChangedByWhomeverTheRoleIsBelow(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	waitForStartupRow(t, context.Background(), n.db, "v1:identity:group", groups.AccountGroupID(primaryAccount))
	own, team := groups.AccountGroupID(primaryAccount), "a-team-of-the-instance"
	require.NoError(t, groups.NewStore(placerEngine{n.app.engine}).WriteGroup(context.Background(), groups.Group{
		ID: team, Name: team, Kind: groups.KindCustom, AccountID: primaryAccount, Status: groups.StatusActive}))

	above := map[string][]string{"lead": {"admin", "developer", "owner"}, "head": {"developer", "owner"}, "partner": {"owner"}}
	for role, rank := range map[string]int{"lead": 150, "head": 250, "partner": 350} {
		n.ownRole(t, role, rank)
	}
	inTheGroup := func(statement string) func(*rulePerson, *testing.T, string) ruleAnswer {
		return func(by *rulePerson, t *testing.T, user string) ruleAnswer {
			return by.overTheStream(t, rendered("builtin", statement, map[string]any{"groupId": team, "userId": user}))
		}
	}
	for role, may := range above {
		for _, by := range []*rulePerson{n.admin, n.developer, n.owner} {
			for _, suspended := range []bool{false, true} {
				who := fmt.Sprintf("somebody whose role is %s, suspended=%t, by the %s", role, suspended, by.role)
				user := memqlengine.BareShortId(n.person(t, "writer"))
				replyOf(t, n.owner.changesPlaces(t, map[string]any{"operation": "members", "role": "member"}, user))
				replyOf(t, inTheGroup("groupMemberAdd")(n.owner, t, user))
				require.Empty(t, n.owner.setsRole(t, user, role), who)
				given := []string{fmt.Sprintf("%s, owner: user to %s", n.owner.user, role)}
				if suspended {
					n.change(t, user, map[string]any{"active": false})
				}

				type act struct {
					what  string
					does  func(*rulePerson, *testing.T, string) ruleAnswer
					after string // the role on their row when it is done
				}
				acts := []act{
					{"out of the group", inTheGroup("groupMemberRemove"), role},
					{"into the group", inTheGroup("groupMemberAdd"), role},
					{"another place", func(by *rulePerson, t *testing.T, user string) ruleAnswer {
						return by.changesPlaces(t, map[string]any{"operation": "members", "role": "member"}, user)
					}, "user"},
					{"out of the account", func(by *rulePerson, t *testing.T, user string) ruleAnswer {
						return by.overHTTP(t, rendered("builtin", "groupMemberRemove", map[string]any{"groupId": own, "userId": user}))
					}, "viewer"},
				}
				if suspended { // who is given no place
					acts = []act{acts[0], acts[3]}
				}
				is := role
				for _, act := range acts {
					got := act.does(by, t, user)
					after := role
					if slices.Contains(may, by.role) {
						after = act.after
						assert.Empty(t, got.refused, "%s: %s", who, act.what)
					} else {
						assert.Contains(t, got.refused, "account_member_refused", "%s: %s", who, act.what)
					}
					assert.Equal(t, after, n.stored(t, personKind)[personKind+":"+user]["role"], "%s: %s: the role on their row", who, act.what)
					if after != is {
						given = append(given, fmt.Sprintf("%s, %s: %s to %s", by.user, by.role, is, after))
						is = after
					}
				}
				assert.Equal(t, given, n.rolesGiven(t, user), "%s: what the log says of their role", who)
				in := map[bool]string{true: groups.StatusRemoved, false: groups.StatusActive}[slices.Contains(may, by.role)]
				for _, group := range []string{own, team} {
					assert.Equal(t, in, n.stored(t, membershipKind)[membershipKind+":"+group+"-"+user]["status"], "%s: their place in %s at the end", who, group)
				}
			}
		}
	}
}

// WHOEVER COMES WITH A BADGE CHANGES NOTHING ABOUT WHO MAY DO WHAT.
//
// The owner holds their badge to a terminal, a writer's and a developer's. On the stream
// that the terminal has open, and over HTTP, they give nobody a place or a role, hand
// nothing on and make no person: they are told to sign in as themselves. They read who
// is in the account where the terminal's role does, and change their own name.
func TestWhoeverComesWithABadgeChangesNothingAboutWhoMayDoWhat(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	waitForStartupRow(t, context.Background(), n.db, "v1:identity:group", groups.AccountGroupID(primaryAccount))
	member := memqlengine.BareShortId(n.person(t, "writer"))
	replyOf(t, n.owner.changesPlaces(t, map[string]any{"operation": "members", "role": "member"}, member))
	account := func() map[string]any {
		return n.stored(t, "v1:accounts:account")["v1:accounts:account:"+primaryAccount]
	}
	change := func(args map[string]any) string {
		args["accountId"], args["revision"] = primaryAccount, account()["accessRevision"]
		return rendered("builtin", "accountAccessUpdate", args)
	}
	owner := memqlengine.BareShortId(n.owner.user)
	for terminal, badge := range map[string]*rulePerson{"writer": n.someone(t, "writer"), "developer": n.someone(t, "developer")} {
		grant, _, err := n.cluster.issuer.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{
			UserId: n.owner.user, RoleCeiling: terminal, BadgeIdentityId: "v1:identity:identity:a-badge"}, time.Now().UTC())
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), patient)
		require.NoError(t, badge.conn.Dispatcher().RotateAuth(ctx, grant))
		cancel()
		badge.first = grant

		was, people := account(), len(n.stored(t, personKind))
		for what, statement := range map[string]string{
			"a place":           change(map[string]any{"operation": "members", "role": "admin", "userIds": []string{member}}),
			"out of the group":  rendered("builtin", "groupMemberRemove", map[string]any{"groupId": groups.AccountGroupID(primaryAccount), "userId": member}),
			"the whole account": change(map[string]any{"operation": "transfer", "userId": member}),
			"a role":            rendered("builtin", "roleCreate", map[string]any{"slug": "by-badge", "name": "by-badge", "rank": 150}),
		} {
			for _, got := range badge.everyRoute(t, statement) {
				assert.Contains(t, got.refused, auth.PersonSessionRequired, "at a terminal of %s, %s: %s", terminal, got.route, what)
				assert.Contains(t, got.text, auth.PersonSessionRequired, "at a terminal of %s, %s: %s: what the client is told", terminal, got.route, what)
			}
		}
		for _, got := range badge.everyRoute(t, rendered("mutation", "createUser", n.withARole(t, map[string]any{
			"userId": "by-badge", "displayName": "By a badge", "primaryEmail": "by-badge@example.test", "role": "viewer"}))) {
			assert.NotEmpty(t, got.refused, "at a terminal of %s, %s: a person", terminal, got.route)
		}
		assert.Equal(t, was, account())
		assert.Len(t, n.stored(t, personKind), people)
		assert.Equal(t, "user", n.stored(t, personKind)[personKind+":"+member]["role"])

		for _, got := range badge.everyRoute(t, rendered("builtin", "accountAccess", map[string]any{"accountId": primaryAccount})) {
			if terminal == "writer" {
				assert.Contains(t, got.refused, "account_access_refused", "at a terminal of %s, %s: who is in the account", terminal, got.route)
				continue
			}
			assert.Empty(t, got.refused, "at a terminal of %s, %s: who is in the account", terminal, got.route)
		}
		name := "Named at a terminal of " + terminal
		require.Empty(t, badge.overTheStream(t, rendered("mutation", "updateMyName", map[string]any{"firstName": "Named", "displayName": name})).refused)
		assert.Equal(t, name, n.stored(t, personKind)[personKind+":"+owner]["displayName"])
	}
}

// WHAT SOMEBODY IS IN THE PRIMARY ACCOUNT IS THE ROLE ON THEIR ROW.
//
// The owner has made somebody an administrator of the primary account, and somebody
// else a developer of it, and then gives them a writer's or a reader's role on the
// people page. The account lists them as that. What they ask about its people is
// refused, and carried out for an administrator.
func TestWhatSomebodyIsInThePrimaryAccountIsTheRoleOnTheirRow(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	waitForStartupRow(t, context.Background(), n.db, "v1:identity:group", groups.AccountGroupID(primaryAccount))
	team := "a-team-of-the-instance"
	require.NoError(t, groups.NewStore(placerEngine{n.app.engine}).WriteGroup(context.Background(), groups.Group{
		ID: team, Name: team, Kind: groups.KindCustom, AccountID: primaryAccount, Status: groups.StatusActive}))
	reader := memqlengine.BareShortId(n.person(t, "reader"))
	replyOf(t, n.owner.changesPlaces(t, map[string]any{"operation": "members", "role": "viewer"}, reader))
	people := rendered("builtin", "accountAccess", map[string]any{"accountId": primaryAccount})

	for _, was := range []string{"admin", "developer"} {
		for given, shown := range map[string]string{"writer": "member", "reader": "viewer"} {
			who := fmt.Sprintf("somebody who was made a %s of the account, and a %s on the people page", was, given)
			user := memqlengine.BareShortId(n.person(t, "writer"))
			replyOf(t, n.owner.changesPlaces(t, map[string]any{"operation": "members", "role": was}, user))
			require.Empty(t, n.owner.setsRole(t, user, given), who)

			listed := map[string]any{}
			for _, person := range replyOf(t, n.owner.overHTTP(t, people))["people"].([]any) {
				person := person.(map[string]any)
				listed[person["id"].(string)] = person["role"]
			}
			assert.Equal(t, shown, listed[user], "%s is listed as", who)

			they := n.connect(t, given, user)
			for what, does := range map[string]func(*rulePerson, *testing.T) ruleAnswer{
				"who is in the account": func(by *rulePerson, t *testing.T) ruleAnswer { return by.overTheStream(t, people) },
				"somebody into a group": func(by *rulePerson, t *testing.T) ruleAnswer {
					return by.changesPlaces(t, map[string]any{"operation": "groupMembers", "groupId": team}, reader)
				},
				"somebody out of a group": func(by *rulePerson, t *testing.T) ruleAnswer {
					return by.overTheStream(t, rendered("builtin", "groupMemberRemove", map[string]any{"groupId": team, "userId": reader}))
				},
				"another group": func(by *rulePerson, t *testing.T) ruleAnswer {
					return by.changesPlaces(t, map[string]any{"operation": "createGroup", "name": "another"})
				},
				"somebody's place": func(by *rulePerson, t *testing.T) ruleAnswer {
					return by.changesPlaces(t, map[string]any{"operation": "members", "role": "viewer"}, reader)
				},
			} {
				assert.Contains(t, does(they, t).refused, "account_access_refused", "%s: %s", who, what)
				assert.Empty(t, does(n.admin, t).refused, "the administrator: %s", what)
			}
		}
	}
}

// WHOEVER LOSES A ROLE ON THE INSTANCE IS IN THE ORGANIZATION WHAT IT MADE THEM.
//
// The two owner roles are separate, and one person has both. They make somebody an
// administrator on the people page, which the node writes into the organization's
// group by itself, and later a writer again. The organization never took them in, so
// they are in no account, read nothing of it and wait to be placed. Once its owner
// places them they are in it.
func TestWhoeverLosesARoleIsInTheOrganizationWhatItMadeThem(t *testing.T) {
	rolesDecide(t)
	n, ctx := startRuleNode(t), context.Background()
	own := groups.AccountGroupID(primaryAccount)
	waitForStartupRow(t, ctx, n.db, "v1:identity:group", own)
	require.NoError(t, groups.New(placerEngine{n.app.engine}, nil).ConfigureSelfAccount(groups.SystemActorContext(ctx), "Example", n.owner.user))
	require.NoError(t, n.app.engine.SeparateOwnership(ctx, func(context.Context, *sql.Tx) error { return nil }))

	user := memqlengine.BareShortId(n.person(t, "writer"))
	require.Empty(t, n.owner.setsRole(t, user, "admin"))
	// What the node's automation does when it hears of it, and what writes nobody twice.
	// It is not waited for: a process starts an automation only so often in a minute, and
	// every node that the tests of this package start counts. That a node hears of it is
	// asked in component/automations/steps (operator_organization_db_test.go).
	_, err := n.app.engine.Execute(groups.SystemActorContext(ctx), rendered("builtin", "groupEnsureOperatorMembership", map[string]any{"userId": user}))
	require.NoError(t, err)
	require.Equal(t, groups.StatusActive, n.stored(t, membershipKind)[membershipKind+":"+own+"-"+user]["status"])
	require.Empty(t, n.owner.setsRole(t, user, "writer"))

	they := n.connect(t, "writer", user)
	is := func() string {
		t.Helper()
		in := replyOf(t, they.overHTTP(t, rendered("builtin", "myAccounts", nil)))["accounts"].([]any)
		read := they.overTheStream(t, rendered("query", "clientAccountById", map[string]any{"accountId": primaryAccount}))
		waits := n.owner.overHTTP(t, rendered("builtin", "accountlessPeople", nil))
		require.Empty(t, read.refused+waits.refused)
		return fmt.Sprintf("in %d accounts, reads %d, waits %t", len(in), len(read.rows), strings.Contains(waits.text, user))
	}
	require.Equal(t, "in 0 accounts, reads 0, waits true", is())
	replyOf(t, n.owner.changesPlaces(t, map[string]any{"operation": "members", "role": "member"}, user))
	require.Equal(t, "in 1 accounts, reads 1, waits false", is())
}
