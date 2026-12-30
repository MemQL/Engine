package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/memql"
)

// belongs stores a membership of somebody, as an older version left one.
func (n *ruleNode) belongs(t *testing.T, user, account, status string) {
	t.Helper()
	person := memql.BareShortId(user)
	payload, err := json.Marshal(map[string]any{"groupId": groupKind + ":acct-" + account, "userId": personKind + ":" + person,
		"accountId": "v1:accounts:account:" + account, "ownerUserId": "", "origin": "added", "status": status})
	require.NoError(t, err)
	_, err = n.db.NewInsert().Model(&concept.MemoryNode{ID: membershipKind + ":acct-" + account + "-" + person, Concept: membershipKind,
		Type: concept.NodeTypeObject, CreatedAt: time.Now(), CreatedBy: "test", Payload: payload}).Exec(context.Background())
	require.NoError(t, err)
	n.app.engine.InvalidateCacheForConcept(membershipKind)
}

// WHOEVER HAS NO PLACE SIGNS IN AS BEFORE and keeps their own things. Of the organization they
// are shown nothing, each call says why, and nobody on the team is told of them.
func TestWhoeverHasNoPlaceKeepsTheirOwnThings(t *testing.T) {
	n := startRuleNode(t)
	before := auth.SetPlacesDecide(false)
	elsewhere, left := n.person(t, "admin"), n.person(t, "reader")
	before()
	n.belongs(t, elsewhere, "client", "active")
	n.belongs(t, left, "self", "active")
	was := n.connect(t, "reader", left)
	require.Equal(t, "member", was.oneRow(t, "builtin myPermissions()")["place"])
	n.belongs(t, left, "self", "removed")

	for _, p := range []*rulePerson{n.connect(t, "admin", elsewhere), was, n.connect(t, "reader", left)} {
		own := memql.BareShortId(p.user)
		for _, statement := range []string{"query currentUser()", "currentUser()", "builtin myAccounts()",
			"mutation scheduleMyAccountDeletion()", "mutation cancelMyScheduledDeletion()"} {
			for _, answer := range p.everyRoute(t, statement) {
				require.Empty(t, answer.refused, "%s over %s", statement, answer.route)
				if strings.Contains(statement, "currentUser") {
					require.Len(t, answer.rows, 1)
					require.Contains(t, answer.text, own)
				}
			}
		}
		mine := p.oneRow(t, "builtin myAccounts()")
		require.Empty(t, mine["accounts"])

		for _, statement := range []string{"builtin myPermissions()", "builtin teamPeople()", "query activeUsers()", "query recentAuthActivity()",
			"query clientAccounts()", "query currentUser() count", "query passkeysForSelf()",
			fmt.Sprintf("query userById(userId: %q)", n.owner.user), `builtin accountAccess(accountId: "self")`} {
			for _, answer := range p.everyRoute(t, statement) {
				require.NotEmpty(t, answer.refused, "%s over %s: %s", statement, answer.route, answer.text)
			}
		}
		for _, statement := range []string{"builtin myPermissions()", "builtin teamPeople()", "query activeUsers()"} {
			_, err := p.executes(context.Background(), statement)
			require.ErrorContains(t, err, "no_place", statement)
		}
		require.NotContains(t, n.owner.overTheStream(t, "builtin teamPeople()").text, own)
	}
	for _, statement := range []string{"query currentUser()", "builtin teamPeople()"} {
		require.Empty(t, n.owner.overTheStream(t, statement).refused, statement)
	}
}

// WHOEVER HAS NO PLACE MAKES NO BADGE AND NO TOKEN OF AN ACCOUNT, and ends those that they have.
// A badge from before opens nothing at a terminal, and their session is theirs to end.
func TestWhoeverHasNoPlaceMakesNoNewWayIn(t *testing.T) {
	n := startRuleNode(t)
	// Whoever left has no account of the organization any more. The node asks that again when two
	// seconds have passed, and then ends their stream, and they come in again.
	says := func(p *rulePerson, msg *memqlv1.MemqlClientMessage) *memqlv1.MemqlServerMessage {
		ctx, cancel := context.WithTimeout(context.Background(), 3*patient)
		defer cancel()
		reply, err := p.conn.Dispatcher().SendAndWait(ctx, msg)
		if err != nil && strings.Contains(err.Error(), "account_switched") {
			again := n.connect(t, "reader", p.user)
			p.conn, p.signedIn = again.conn, again.signedIn
			return p.send(t, msg)
		}
		require.NoError(t, err)
		return reply
	}
	badge := func(p *rulePerson, number string) *memqlv1.CreateBadgeResult {
		return says(p, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_CreateBadge{CreateBadge: &memqlv1.CreateBadgeMsg{BadgeId: number, Label: "a card"}}}).GetCreateBadgeResult()
	}
	token := func(p *rulePerson, account string) *memqlv1.CreateAccountTokenResult {
		return says(p, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_CreateAccountToken{CreateAccountToken: &memqlv1.CreateAccountTokenMsg{AccountId: account, Label: "a script"}}}).GetCreateAccountTokenResult()
	}
	was := n.someone(t, "reader")
	require.Empty(t, was.overTheStream(t, rendered("mutation", "identity.createAccount", map[string]any{"accountId": "a-customer", "name": "A customer"})).refused)
	card, script := badge(was, "07:01"), token(was, "a-customer")
	require.True(t, card.GetSuccess(), card.GetErrorCode())
	require.True(t, script.GetSuccess(), script.GetErrorCode())
	n.belongs(t, was.user, "self", "removed")

	stored := n.versionsOf(t, "v1:identity:identity")
	since := n.connect(t, "reader", was.user)
	for how, p := range map[string]*rulePerson{"on a stream from before": was, "on a new one": since} {
		require.Equal(t, "no_place", badge(p, "07:02").GetErrorCode(), how)
		require.Equal(t, "no_place", token(p, "a-customer").GetErrorCode(), how)
		require.Equal(t, "no_place", token(p, "of-nobody").GetErrorCode(), how)
	}
	forThem := n.owner.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_CreateBadge{CreateBadge: &memqlv1.CreateBadgeMsg{BadgeId: "07:03", Label: "a card", OwnerUserId: was.user}}}).GetCreateBadgeResult()
	require.Equal(t, "no_place", forThem.GetErrorCode(), "nobody makes them one either")
	require.Equal(t, stored, n.versionsOf(t, "v1:identity:identity"), "what was stored")

	terminal := n.someone(t, "reader")
	terminal.takesABadge(t, was)
	for _, statement := range []string{"query currentUser()", "builtin myPermissions()", "builtin teamPeople()"} {
		for _, answer := range terminal.everyRoute(t, statement) {
			require.NotEmpty(t, answer.refused, "with their badge, %s over %s: %s", statement, answer.route, answer.text)
		}
	}

	ended := says(was, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_RevokeBadge{RevokeBadge: &memqlv1.RevokeBadgeMsg{IdentityId: card.GetIdentityId()}}}).GetRevokeBadgeResult()
	require.True(t, ended.GetSuccess(), ended.GetErrorCode())
	gone := says(was, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_RevokeAccountToken{RevokeAccountToken: &memqlv1.RevokeAccountTokenMsg{IdentityId: script.GetIdentityId()}}}).GetRevokeAccountTokenResult()
	require.True(t, gone.GetSuccess(), gone.GetErrorCode())
	out := since.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_RevokeCurrentSession{RevokeCurrentSession: &memqlv1.RevokeCurrentSessionMsg{}}}).GetRevokeCurrentSessionResult()
	require.True(t, out.GetSuccess(), "%v", out)
}
