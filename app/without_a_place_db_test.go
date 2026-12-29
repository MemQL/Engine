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
