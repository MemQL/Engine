package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/sdk/go/client"
)

// unreadable fails every statement that has its text in it, while it has one.
type unreadable struct{ atomic.Pointer[string] }

func (u *unreadable) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if text := u.Load(); text != nil && strings.Contains(q.Query, *text) {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*unreadable) AfterQuery(context.Context, *bun.QueryEvent) {}

// A RIGHT THAT NOBODY CAN READ JUST NOW IS NOT ONE THAT IS MISSING, over either route. A
// writer gives people another name only where they were granted it, and is told that they may
// not until then. While nobody can read what they were granted, they are told to try again,
// as when their session cannot be checked, and nothing is stored. The first question that is
// asked of them ends the call then, which is whether they may read here.
func TestARightThatCannotBeReadIsNoRefusal(t *testing.T) {
	rolesDecide(t)
	unread, grants := &unreadable{}, "'v1:rbac:grant'"
	n := startRuleNode(t, func(a *App) { a.BunDB().AddQueryHook(unread) })
	rename := fmt.Sprintf(`builtin setUserDisplayName(userId: %s, displayName: "Renamed")`, langparser.QuoteString(n.reader.user))
	before := n.stored(t, personKind)
	for _, got := range n.writer.everyRoute(t, rename) {
		refusedWith(t, got, "PermissionDenied", memqlengine.CodeCapabilityNotHeld, got.route)
	}

	ok, reply := decided(t, n.owner.overTheStream(t, fmt.Sprintf(
		`builtin grantSet(subjectKind: "user", subjectId: %s, verb: "update", resourceType: "principal", effect: "allow")`, langparser.QuoteString(n.writer.user))))
	require.True(t, ok, reply)
	unread.Store(&grants)
	told := n.writer.everyRoute(t, rename)
	unread.Store(nil)
	for _, got := range told {
		assert.Contains(t, got.text, "Unavailable", got.route)
		assert.Contains(t, got.text, "session_check_unavailable", got.route)
		assert.Contains(t, got.refused, "holds no read capability", "%s: what the log says", got.route)
	}
	assert.Equal(t, before, n.stored(t, personKind), "what is stored")

	for _, got := range n.writer.everyRoute(t, rename) {
		assert.Empty(t, got.refused, "%s, once it can be read", got.route)
	}
}

// WHAT SOMEBODY MAY DO IS LISTED WHOLE OR NOT AT ALL, over either route. This writer may read
// here by a grant of their own, so they may ask for their list while nobody can read what
// their team was granted. They are told to try again then, and so is a program that asks for
// them with the Go client. Neither gets a list without the team's part. The next one has it.
func TestAPersonsOwnListIsWholeOrThereIsNone(t *testing.T) {
	rolesDecide(t)
	unread, teamsGrants := &unreadable{}, "'subjectKind' = 'group'"
	n := startRuleNode(t, func(a *App) { a.BunDB().AddQueryHook(unread) })
	const theTeams = "app:cluster/automations"
	user := n.person(t, "writer")
	does := func(builtin string, args map[string]any) map[string]any {
		t.Helper()
		return replyOf(t, n.owner.overTheStream(t, rendered("builtin", builtin, args)))
	}
	waitForStartupRow(t, t.Context(), n.db, "v1:identity:group", "acct-self")
	does("accountAccessUpdate", map[string]any{"accountId": "self", "revision": does("accountAccess", map[string]any{"accountId": "self"})["revision"],
		"operation": "members", "userIds": []string{user}, "role": "member"})
	team := does("groupCreate", map[string]any{"name": "Team", "accountId": "self"})["groupId"]
	does("groupMemberAdd", map[string]any{"groupId": team, "userId": user})
	for _, grant := range []map[string]any{
		{"subjectKind": "user", "subjectId": user, "resourceType": "data"},
		{"subjectKind": "group", "subjectId": team, "resourceType": theTeams},
	} {
		grant["verb"], grant["effect"] = "read", "allow"
		require.Equal(t, true, does("grantSet", grant)["ok"])
	}
	writer := n.connect(t, "writer", user)
	const list = `builtin effectiveCapabilitiesForActor()`
	whole := func(when string) {
		t.Helper()
		for _, got := range writer.everyRoute(t, list) {
			entries, _ := replyOf(t, got)["entries"].([]any)
			assert.True(t, slices.ContainsFunc(entries, func(entry any) bool {
				right, _ := entry.(map[string]any)
				return right["verb"] == "read" && right["resource"] == theTeams && right["effect"] == "allow"
			}), "%s, %s: the team's right is not in %v", got.route, when, entries)
		}
	}

	whole("at first")
	unread.Store(&teamsGrants)
	told := writer.everyRoute(t, list)
	result, err := writer.queries.EffectiveCapabilitiesForActor(t.Context(), client.EffectiveCapabilitiesForActorArgs{})
	unread.Store(nil)
	for _, got := range told {
		assert.Contains(t, got.text, "Unavailable", got.route)
		assert.Contains(t, got.text, "access_unavailable", got.route)
		assert.Contains(t, got.refused, "what you may do could not be read just now; try again", "%s: what the log says", got.route)
		assert.Empty(t, got.rows, got.route)
	}
	var failed *client.QueryError
	if assert.ErrorAs(t, err, &failed, "the Go client was given a list") {
		assert.Nil(t, result)
		assert.Equal(t, []string{"Unavailable", "access_unavailable"}, []string{failed.Code, failed.ProtocolCode})
	}
	whole("once it can be read")
}
