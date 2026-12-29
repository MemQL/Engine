package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// rights_unread_db_test.go -- what is answered while a right cannot be read, and what becomes of
// an approval that waits when a badge ends.

// WHOEVER ASKS IS ANSWERED LIKE ANYBODY ELSE IN THEIR PLACE, whether they have shown their
// address or not. Two people in each place ask what they may do, ask for a list and listen on
// a stream, and are given the same. While a right cannot be read, each is told to try again and
// is given nothing. Their streams stay open. Then it is all there again.
func TestWhoeverAsksIsAnsweredLikeAnybodyElseInTheirPlace(t *testing.T) {
	rolesDecide(t)
	unread, grants := &unreadable{}, "'v1:rbac:grant'"
	n := startRuleNode(t, func(a *App) { a.BunDB().AddQueryHook(unread) })
	does := func(name string, args map[string]any) map[string]any {
		t.Helper()
		got := n.owner.overTheStream(t, rendered("builtin", name, args))
		require.Empty(t, got.refused, "%s: %s", name, got.text)
		return replyOf(t, got)
	}
	const account = "a-customer"
	n.owns(t, n.owner.user, account)
	_, err := n.app.engine.Execute(groups.SystemActorContext(context.Background()), rendered("builtin", "groupEnsureForAccount", map[string]any{"accountId": account}))
	require.NoError(t, err)
	crews := 0
	aGroup := func() string {
		t.Helper()
		crews++
		name := fmt.Sprintf("Crew %d", crews)
		does("groupCreate", map[string]any{"name": name, "accountId": account})
		return name
	}
	aGroup()

	type pair struct {
		place         string
		marked, plain *rulePerson
		news          map[*rulePerson]*allThatHappens
	}
	var pairs []pair
	for place, role := range map[string]string{"viewer": "viewer", "member": "user"} {
		of := pair{place: place, news: map[*rulePerson]*allThatHappens{}}
		for _, marked := range []bool{true, false} {
			user := n.person(t, role)
			does("accountAccessUpdate", map[string]any{"accountId": account, "revision": does("accountAccess", map[string]any{"accountId": account})["revision"],
				"operation": "members", "userIds": []string{user}, "role": place})
			if marked {
				n.change(t, user, map[string]any{"letInBy": "an-invitation"})
			}
			p := n.connect(t, role, user)
			of.news[p] = p.hears(t, memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS)
			if marked {
				of.marked = p
			} else {
				of.plain = p
			}
		}
		pairs = append(pairs, of)
	}

	const rights, lists = "builtin effectiveCapabilitiesForActor()", "concept==v1:identity:group"
	toldOf := func(heard *allThatHappens, name string) bool {
		return slices.ContainsFunc(heard.all(), func(news map[string]any) bool {
			return news["concept"] == "v1:identity:group" && strings.Contains(fmt.Sprint(news), name)
		})
	}
	whole := func(when string) {
		t.Helper()
		name := aGroup()
		for _, of := range pairs {
			what := "the " + of.place + ", " + when
			var held, seen [2][]string
			for i, p := range []*rulePerson{of.marked, of.plain} {
				for _, got := range p.everyRoute(t, rights) {
					require.Empty(t, got.refused, "%s: %s", what, got.route)
					entries, _ := replyOf(t, got)["entries"].([]any)
					require.NotEmpty(t, entries, "%s: %s", what, got.route)
					held[i] = append(held[i], fmt.Sprint(entries))
				}
				for _, got := range p.everyRoute(t, lists) {
					require.Empty(t, got.refused, "%s: %s", what, got.route)
					require.Contains(t, got.text, name, "%s: %s", what, got.route)
					seen[i] = append(seen[i], fmt.Sprint(len(got.rows)))
				}
				until(t, func() string {
					if toldOf(of.news[p], name) {
						return ""
					}
					return what + ": nothing is told of the new group"
				})
			}
			assert.Equal(t, held[1], held[0], "%s: what they may do", what)
			assert.Equal(t, seen[1], seen[0], "%s: what they are shown", what)
		}
	}

	// theServerMakes is a group that the server makes of itself, so nobody's rights are asked for it.
	theServerMakes := func(id, name string) {
		t.Helper()
		testMutation(t, n.app.engine, groups.SystemActorContext(context.Background()), "writeGroup",
			map[string]any{"groupId": id, "name": name, "kind": "custom", "accountId": account, "status": "active"})
	}
	each := func(of func(what string, p *rulePerson, news *allThatHappens)) {
		for _, pair := range pairs {
			for _, p := range []*rulePerson{pair.marked, pair.plain} {
				of(fmt.Sprintf("the %s, marked %v", pair.place, p == pair.marked), p, pair.news[p])
			}
		}
	}

	whole("at first")
	theServerMakes("made-before", "Crew of the day")
	each(func(what string, _ *rulePerson, news *allThatHappens) {
		until(t, func() string {
			if toldOf(news, "Crew of the day") {
				return ""
			}
			return what + ": nothing is told of what the server makes"
		})
	})
	unread.Store(&grants)
	each(func(who string, p *rulePerson, _ *allThatHappens) {
		for _, statement := range []string{rights, lists} {
			for _, got := range p.everyRoute(t, statement) {
				what := fmt.Sprintf("%s, %s: %s", who, got.route, statement)
				assert.Contains(t, got.text, "Unavailable", what)
				assert.NotContains(t, got.text, "address_not_shown", what)
				assert.NotContains(t, got.text, "Crew", what)
				assert.Empty(t, got.rows, what)
			}
		}
	})
	theServerMakes("made-meanwhile", "Crew of the night")
	time.Sleep(3 * time.Second) // more than the two seconds that a stream goes by one answer
	each(func(what string, _ *rulePerson, news *allThatHappens) {
		assert.False(t, toldOf(news, "Crew of the night"), "%s: news that goes by a right that cannot be read", what)
	})
	unread.Store(nil)
	whole("once it can be read")
}

// A BADGE THAT ENDS WHILE AN APPROVAL IS OPEN takes nothing of it along. A device asked for it
// while an administrator worked at a terminal with their badge. Nothing of the request reaches
// the terminal, before the badge's end or after, and the badge can neither ask for an invitation
// nor do anything once it is over. The request waits on, whoever touches approves it, and the
// device gets it once.
func TestABadgeThatEndsLeavesAnOpenApprovalAsItIs(t *testing.T) {
	rolesDecide(t)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", exampleSignIn)
	t.Setenv("MEMQL_ASSISTANT_DOOR_URL", exampleDoor)
	n := startRuleNode(t)
	approvals, err := (&Wiring{app: n.app, name: "notices"}).Approvals()
	require.NoError(t, err)
	terminal := n.someone(t, "admin")
	itsOwn := terminal.signedIn
	news := terminal.hears(t, memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL)
	ends := time.Now().Add(4 * time.Second)
	grant, _, err := n.cluster.issuer.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{
		UserId: n.admin.user, RoleCeiling: "admin", BadgeIdentityId: "v1:identity:identity:a-badge", TTLOverride: time.Until(ends),
	}, time.Now().UTC())
	require.NoError(t, err)
	terminal.goesOnWith(t, signedIn{user: n.admin.user, first: grant})

	asked, err := approvals.AskAnyone(t.Context(), lending())
	require.NoError(t, err)
	invites := rendered("builtin", "personInvite", map[string]any{"email": "kit@example.test", "role": "member", "accountId": "self"})
	refusedWith(t, terminal.overTheStream(t, invites), "PermissionDenied", "person_session_required", "a badge that stands")
	aGroup := func(name string) {
		t.Helper()
		got := n.owner.overTheStream(t, rendered("builtin", "groupCreate", map[string]any{"name": name, "accountId": "self"}))
		require.Empty(t, got.refused, got.text)
	}
	waitForStartupRow(t, t.Context(), n.db, "v1:identity:group", "acct-self")
	aGroup("While it stands")
	until(t, func() string {
		if strings.Contains(fmt.Sprint(news.all()), "While it stands") {
			return ""
		}
		return fmt.Sprint("the badge is told of ", news.all())
	})

	tellsOf := func(when string) {
		t.Helper()
		all := news.all()
		for _, of := range []string{asked.ID, identity.HashSessionToken(asked.ID), "Lend", "v1:identity:approvalRequest:"} {
			assert.NotContains(t, fmt.Sprint(all), of, "what a badge is told that %s", when)
		}
		for _, told := range all {
			topic := fmt.Sprint(told["topic"])
			assert.False(t, strings.HasPrefix(topic, "graph.") && strings.Contains(topic, "approvalRequest"), "a badge that %s is told of the row: %v", when, told)
		}
	}
	tellsOf("stands")

	time.Sleep(time.Until(ends.Add(time.Second)))
	news.forget()
	state, _, err := approvals.TakeAnyone(t.Context(), asked.ID, lending().Digest)
	require.NoError(t, err)
	require.Equal(t, ApprovalWaiting, state)
	assert.NotEmpty(t, terminal.overTheStream(t, invites).refused, "a badge that is over")
	row, err := n.store.LookupApprovalRequest(standingWriter(), identity.HashSessionToken(asked.ID))
	require.NoError(t, err)
	require.NoError(t, n.store.ApproveApprovalRequest(standingWriter(), row, time.Now(), n.developer.user, "v1:identity:identity:pk", ""))
	state, person, err := approvals.TakeAnyone(t.Context(), asked.ID, lending().Digest)
	require.NoError(t, err)
	require.Equal(t, ApprovalApproved, state)
	require.Equal(t, memql.BareShortId(n.developer.user), memql.BareShortId(person))
	state, _, err = approvals.TakeAnyone(t.Context(), asked.ID, lending().Digest)
	require.NoError(t, err)
	require.Equal(t, ApprovalEnded, state)

	aGroup("Once it is over")
	time.Sleep(500 * time.Millisecond)
	assert.Empty(t, news.all(), "what a badge is told that is over")
	terminal.goesOnWith(t, itsOwn)
	aGroup("Back at the terminal's own")
	until(t, func() string {
		if strings.Contains(fmt.Sprint(news.all()), "Back at the terminal's own") {
			return ""
		}
		return "the terminal is told of nothing"
	})
	assert.NotContains(t, fmt.Sprint(news.all()), "Once it is over", "what came while no badge stood")
	tellsOf("the terminal took off")
}
