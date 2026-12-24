package app

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
)

// wayOut is how somebody who is connected stops being whom their stream was opened for,
// and what they are told by then.
type wayOut struct {
	how, code, says string
	does            func(*testing.T, *rulePerson)
}

func (n *ruleNode) waysOut() []wayOut {
	return []wayOut{
		{"suspended", "account_not_active", "account not active", func(t *testing.T, p *rulePerson) { n.suspend(t, p, true) }},
		{"a reader by now", "token_revoked", "token revoked", func(t *testing.T, p *rulePerson) {
			require.Empty(t, n.owner.setsRole(t, p.user, "reader"))
		}},
	}
}

// WHAT IS STILL THERE WHEN A STREAM IS OVER IS CHANGED BY WHOEVER IS STILL IN.
//
// An administrator is suspended or given another role while they are connected. Over the
// same stream they ask for a badge for somebody else, for the end of one, for a token of
// an account, and for this node to go out of service. They are told what happened, nothing
// is done, and the stream ends. Every message of this kind is tried without a node, in
// component/grpc/restricted_messages_test.go.
func TestWhoeverIsOutChangesNothingThatOutlastsTheirStream(t *testing.T) {
	n := startRuleNode(t)
	registers := func(p *rulePerson) *memqlv1.MemqlClientMessage {
		return &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_CreateBadge{CreateBadge: &memqlv1.CreateBadgeMsg{
			BadgeId: "tapped by " + p.sid, Label: "a badge", OwnerUserId: n.reader.user}}}
	}
	badge := n.admin.send(t, registers(n.admin)).GetCreateBadgeResult()
	require.True(t, badge.GetSuccess(), "an administrator who is in: %v", badge)

	for _, change := range []struct {
		what string
		asks func(*rulePerson) *memqlv1.MemqlClientMessage
	}{
		{"a badge for somebody else", registers},
		{"the end of somebody's badge", func(*rulePerson) *memqlv1.MemqlClientMessage {
			return &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_RevokeBadge{RevokeBadge: &memqlv1.RevokeBadgeMsg{IdentityId: badge.GetIdentityId()}}}
		}},
		{"a token of an account", func(*rulePerson) *memqlv1.MemqlClientMessage {
			return &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_CreateAccountToken{CreateAccountToken: &memqlv1.CreateAccountTokenMsg{AccountId: primaryAccount, Label: "a token"}}}
		}},
		{"the node out of service", func(*rulePerson) *memqlv1.MemqlClientMessage {
			return &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_NodeMaintenance{NodeMaintenance: &memqlv1.NodeMaintenanceMsg{Action: "drain"}}}
		}},
	} {
		for _, out := range n.waysOut() {
			about := fmt.Sprintf("%s, asked for by an administrator who is %s", change.what, out.how)
			by := n.someone(t, "admin")
			out.does(t, by)
			before := n.versionsOf(t, "v1:identity:identity")

			ctx, cancel := context.WithTimeout(context.Background(), 3*patient)
			answer, err := by.conn.Dispatcher().SendAndWait(ctx, change.asks(by))
			cancel()
			// The node asks about each stream every few minutes too. Where it has just done
			// that, the stream is over before the message comes.
			if err == nil {
				refusal := answer.GetQueryError().GetError().GetMetadata()
				if assert.Equal(t, out.code, refusal["code"], "%s: the answer is %v", about, answer) {
					assert.Contains(t, n.reason(t, refusal["errorId"], about), "nothing was done: "+out.says, about)
				}
			}
			by.isCutOff(t, about)
			assert.True(t, refusedAs(by.conn.Dispatcher().RecvErr(), out.code), "%s: the stream ended with %v", about, by.conn.Dispatcher().RecvErr())
			assert.Equal(t, before, n.versionsOf(t, "v1:identity:identity"), "%s: what was stored", about)
			require.Empty(t, n.app.OperatorDrainReason(), "%s: the node drains", about)
		}
	}
}

// AN APP THAT RUNS FOR SOMEBODY DOES WHAT THEY MAY DO NOW.
//
// It has a stream of its own, for as long as its run lasts, and acts with the role that its
// person had when the stream opened. An administrator's app makes a person. Then the
// administrator is suspended or given another role, and the app asks for one more: it is
// told what happened, nobody is made, and its stream ends. On a new one it may do what its
// person may, which for somebody suspended is nothing.
func TestAnAppActsForSomebodyAsTheyAreNow(t *testing.T) {
	n := startRuleNode(t)
	for _, out := range n.waysOut() {
		about := fmt.Sprintf("the app of an administrator who is %s", out.how)
		whose := n.someone(t, "admin")
		token, _, err := n.cluster.issuer.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{
			Subject: whose.user, Label: "app-session:" + whose.sid, TTLOverride: 2 * time.Hour}, time.Now().UTC())
		require.NoError(t, err)
		app := &rulePerson{node: n, role: whose.role, as: about, signedIn: signedIn{user: whose.user, first: token}, until: t}
		app.opensAStream(t)
		makes := func(name string) ruleAnswer {
			return app.overTheStream(t, rendered("mutation", "createUser", map[string]any{
				"userId": name, "displayName": name, "primaryEmail": name + "@example.test", "role": "viewer"}))
		}
		before := n.versionsOf(t, personKind)
		require.Empty(t, makes("before-"+whose.sid).refused, about)
		require.Greater(t, n.versionsOf(t, personKind), before, "%s: before that", about)

		out.does(t, whose)
		before = n.versionsOf(t, personKind)
		got := makes("after-" + whose.sid)
		assert.Contains(t, got.refused, out.says, about)
		assert.Contains(t, got.text, out.code, "%s: what the client is told", about)
		assert.Equal(t, before, n.versionsOf(t, personKind), "%s: who was made", about)
		app.isCutOff(t, about)

		_, who, err := n.dial(t, token)
		if out.how == "suspended" {
			assert.True(t, refusedAs(err, out.code), "%s: a new stream: %v", about, err)
			continue
		}
		require.NoError(t, err, about)
		assert.Equal(t, "reader", who.GetRole(), about)
		app.opensAStream(t)
		assert.NotEmpty(t, makes("again-"+whose.sid).refused, "%s: on a new stream", about)
		assert.Equal(t, before, n.versionsOf(t, personKind), "%s: who was made on a new stream", about)
	}
}
