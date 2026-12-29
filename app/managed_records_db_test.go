package app

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/enrolment"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// WHOEVER MAY END A RECORD FINDS IT.
//
// Whoever manages people ends an account, an invitation, a link that enrols a
// passkey and a badge, and what a registered program is allowed. Each of these
// operations takes the id of a record, and a query gives it. The query asks its
// caller for what the operation asks for, says what somebody has to know to
// choose, and shows no hash. Asked of a node over both of its routes, and ended
// with the id as it was found.
func TestWhoeverMayEndARecordFindsIt(t *testing.T) {
	rolesDecide(t)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", "https://identity.example.test")
	n := startRuleNode(t)
	administers := func(by *rulePerson, msg *memqlv1.IdentityAdminMsg) {
		t.Helper()
		reply := by.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: msg}}).GetIdentityAdminResult()
		require.NotNil(t, reply)
		if !reply.GetOk() {
			require.Fail(t, "refused", "the %s: %s", by.role, n.reason(t, reply.GetErrorId(), msg.String()))
		}
	}
	const program = "https://program.example.test"
	// A link that has expired and one that was used are over before anybody asks.
	links, now := &enrolment.Store{Engine: n.app.engine}, time.Now()
	require.NoError(t, links.Create(standingWriter(), "expired", n.writer.user, "one-hash", n.admin.user, now.Add(-time.Minute), ""))
	require.NoError(t, links.Create(standingWriter(), "used", n.writer.user, "another-hash", n.admin.user, now.Add(time.Hour), ""))
	require.NoError(t, links.Consume(standingWriter(), "used", "", now))

	for _, record := range []struct {
		kind, query string
		args        map[string]any
		right       string
		make        func(by *rulePerson)
		shows       map[string]any
		takes       string // the field that the operation takes
		end         func(by *rulePerson, id string)
		over        map[string]any // what the query says of it afterwards, nil when it asks for what is open
		hash        bool           // the kind's rows hold one
	}{
		{
			kind: personKind, query: "searchUsers", args: map[string]any{"search": "somebody to", "state": "active"}, right: "read on principal",
			make: func(*rulePerson) {
				n.change(t, n.person(t, "writer"), map[string]any{"displayName": "Somebody To Find"})
			},
			shows: map[string]any{"displayName": "Somebody To Find", "role": "writer"},
			takes: "id", end: func(by *rulePerson, id string) {
				administers(by, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{
					SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: id, Suspended: true}}})
			},
		},
		{
			kind: "v1:identity:invitation", query: "pendingUserInvitations", right: "create on admission", hash: true,
			make: func(by *rulePerson) {
				administers(by, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_IssueUserInvitation{
					IssueUserInvitation: &memqlv1.IssueUserInvitationRequest{
						Email: "invited@example.test", Role: "reader", AccountId: "self", AccountRole: "viewer"}}})
			},
			shows: map[string]any{"inviteeEmail": "invited@example.test", "inviteeRole": "reader"},
			takes: "id", end: func(by *rulePerson, id string) {
				administers(by, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_RevokeUserInvitation{
					RevokeUserInvitation: &memqlv1.RevokeUserInvitationRequest{InvitationId: id}}})
			},
		},
		{
			kind: "v1:identity:enrolmentToken", query: "pendingEnrolmentLinks", right: "create on admission", hash: true,
			make: func(by *rulePerson) {
				administers(by, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_IssueEnrolmentLink{
					IssueEnrolmentLink: &memqlv1.IssueEnrolmentLinkRequest{UserId: n.writer.user}}})
			},
			shows: map[string]any{"userId": memqlengine.BareShortId(n.writer.user)},
			takes: "id", end: func(by *rulePerson, id string) {
				administers(by, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_RevokeEnrolmentLink{
					RevokeEnrolmentLink: &memqlv1.RevokeEnrolmentLinkRequest{EnrolmentTokenId: id}}})
			},
		},
		{
			kind: "v1:identity:oauthClient", query: "registeredOAuthClients", right: "create on principal",
			make: func(*rulePerson) {
				require.NoError(t, n.store.CreateOAuthClient(standingWriter(), "a-program", "A Program", []string{program + "/callback"},
					"authorization_code", "code", "none", "2026-01-01T00:00:00Z"))
				require.NoError(t, n.store.SetOAuthClientCORSOrigins(standingWriter(), "a-program", []string{program}))
			},
			shows: map[string]any{"clientName": "A Program", "redirectURIsJSON": `["` + program + `/callback"]`, "corsOriginsJSON": `["` + program + `"]`},
			takes: "clientId", end: func(by *rulePerson, id string) {
				administers(by, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_SetOauthClientCorsOrigins{
					SetOauthClientCorsOrigins: &memqlv1.SetOAuthClientCorsOriginsRequest{ClientId: id}}})
			},
			over: map[string]any{"corsOriginsJSON": ""},
		},
	} {
		t.Run(record.query, func(t *testing.T) {
			statement := rendered("query", record.query, record.args)
			asked := func(by *rulePerson) []ruleAnswer {
				t.Helper()
				answers := by.everyRoute(t, statement)
				for _, got := range answers {
					require.Empty(t, got.refused, "%s, as the %s", got.route, by.role)
				}
				return answers
			}
			for _, by := range []*rulePerson{n.owner, n.developer, n.admin} {
				record.make(by)
				hashes := n.hashesOf(t, record.kind)
				require.Equal(t, record.hash, len(hashes) > 0)
				var id string
				for _, got := range asked(by) {
					require.Len(t, got.rows, 1, "%s, as the %s: %s", got.route, by.role, got.text)
					for field, value := range record.shows {
						assert.Equal(t, value, got.rows[0][field], "%s, as the %s: %s", got.route, by.role, field)
					}
					for _, hash := range hashes {
						assert.NotContains(t, got.text, hash, "%s, as the %s", got.route, by.role)
					}
					id, _ = got.rows[0][record.takes].(string)
				}
				require.NotEmpty(t, id)
				record.end(by, id)
				for _, got := range asked(by) {
					if record.over == nil {
						assert.Empty(t, got.rows, "%s, as the %s: it is over", got.route, by.role)
						continue
					}
					require.Len(t, got.rows, 1, "%s, as the %s: %s", got.route, by.role, got.text)
					for field, value := range record.over {
						assert.Equal(t, value, got.rows[0][field], "%s, as the %s: %s, afterwards", got.route, by.role, field)
					}
				}
			}
			for _, by := range []*rulePerson{n.writer, n.reader} {
				for _, got := range by.everyRoute(t, statement) {
					assert.Contains(t, got.refused, record.right, "%s, as the %s", got.route, by.role)
				}
			}
		})
	}
}

// hashesOf is every digest that the rows of a kind hold, by row and field.
func (n *ruleNode) hashesOf(t *testing.T, kind string) map[string]string {
	t.Helper()
	found := map[string]string{}
	var in func(path string, fields map[string]any)
	in = func(path string, fields map[string]any) {
		for name, value := range fields {
			switch value := value.(type) {
			case map[string]any:
				in(path+"."+name, value)
			case string:
				if value != "" && whatOneSignsInWith.MatchString(name) {
					found[path+"."+name] = value
				}
			}
		}
	}
	for id, row := range n.stored(t, kind) {
		in(id, row)
	}
	return found
}
