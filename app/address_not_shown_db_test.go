package app

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// WHO CAME IN BY A LINK IS TOLD WHY THEY MAKE NOTHING THAT LASTS.
//
// An administrator whom the link of an invitation let in asks for a personal token, a badge, a
// token of an account that is theirs, a recovery key and the deletion of their account, as each
// is asked for from outside. Every answer has the one code, nothing is stored, and their stream
// goes on. Once their address was shown they make each of them.
func TestWhoeverCameByALinkIsToldWhyTheyMakeNothingLasting(t *testing.T) {
	bothWays(t, whoeverCameByALinkIsToldWhyTheyMakeNothingLasting)
}

func whoeverCameByALinkIsToldWhyTheyMakeNothingLasting(t *testing.T) {
	n := startRuleNode(t)
	by := n.someone(t, "admin")
	require.Empty(t, by.overTheStream(t, rendered("mutation", "identity.createAccount", map[string]any{"accountId": "a-customer", "name": "A customer"})).refused)
	n.change(t, by.user, map[string]any{"letInBy": "an-invitation"})
	const code = "address_not_shown"
	token := func(id string) string {
		return rendered("mutation", "createPATIdentity", map[string]any{"identityId": id, "userId": by.user, "label": "mine", "keyHash": id})
	}
	badge := func(p *rulePerson, number string) *memqlv1.CreateBadgeResult {
		return p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_CreateBadge{CreateBadge: &memqlv1.CreateBadgeMsg{BadgeId: number, Label: "a card"}}}).GetCreateBadgeResult()
	}
	account := func(p *rulePerson) *memqlv1.CreateAccountTokenResult {
		return p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_CreateAccountToken{CreateAccountToken: &memqlv1.CreateAccountTokenMsg{AccountId: "a-customer", Label: "a script"}}}).GetCreateAccountTokenResult()
	}
	key := func(p *rulePerson) *memqlv1.IdentityAdminResult {
		return p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: &memqlv1.IdentityAdminMsg{
			Request: &memqlv1.IdentityAdminMsg_RotateRecoveryKey{RotateRecoveryKey: &memqlv1.RotateRecoveryKeyRequest{UserId: n.writer.user}}}}}).GetIdentityAdminResult()
	}

	before := n.versionsOf(t, "v1:identity:identity")
	for _, over := range []func(*testing.T, string) ruleAnswer{by.overTheStream, by.overHTTP} {
		refusedWith(t, over(t, token("before-it")), "FailedPrecondition", code, "a personal token")
		refusedWith(t, over(t, "mutation scheduleMyAccountDeletion()"), "FailedPrecondition", code, "the deletion of their account")
	}
	assert.Equal(t, code, badge(by, "04:01").GetErrorCode(), "a badge")
	assert.Equal(t, code, account(by).GetErrorCode(), "a token of an account")
	rotated := key(by)
	assert.EqualValues(t, 9, rotated.GetErrorCode(), "a recovery key")
	assert.Equal(t, code, rotated.GetErrorReason(), "a recovery key")
	assert.Empty(t, rotated.GetRecoveryKey())
	assert.Equal(t, before, n.versionsOf(t, "v1:identity:identity"), "what was stored")
	assert.Empty(t, n.asked(t)[by.user], "whether the deletion was asked for")
	blocked := map[any]int{}
	for _, entry := range n.stored(t, "v1:identity:auditEvent") {
		if entry["failureReason"] == code && entry["outcome"] == "blocked" {
			blocked[entry["action"]]++
		}
	}
	assert.Equal(t, map[any]int{"badge_registered": 1, "account_token_create_blocked": 1, "recovery_key_rotated": 1}, blocked, "what the trail has")

	_, err := n.app.engine.AddressShown(t.Context(), by.user, memqlengine.AddressShownBy{Address: n.addressOf(t, by.user), How: "letter"})
	require.NoError(t, err)
	assert.Contains(t, by.overTheStream(t, token("after-it")).text, "session_revoked", "a stream from before the address was shown")
	by.isCutOff(t, "a stream from before the address was shown")
	by = n.connect(t, "admin", by.user)
	require.Empty(t, by.overTheStream(t, token("after-it")).refused)
	require.True(t, badge(by, "04:01").GetSuccess())
	require.True(t, account(by).GetSuccess())
	require.True(t, key(by).GetOk())
}

// WHOEVER ONLY READS WAITS WITH THE DELETION OF THEIR ACCOUNT TOO, while the mark stands. It is
// the one thing that they may write, so their role stops nothing, and they read why they wait
// and not that they may not write. One that is pending they call off. Once their address was
// shown they ask for it like anybody who reads.
func TestAReaderWhoCameByALinkWaitsWithTheDeletionOfTheirAccount(t *testing.T) {
	n := startRuleNode(t)
	for _, role := range []string{"reader", "viewer"} {
		by := n.someone(t, role)
		n.change(t, by.user, map[string]any{"letInBy": "an-invitation"})
		for route, over := range map[string]func(*testing.T, string) ruleAnswer{"over the stream": by.overTheStream, "over HTTP": by.overHTTP} {
			what := "a " + role + ", " + route
			refusedWith(t, over(t, "mutation scheduleMyAccountDeletion()"), "FailedPrecondition", "address_not_shown", what)
			assert.Empty(t, n.asked(t)[by.user], what)
			n.asks(t, by.user, time.Now().UTC().Format(time.RFC3339Nano))
			require.Empty(t, over(t, "mutation cancelMyScheduledDeletion()").refused, what)
			assert.Empty(t, n.asked(t)[by.user], what)
		}

		_, err := n.app.engine.AddressShown(t.Context(), by.user, memqlengine.AddressShownBy{Address: n.addressOf(t, by.user), How: "letter"})
		require.NoError(t, err)
		by = n.connect(t, role, by.user)
		require.Empty(t, by.overTheStream(t, "mutation scheduleMyAccountDeletion()").refused, role)
		assert.NotEmpty(t, n.asked(t)[by.user], role)
	}
}

// WHOEVER CAME IN BY A LINK MANAGES NOBODY, and is told why. An administrator with the mark
// asks for each of the things that an administrator does to somebody else, and for an
// invitation through an app. Every answer has the one code and nothing of who may do what is
// stored. The administrator beside them does each as before.
func TestWhoeverCameByALinkIsToldWhyTheyManageNobody(t *testing.T) {
	rolesDecide(t)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", nodesIdentityOrigin) // where the links go
	n := startRuleNode(t)
	const code = "address_not_shown"
	kinds := []string{"v1:identity:user", "v1:identity:identity", "v1:identity:invitation", "v1:identity:enrolmentToken", "v1:identity:accessRequest",
		"v1:identity:oauthClient", "v1:identity:clusterSettings", "v1:identity:group", "v1:identity:groupMembership", "v1:accounts:account", "v1:rbac:grant"}
	versions := func() (all []int64) {
		for _, kind := range kinds {
			all = append(all, n.versionsOf(t, kind))
		}
		return all
	}
	writes := func(mutation string, args map[string]any) {
		testMutation(t, n.app.engine, standingWriter(), mutation, args)
	}
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	// What there is to do for each of the two, so that neither finds what the other did.
	asksFor := func(who string) map[string]*memqlv1.IdentityAdminMsg {
		of, key := n.someone(t, "reader").user, func(kind string) string { return "v1:identity:identity:" + who + "-" + kind }
		writes("createIdentity", map[string]any{"identityId": who + "-token", "userId": of, "identityType": "api_key", "credentials": map[string]any{"keyHash": who}, "label": "theirs"})
		writes("createNodeTokenIdentity", map[string]any{"identityId": who + "-node", "userId": n.owner.user, "nodeId": who, "nodeType": "worker", "keyHash": who + "-node", "mintedBy": "bootstrap", "expiresAt": soon})
		writes("createEnrolmentToken", map[string]any{"enrolmentId": who + "-link", "userId": of, "tokenHash": who, "issuedBy": n.owner.user, "expiresAt": soon})
		writes("createAccessRequest", map[string]any{"requestId": who + "-asks", "email": who + "-asks@example.test"})
		writes("createAccessRequest", map[string]any{"requestId": who + "-asks-too", "email": who + "-asks-too@example.test"})
		writes("createOAuthClient", map[string]any{"clientId": who + "-program", "clientName": "A program", "redirectURIsJSON": `["https://program.example.test/back"]`, "registeredAt": soon})
		n.change(t, of, map[string]any{"signInPolicy": "passkey_only"})
		return map[string]*memqlv1.IdentityAdminMsg{
			"the settings":             {Request: &memqlv1.IdentityAdminMsg_UpdateClusterSettings{UpdateClusterSettings: &memqlv1.UpdateClusterSettingsRequest{BrandName: who, RegistrationMode: "invite_only", InternalDefaultRole: "reader", AccessTokenTtlSeconds: 900, RefreshTokenTtlSeconds: 86400, MagicLinkTtlSeconds: 900, InvitationTtlDays: 7}}},
			"no request for access":    {Request: &memqlv1.IdentityAdminMsg_ReviewAccessRequest{ReviewAccessRequest: &memqlv1.ReviewAccessRequestRequest{RequestId: who + "-asks-too", Decision: "reject", Note: "x"}}},
			"a profile":                {Request: &memqlv1.IdentityAdminMsg_UpdateUserProfile{UpdateUserProfile: &memqlv1.UpdateUserProfileRequest{UserId: of, DisplayName: "Another"}}},
			"a role":                   {Request: &memqlv1.IdentityAdminMsg_SetUserRole{SetUserRole: &memqlv1.SetUserRoleRequest{UserId: of, Role: "writer"}}},
			"a suspension":             {Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: n.someone(t, "reader").user, Suspended: true, Reason: "x"}}},
			"the end of a token":       {Request: &memqlv1.IdentityAdminMsg_RevokeUserToken{RevokeUserToken: &memqlv1.RevokeUserTokenRequest{IdentityId: key("token")}}},
			"the end of a node's":      {Request: &memqlv1.IdentityAdminMsg_RevokeNodeToken{RevokeNodeToken: &memqlv1.RevokeNodeTokenRequest{IdentityId: key("node")}}},
			"a link for a passkey":     {Request: &memqlv1.IdentityAdminMsg_IssueEnrolmentLink{IssueEnrolmentLink: &memqlv1.IssueEnrolmentLinkRequest{UserId: of}}},
			"the end of such a link":   {Request: &memqlv1.IdentityAdminMsg_RevokeEnrolmentLink{RevokeEnrolmentLink: &memqlv1.RevokeEnrolmentLinkRequest{EnrolmentTokenId: "v1:identity:enrolmentToken:" + who + "-link"}}},
			"a program's origins":      {Request: &memqlv1.IdentityAdminMsg_SetOauthClientCorsOrigins{SetOauthClientCorsOrigins: &memqlv1.SetOAuthClientCorsOriginsRequest{ClientId: who + "-program", Origins: []string{"https://program.example.test"}}}},
			"a way of signing in":      {Request: &memqlv1.IdentityAdminMsg_ResetSignInPolicy{ResetSignInPolicy: &memqlv1.ResetSignInPolicyRequest{UserId: of}}},
			"a shared address":         {Request: &memqlv1.IdentityAdminMsg_SetUserSharedMailbox{SetUserSharedMailbox: &memqlv1.SetUserSharedMailboxRequest{UserId: of, Shared: true}}},
			"an invitation":            {Request: &memqlv1.IdentityAdminMsg_IssueUserInvitation{IssueUserInvitation: &memqlv1.IssueUserInvitationRequest{Email: who + "-second@example.test", Role: "reader", AccountId: "self"}}},
			"an invitation of a guest": {Request: &memqlv1.IdentityAdminMsg_IssueUserInvitation{IssueUserInvitation: &memqlv1.IssueUserInvitationRequest{Email: n.addressOf(t, of), Role: "reader", AccountId: "self"}}},
			"a request for access":     {Request: &memqlv1.IdentityAdminMsg_ReviewAccessRequest{ReviewAccessRequest: &memqlv1.ReviewAccessRequestRequest{RequestId: who + "-asks", Decision: "approve", Role: "reader", AccountId: "self"}}},
		}
	}

	writes("createClusterSettings", map[string]any{"id": "cluster", "registrationMode": "invite_only", "internalDefaultRole": "reader"})
	by := n.someone(t, "admin")
	asks, before := asksFor("marked"), []int64(nil)
	n.change(t, by.user, map[string]any{"letInBy": "an-invitation"})
	before = versions()
	for what, asked := range asks {
		reply := by.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: asked}}).GetIdentityAdminResult()
		assert.EqualValues(t, 9, reply.GetErrorCode(), "%s: %v", what, reply)
		assert.Equal(t, code, reply.GetErrorReason(), "%s: %v", what, reply)
	}
	for _, statement := range []string{
		rendered("builtin", "personInvite", map[string]any{"email": "third@example.test", "role": "member", "accountId": "self"}),
		rendered("builtin", "setUserDisplayName", map[string]any{"userId": n.reader.user, "displayName": "Another"}),
		rendered("builtin", "revokeUserSession", map[string]any{"sessionId": n.reader.sid}),
		rendered("builtin", "groupCreate", map[string]any{"name": "Crew", "accountId": "self"}),
	} {
		for _, over := range []func(*testing.T, string) ruleAnswer{by.overTheStream, by.overHTTP} {
			refusedWith(t, over(t, statement), "FailedPrecondition", code, statement)
		}
	}
	assert.Equal(t, before, versions(), "what was stored")

	// They call an invitation off, which only takes a way in away, in an app and on the page of
	// the administrators.
	for id, callsOff := range map[string]func(id string){
		"in-an-app": func(id string) {
			said := by.overTheStream(t, rendered("builtin", "personInvitationCallOff", map[string]any{"invitationId": id}))
			assert.Empty(t, said.refused, "%v", said)
		},
		"on-the-page": func(id string) {
			reply := by.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: &memqlv1.IdentityAdminMsg{
				Request: &memqlv1.IdentityAdminMsg_RevokeUserInvitation{RevokeUserInvitation: &memqlv1.RevokeUserInvitationRequest{InvitationId: id}}}}}).GetIdentityAdminResult()
			assert.True(t, reply.GetOk(), "%v", reply)
		},
	} {
		writes("createUserInvitation", map[string]any{"invitationId": id, "email": id + "@example.test", "tokenHash": id, "expiresAt": soon, "inviterId": n.admin.user,
			"inviterName": "x", "role": "reader", "groupIds": []string{"acct-self"}, "accountId": "self", "accountRole": "viewer"})
		callsOff(id)
		row, err := n.store.LookupInvitationByTokenHash(standingWriter(), id)
		require.NoError(t, err)
		assert.False(t, row.Active, id)
	}

	for what, asked := range asksFor("unmarked") {
		reply := n.admin.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: asked}}).GetIdentityAdminResult()
		assert.NotEqual(t, code, reply.GetErrorReason(), what)
		if what != "an invitation of a guest" {
			assert.True(t, reply.GetOk(), "%s: %v", what, reply)
		}
	}
}
