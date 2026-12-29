package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/identity/magiclink"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/secret"
)

// THE LINK OF AN INVITATION LETS ONE PERSON IN, on a whole instance: its owner invites them
// through an assistant and gets the link, and the person reads who invites them, accepts,
// adds their passkey and signs in with it. They are who the invitation says and no more.
// Reading uses nothing up, and the link goes on until they have the passkey. Whoever accepts
// it then is told what somebody is who made the link up. No code is in a row, a line of the
// trail or a line of a node's log.
func TestAnInvitedPersonComesIn(t *testing.T) {
	rolesDecide(t)
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))
	serveInvitingDesk(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	instance := startFreshInstance(t, ctx, "an invitation that is accepted")
	ownersKey, ownersHandle := claimFreshOwner(t, ctx, instance.signInHTTP)
	world := outside{"identity.test": instance.signInHTTP, "api.test": instance.apiHTTP}
	owner := &person{handle: string(ownersHandle), passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: ownersKey}, outside: world}
	assistant := owner.connects(t, helperDoor)

	// An app reads whom it may offer before anybody touches anything.
	access := assistant.asksInviter(t, inviterIsAsked{Run: "accountAccess", Args: map[string]any{"accountId": "self"}})
	require.Len(t, access.Rows, 1)
	require.Equal(t, []any{"member", "viewer"}, access.Rows[0]["invites"])

	asked := assistant.asksInviter(t, inviterIsAsked{Says: "Invite kit@example.test as a member."}).Asked
	touched := read[identityhttp.WebAuthnLoginFinishResponse](t, owner.touches(t, owner.get(t, asked.URL).at, map[string]string{"purpose": "approve", "request": asked.ID}))
	made := assistant.asksInviter(t, inviterIsAsked{Approval: asked.ID, Run: "personInvite", Args: map[string]any{"email": "kit@example.test", "role": "member", "accountId": "self"}})
	require.Empty(t, made.Refused)
	link := read[identityhttp.LinkResponse](t, owner.post(t, nodesIdentityOrigin+"/approve/link", "", identityhttp.LinkRequest{Request: asked.ID, Key: touched.LinkKey})).Link
	require.NotNil(t, link)
	tokens := comesInByTheLink(t, ctx, instance, link.URL)

	mine := world.post(t, "https://api.test/memql/query", "Bearer "+tokens.AccessToken, map[string]string{"query": "builtin accounts.myAccounts()"})
	require.Equal(t, http.StatusOK, mine.status, "%s", mine.body)
	require.Contains(t, string(mine.body), `"accounts":[{"accountId":"self","name":"Example Organization","primary":true,"role":"user"}]`)
	require.Equal(t, "user", storedPerson(t, ctx, instance)["role"])
}

// Where places decide, the owner invites them in their own session and the link is emailed. They
// are a member with nothing ticked, and can do what one can.
func TestAnInvitedPersonComesInWherePlacesDecide(t *testing.T) {
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	instance := startFreshInstance(t, ctx, "an invitation that is accepted where places decide")
	key, handle := claimFreshOwner(t, ctx, instance.signInHTTP)
	owner := passkeySignIn(t, ctx, instance.signInHTTP, key, string(handle), "owner").AccessToken

	t.Setenv("MEMQL_DEPLOY_PROVIDER", "kubernetes")
	t.Setenv("MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS", nodesShellOrigin)
	withoutClaimMailbox(t)
	signInSender(t, "invitationMailer")
	nodeEnv(t, "identity", loopbackAddress(t))
	t.Setenv("MEMQL_NODE_ID", "mails")
	_, mailsLog := startNodeLogging(t, ctx, "mailing sign-in", buildSignInNode)
	instance.logs = append(instance.logs, mailsLog)

	world := outside{"identity.test": instance.signInHTTP, "api.test": instance.apiHTTP}
	asks := func(token, statement string) string {
		t.Helper()
		answer := world.post(t, "https://api.test/memql/query", "Bearer "+token, map[string]string{"query": statement})
		return string(answer.body)
	}
	invites := rendered("builtin", "personInvite", map[string]any{"email": "kit@example.test", "accountId": "self", "roleIds": []any{aRoleOf(t, instance, "Reader")}})
	require.Contains(t, asks(owner, invites), `"given":"email"`)
	var letter magiclink.OwnerInvitation
	select {
	case letter = <-mailedInvitations:
	default:
		t.Fatal("the answer came before the email went")
	}
	require.Equal(t, "kit@example.test", letter.To)
	kit := comesInByTheLink(t, ctx, instance, letter.Link).AccessToken

	require.Equal(t, "viewer", storedPerson(t, ctx, instance)["role"])
	may := asks(kit, "builtin myPermissions()")
	require.Contains(t, may, `"place":"member"`)
	require.Contains(t, asks(kit, "builtin teamPeople()"), `"place":"owner"`)
	// They keep what is theirs, and look after nobody.
	require.NotContains(t, asks(kit, `mutation updateMyName(firstName: "Kit", displayName: "Kit")`), `"errors"`)
	require.Equal(t, "Kit", storedPerson(t, ctx, instance)["displayName"])
	require.Contains(t, asks(kit, strings.ReplaceAll(invites, "kit@", "another@")), `"code":"address_not_shown"`)
	for _, statement := range []string{
		"builtin permissionsOffered()", `query searchUsers(search: "a")`,
		rendered("mutation", "setGlobalVariable", map[string]any{"id": "a", "name": "A", "value": "b", "active": true}),
	} {
		require.Contains(t, asks(kit, statement), `"code":"PermissionDenied"`, statement)
	}
}

// aRoleOf is a new role on an instance that its owner makes, by its id.
func aRoleOf(t *testing.T, instance *freshInstance, name string) string {
	t.Helper()
	var owner string
	require.NoError(t, instance.api.BunDB().NewRaw(`SELECT id FROM "MemoryNodes" WHERE concept = 'v1:identity:user' AND payload->>'role' = 'owner' LIMIT 1`).Scan(t.Context(), &owner))
	made, err := instance.api.engine.ChangeRoles(t.Context(), owner, memqlengine.RoleChange{Does: memqlengine.RoleSaved, Name: name, Permissions: []string{"settings/automations"}})
	require.NoError(t, err)
	return made.Role.ID
}

// storedPerson is the row of whoever was invited.
func storedPerson(t *testing.T, ctx context.Context, instance *freshInstance) map[string]any {
	t.Helper()
	var row string
	require.NoError(t, instance.api.BunDB().NewRaw(`SELECT payload::text FROM "MemoryNodes" WHERE concept = 'v1:identity:user' AND payload->>'primaryEmail' = 'kit@example.test' ORDER BY "createdAt" DESC LIMIT 1`).Scan(ctx, &row))
	var is map[string]any
	require.NoError(t, json.Unmarshal([]byte(row), &is))
	return is
}

// comesInByTheLink has the person whom a link invites as a member read it, accept, add their
// passkey and sign in, and asks what is left of the link and its codes then.
func comesInByTheLink(t *testing.T, ctx context.Context, instance *freshInstance, link string) signedInTokens {
	t.Helper()
	world := outside{"identity.test": instance.signInHTTP, "api.test": instance.apiHTTP}

	// Anybody may open it, and as often as they like. It takes no cookie and gives none.
	for range 2 {
		page := world.get(t, link)
		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		require.Contains(t, string(page.body), "invites you to")
		require.Contains(t, string(page.body), "as a member")
		require.Contains(t, string(page.body), "kit@example.test")
	}
	_, code, _ := strings.Cut(link, "?code=")
	accepts := func(code string) answered {
		t.Helper()
		return world.post(t, nodesIdentityOrigin+"/invitation/accept", "", identityhttp.AcceptInvitationRequest{Code: code})
	}
	accepted := read[identityhttp.AcceptInvitationResponse](t, accepts(code))
	require.Equal(t, "kit@example.test", accepted.Email)
	require.NotEmpty(t, accepted.EnrolmentCode)

	// Whoever closed the page before they had a passkey goes on with the same link.
	require.Equal(t, http.StatusOK, world.get(t, link).status)
	again := read[identityhttp.AcceptInvitationResponse](t, accepts(code))
	require.NotEqual(t, accepted.EnrolmentCode, again.EnrolmentCode)
	status, over := postToNode(t, instance.signInHTTP, "/auth/webauthn/register/begin", "Enrolment "+accepted.EnrolmentCode, map[string]string{})
	require.Equal(t, http.StatusForbidden, status, "another code ends the one before it")
	require.Contains(t, string(over), `"errorCode":"enrolment_revoked"`)
	key, handle := addsAPasskey(t, instance.signInHTTP, again.EnrolmentCode)
	for _, spent := range []string{accepted.EnrolmentCode, again.EnrolmentCode} {
		status, _ = postToNode(t, instance.signInHTTP, "/auth/webauthn/register/begin", "Enrolment "+spent, map[string]string{})
		require.Equal(t, http.StatusConflict, status, "one passkey, and not two")
	}

	// Then it is used up, for the page and for whoever has it as well.
	refusal := func(a answered) map[string]any {
		t.Helper()
		var says map[string]any
		require.NoError(t, json.Unmarshal(a.body, &says))
		delete(says, "errorId")
		return says
	}
	used, madeUp := accepts(code), accepts("mql_inv_somebody-made-this-up")
	require.Equal(t, http.StatusNotFound, used.status)
	require.Equal(t, http.StatusNotFound, madeUp.status)
	require.Equal(t, refusal(madeUp), refusal(used))
	require.Equal(t, http.StatusNotFound, world.get(t, link).status)

	tokens := passkeySignIn(t, ctx, instance.signInHTTP, key, handle, "kit")
	var rows, trail, refusedOnes string
	db := instance.api.BunDB()
	require.NoError(t, db.NewRaw(`SELECT string_agg(payload::text || coalesce(metadata::text, ''), ' ') FROM "MemoryNodes"`).Scan(ctx, &rows))
	for _, hidden := range []string{code, accepted.EnrolmentCode, again.EnrolmentCode} {
		require.NotContains(t, rows, hidden)
		for _, log := range instance.logs {
			require.Empty(t, log.linesWith(hidden))
		}
	}
	require.NoError(t, db.NewRaw(`SELECT string_agg(payload->>'action' || ' ' || (payload->>'failureReason'), ',' ORDER BY "createdAt") FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' IN ('user_registered', 'invitation_gone_on_with', 'invitation_refused')`).Scan(ctx, &trail))
	require.Equal(t, "user_registered ,invitation_gone_on_with ,invitation_refused unknown_or_used,invitation_refused unknown_or_used", trail)
	require.NoError(t, db.NewRaw(`SELECT string_agg(refused.payload->>'targetId', ',') FROM "MemoryNodes" refused JOIN "MemoryNodes" made ON made.payload->>'action' = 'user_registered'
		AND made.payload->'detail'->>'invitationId' LIKE '%' || (refused.payload->>'targetId') WHERE refused.payload->>'action' = 'invitation_refused' AND refused.payload->>'targetId' <> ''`).Scan(ctx, &refusedOnes))
	require.NotEmpty(t, refusedOnes, "the trail does not say which invitation was refused")
	return tokens
}
