package app

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/enrolment"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
)

// leavingOnNode asks a sign-in node about leaving, as the shell asks it.
func leavingOnNode(t *testing.T, address, token string, request map[string]any) (int, map[string]any) {
	t.Helper()
	status, body := shellAsksNode(t, address, "/auth/leave", token, request)
	var answer map[string]any
	_ = json.Unmarshal(body, &answer) // a 404 is no JSON
	return status, answer
}

// SOMEBODY LEAVES THE TEAM, on running nodes: they are shown what it comes to, touch their own
// passkey for that, and none of their access works after it, on any node.
func TestSomebodyLeavesTheTeamWithTheirPasskey(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	first, owners, handle := olderInstance(t, ctx)
	second := loopbackAddress(t)
	nodeEnv(t, "identity", second)
	node := startNode(t, ctx, "second sign-in", buildSignInNode)
	const manager = "who-leaves"
	server := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(ctx))
	require.NoError(t, authtest.FromBefore(func() error {
		return (&identity.Store{Engine: node.engine, Logger: node.Logger}).CreateUserOnFirstLogin(server, manager, "Who Leaves", "leaves@example.test", "viewer", false, identity.UserProfileSeed{})
	}))
	_, err := node.BunDB().ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || '{"place": "manager"}' WHERE id = 'v1:identity:user:who-leaves'`)
	require.NoError(t, err)
	code, hash, err := enrolment.Mint()
	require.NoError(t, err)
	require.NoError(t, (&enrolment.Store{Engine: node.engine}).Create(server, "first", "v1:identity:user:"+manager, hash, "v1:identity:user:"+handle, time.Now().Add(time.Hour), ""))
	status, body := postToNode(t, first, "/auth/webauthn/register/begin", "Enrolment "+code, map[string]string{})
	require.Equal(t, http.StatusOK, status, string(body))
	var begun identityhttp.WebAuthnRegisterBeginResponse
	require.NoError(t, json.Unmarshal(body, &begun))
	theirs := newNodesPasskey(t)
	status, body = postToNode(t, first, "/auth/webauthn/register/finish", "Enrolment "+code, identityhttp.WebAuthnRegisterFinishRequest{
		ChallengeId: begun.ChallengeId, Credential: theirs.create(t, begun.CreationOptions.Response.Challenge.String())})
	require.Equal(t, http.StatusOK, status, string(body))

	// The Owner is told so before anybody asks for a passkey.
	owner := passkeySignIn(t, ctx, first, owners, handle, "owner").AccessToken
	status, answer := leavingOnNode(t, first, owner, map[string]any{})
	require.Equal(t, http.StatusForbidden, status, answer)
	require.Equal(t, "leaving_owner", answer["errorCode"], answer)
	status, _ = leavingOnNode(t, first, "", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, status)

	token := passkeySignIn(t, ctx, first, theirs, manager, "leaves").AccessToken
	_, err = node.BunDB().ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept) VALUES ('v1:identity:invitation:sent', now(), 'test', '{}',
		'{"kind": "user", "status": "pending", "active": true, "inviterId": "v1:identity:user:who-leaves", "inviteeEmail": "next@example.test", "tokenHash": "h"}', 'v1:identity:invitation')`)
	require.NoError(t, err)

	// Whoever has no passkey is told whom to ask, and not to touch one.
	passkeys := func(active string) {
		_, err := node.BunDB().ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{active}', ?::jsonb) WHERE concept = 'v1:identity:identity' AND payload->>'identityType' = 'passkey' AND payload->>'userId' LIKE '%who-leaves'`, active)
		require.NoError(t, err)
	}
	passkeys("false")
	status, answer = leavingOnNode(t, first, token, map[string]any{})
	require.Equal(t, http.StatusOK, status, answer)
	says := answer["says"].([]any)
	require.Equal(t, []any{false, "", nil, "Leaving needs a passkey, and you have none. Add one first, or ask the Owner to remove you from the team."}, []any{answer["hasPasskey"], answer["challenge"], answer["options"], says[len(says)-1]}, answer)
	passkeys("true")

	begin := func(address string) map[string]any {
		status, answer := leavingOnNode(t, address, token, map[string]any{})
		require.Equal(t, http.StatusOK, status, answer)
		require.Equal(t, []any{"manager", float64(7), float64(30)}, []any{answer["place"], answer["daysToKeep"], answer["daysToBringBack"]})
		require.Equal(t, []any{float64(1), float64(0), float64(1), float64(30)}, []any{answer["signInKeys"], answer["connections"], answer["invitations"], answer["erasedAfterDays"]})
		require.NotZero(t, answer["sessions"])
		require.Equal(t, []any{
			"All your access ends at once: your passkeys and tokens, your sign-ins, the connections of your agent providers, and the invitations that you sent and nobody has accepted yet.",
			"After 30 days your data is erased. Your name stays, with what you did for the organization.",
		}, answer["says"])
		return answer
	}
	touch := func(passkey *nodesPasskey, who string, shown map[string]any) map[string]any {
		passkey.origin = nodesShellOrigin
		defer func() { passkey.origin = nodesIdentityOrigin }()
		challenge := shown["options"].(map[string]any)["publicKey"].(map[string]any)["challenge"].(string)
		return map[string]any{"revision": shown["revision"], "challenge": shown["challenge"], "credential": passkey.assert(t, challenge, who)}
	}
	refused := func(why string, request map[string]any) {
		status, answer := leavingOnNode(t, second, token, request)
		require.Equal(t, http.StatusForbidden, status, why)
		require.Equal(t, "passkey_refused", answer["errorCode"], "%s: %v", why, answer)
	}
	refused("the passkey of another", touch(owners, handle, begin(first)))
	other := touch(theirs, manager, begin(first))
	other["revision"] = "another"
	refused("for something else than was shown", other)

	// What it comes to has changed since they were shown it.
	shown := begin(first)
	_, err = node.BunDB().ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || '{"place": "member"}' WHERE id = 'v1:identity:user:who-leaves'`)
	require.NoError(t, err)
	status, answer = leavingOnNode(t, second, token, touch(theirs, manager, shown))
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "roles_look_again", answer["errorCode"], answer)
	_, err = node.BunDB().ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || '{"place": "manager"}' WHERE id = 'v1:identity:user:who-leaves'`)
	require.NoError(t, err)

	leaves := touch(theirs, manager, begin(first))
	status, answer = leavingOnNode(t, second, token, leaves)
	require.Equal(t, http.StatusOK, status, answer)
	require.Equal(t, map[string]any{"left": true}, answer)
	for _, address := range []string{first, second} {
		status, _ = leavingOnNode(t, address, token, map[string]any{})
		require.Equal(t, http.StatusUnauthorized, status, "their sign-in has ended")
		status, _ = leavingOnNode(t, address, token, leaves)
		require.Equal(t, http.StatusUnauthorized, status)
	}
	var by, at, active string
	require.NoError(t, node.BunDB().QueryRowContext(ctx, `SELECT payload->>'removedBy', payload->>'removedAt', payload->>'active' FROM "MemoryNodes"
		WHERE id = 'v1:identity:user:who-leaves' ORDER BY "createdAt" DESC LIMIT 1`).Scan(&by, &at, &active))
	require.Equal(t, []any{manager, "false"}, []any{by, active})
	require.NotEmpty(t, at)
}

// Where roles decide there is no such call.
func TestNobodyLeavesTheTeamWhereRolesDecide(t *testing.T) {
	rolesDecide(t)
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	address, _, _ := olderInstance(t, ctx)
	status, _ := leavingOnNode(t, address, "", map[string]any{})
	require.Equal(t, http.StatusNotFound, status)
}
