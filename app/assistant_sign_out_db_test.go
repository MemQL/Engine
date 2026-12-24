package app

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/memql"
)

// A SIGN-OUT LEAVES AN ASSISTANT CONNECTED, AND SIGNING OUT EVERYWHERE DOES NOT.
//
// The person has two connections beside the sign-in of their browser, on the two nodes
// of an instance. The sign-out ends what the browser is signed in with, and with a token
// of the assistant's it ends nothing. In the list of the person's sessions a connection
// is one like the others: they end one there by itself, and then every session at once.
//
// The trail has each session that ended once, as ended by the person, and no other.
func TestASignOutLeavesAnAssistantAndSigningOutEverywhereDoesNot(t *testing.T) {
	serveNoticeboard(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	instance := startFreshInstance(t, ctx, "what a sign-out ends, and what signing out everywhere does")
	passkey, handle := claimFreshOwner(t, ctx, instance.signInHTTP)
	signsIn := func(state string) signedInTokens {
		t.Helper()
		return passkeySignIn(t, ctx, instance.signInHTTP, passkey, string(handle), state)
	}
	owner := &person{handle: string(handle), passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: passkey},
		outside: outside{"identity.test": instance.signInHTTP, "api.test": instance.apiHTTP}}
	conn, err := grpc.NewClient(instance.apiStream, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	api := &replica{conn: conn}

	browser := signsIn("the browser that signs out")
	first, second := owner.connects(t, helperDoor), owner.connects(t, helperDoor)
	one, other := first.requireLetIn(t).Who.SessionID, second.requireLetIn(t).Who.SessionID
	require.NotEqual(t, one, other)

	// reasons is why each session ended that the trail says the person ended.
	reasons := func() map[string][]string {
		t.Helper()
		var events []struct{ Session, Reason string }
		require.NoError(t, instance.signIn.BunDB().NewRaw(`SELECT payload->>'targetId' AS session, payload->'detail'->>'reason' AS reason FROM "MemoryNodes"
			WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = 'session_revoked' AND payload->>'actorUserId' = ?`, "v1:identity:user:"+string(handle)).Scan(ctx, &events))
		by := map[string][]string{}
		for _, event := range events {
			session := memql.BareShortId(event.Session)
			by[session] = append(by[session], event.Reason)
		}
		return by
	}
	requireOver := func(h *helper) {
		t.Helper()
		h.requireShutOut(t, helperDoor, h.pointer)
		require.Equal(t, http.StatusBadRequest, h.asksForTokens(t, h.refreshing()).status)
	}

	// The sign-out, with the browser's token and with each of the two assistants'.
	for _, token := range []string{browser.RefreshToken, first.RefreshToken, second.RefreshToken} {
		status, body := postToNode(t, instance.signInHTTP, "/auth/logout", "", map[string]string{"refresh_token": token})
		require.Equal(t, http.StatusNoContent, status, "%s", body)
	}
	_, _, err = api.dial(t, browser.AccessToken)
	require.True(t, refusedAs(err, "session_revoked"), "the browser is still signed in: %v", err)
	require.Equal(t, one, first.requireLetIn(t).Who.SessionID)
	require.Equal(t, other, second.requireLetIn(t).Who.SessionID)
	require.Len(t, reasons(), 1)
	require.Empty(t, reasons()[memql.BareShortId(one)])

	// One of the two in the list of their sessions, from another browser.
	stream, _, err := api.dial(t, signsIn("another browser").AccessToken)
	require.NoError(t, err)
	answer := func(message *memqlv1.MemqlClientMessage) *memqlv1.MemqlServerMessage {
		t.Helper()
		require.NoError(t, stream.Send(message))
		for {
			got, err := stream.Recv()
			require.NoError(t, err)
			if got.GetCorrelateTo() == message.GetMessageId() {
				return got
			}
		}
	}
	ended := answer(&memqlv1.MemqlClientMessage{MessageId: "one", Payload: &memqlv1.MemqlClientMessage_RevokeSession{
		RevokeSession: &memqlv1.RevokeSessionMsg{RequestId: "one", SessionId: one}}})
	require.True(t, ended.GetRevokeSessionResult().GetSuccess(), "%v", ended)
	requireOver(first)
	require.Equal(t, other, second.requireLetIn(t).Who.SessionID)
	require.Equal(t, []string{"user_action"}, reasons()[memql.BareShortId(one)])
	require.Empty(t, reasons()[memql.BareShortId(other)])

	// And everywhere.
	before := len(reasons())
	everywhere := answer(&memqlv1.MemqlClientMessage{MessageId: "all", Payload: &memqlv1.MemqlClientMessage_RevokeAllSessions{
		RevokeAllSessions: &memqlv1.RevokeAllSessionsMsg{RequestId: "all"}}}).GetRevokeAllSessionsResult()
	require.True(t, everywhere.GetSuccess(), "%v", everywhere)
	requireOver(second)
	require.Equal(t, []string{"user_action"}, reasons()[memql.BareShortId(one)])
	require.Equal(t, []string{"all_sessions"}, reasons()[memql.BareShortId(other)])
	require.Len(t, reasons(), before+int(everywhere.GetRevokedCount()))
}
