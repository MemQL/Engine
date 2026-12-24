package app

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/sdk/go/client"
)

// assistant_flow_db_test.go -- the whole way of an assistant over both nodes of
// an instance, from the address of a door to the end of its connection.
//
// EVERYBODY HERE STANDS OUTSIDE. The assistant is given one address, a door's.
// Each address it asks next it takes from the answer before, so what one node
// says has to be what the other one serves. The person has a browser and a
// passkey, and does what the pages' scripts do with what is on the page.

// AN ASSISTANT CONNECTS, READS FOR ITS PERSON, REFRESHES, AND IS ENDED BY THEM.
//
// The sign-in node and the API node are started as their programs start them, on
// a brand-new database. The person is one the owner brought in, so that what they
// may see is not everything, and their role can change. They connect the
// assistant twice: at the instance's own door, and at the front door of their
// account, whose people sign in on another host and with another passkey.
//
// What the assistant's token says was written by the one node, and is judged and
// handed to the app by the other: the app's answer has the person, the session,
// the account and the door in it, and they are held to what the person's own
// page says of the connection.
func TestAnAssistantConnectsCallsAndIsEnded(t *testing.T) {
	const (
		theirDoor = "https://api.memql.acme.test/mcp"
		theirPage = "https://id.memql.acme.test"
		personID  = "grace"
	)
	openFrontDoor, pin := declareFrontDoors(t), serveNoticeboard(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	instance := startFreshInstance(t, ctx, "an assistant's whole way over both nodes")
	openFrontDoor(ctx, instance.signIn, "memql.acme.test", "v1:accounts:account:self")

	ownersKey, ownersHandle := claimFreshOwner(t, ctx, instance.signInHTTP)
	owner, err := client.Connect(ctx, client.ConnectConfig{
		Endpoint: instance.apiStream,
		Token:    passkeySignIn(t, ctx, instance.signInHTTP, ownersKey, string(ownersHandle), "owner").AccessToken,
		Logger:   instance.api.Logger,
	})
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	passkey, handle := bringIn(t, ctx, owner, instance.signInHTTP, client.CreateUserArgs{
		UserId: personID, DisplayName: "Grace", PrimaryEmail: "grace@example.test", Role: "developer",
	})
	own := passkeySignIn(t, ctx, instance.signInHTTP, passkey, handle, "own").AccessToken
	grace := &person{handle: handle, passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: passkey}, outside: outside{
		"identity.test": instance.signInHTTP, "id.memql.acme.test": instance.signInHTTP,
		"api.test": instance.apiHTTP, "api.memql.acme.test": instance.apiHTTP,
	}}
	for forUserID, texts := range map[string][]string{personID: {"Call the printer", "Water the plants"}, string(ownersHandle): {"Pay the rent"}} {
		for _, text := range texts {
			pin(ctx, instance.api, forUserID, text)
		}
	}

	// 1. to 6. The way in.
	atOurs := grace.connects(t, helperDoor)

	// 7. It reads what the person themselves reads.
	theirs := read[struct {
		Result struct{ Data []map[string]any }
	}](t, grace.post(t, "https://api.test/memql/query", "Bearer "+own, map[string]string{"query": "query noticesForMe()"})).Result.Data
	require.Equal(t, []map[string]any{{"text": "Call the printer"}, {"text": "Water the plants"}}, theirs)
	first := atOurs.requireLetIn(t)
	require.Equal(t, map[string][]map[string]any{"noticesForMe": theirs}, first.Ran)
	require.NotEmpty(t, first.Who.SessionID)
	require.Equal(t, Assistant{UserID: "v1:identity:user:" + personID, Name: "Grace", Label: "helper", Account: "self",
		AccountName: "Example Organization", Door: helperDoor, SessionID: first.Who.SessionID}, first.Who)

	// 8. The way everybody else asks is shut to it.
	away := atOurs.post(t, "https://api.test/memql/query", "Bearer "+atOurs.AccessToken, map[string]string{"query": "query noticesForMe()"})
	require.Equal(t, http.StatusUnauthorized, away.status, "%s", away.body)
	require.Contains(t, string(away.body), `"caller_class_rejected"`)

	// 9. It refreshes, and goes on in the same session.
	atOurs.gets(t, atOurs.refreshing())
	require.Equal(t, first, atOurs.requireLetIn(t))

	// The front door of the account is a door of its own. What opens the one does
	// not open the other, and each says where to read about itself.
	grace.addPasskey(t, theirPage, own)
	atTheirs := grace.connects(t, theirDoor)
	second := atTheirs.requireLetIn(t)
	require.Equal(t, first.Ran, second.Ran)
	require.NotEqual(t, atOurs.pointer, atTheirs.pointer)
	atOurs.requireShutOut(t, theirDoor, atTheirs.pointer)
	atTheirs.requireShutOut(t, helperDoor, atOurs.pointer)

	// The owner changes the person's role, on the API node. The token was given for
	// the role before and opens the door no more; the sign-in node gives one for
	// the new role.
	administer(t, ctx, owner, &memqlv1.IdentityAdminMsg{RequestId: "role", Request: &memqlv1.IdentityAdminMsg_SetUserRole{
		SetUserRole: &memqlv1.SetUserRoleRequest{UserId: personID, Role: "admin"},
	}})
	for _, h := range []*helper{atOurs, atTheirs} {
		h.requireShutOut(t, h.door, h.pointer)
		h.gets(t, h.refreshing())
	}
	require.Equal(t, first, atOurs.requireLetIn(t))
	require.Equal(t, second, atTheirs.requireLetIn(t))

	// 10. The person sees both connections, by the sessions that the doors were told
	// of, and ends the first.
	shown := grace.connections(t, nodesIdentityOrigin)
	require.Len(t, shown.Connections, 2, "a refresh makes no connection, and neither does a change of role")
	for i, want := range []saysNoticeboard{second, first} { // the latest connected first
		got := shown.Connections[i]
		require.Equal(t, []string{want.Who.SessionID, "Helper", want.Who.AccountName}, []string{got.ID, got.Assistant, got.Account})
		require.Equal(t, want.Who.Door, "https://"+got.Door+"/mcp")
	}
	left := read[identityhttp.WebAuthnLoginFinishResponse](t, grace.post(t, nodesIdentityOrigin+"/connections/end", "",
		identityhttp.EndConnectionRequest{Ticket: shown.Ticket, SessionId: first.Who.SessionID}))
	require.Equal(t, shown.Connections[:1], left.Connections)

	// 11. The assistant still holds its tokens. The door takes the one no more and
	// the other gets it nothing, while the connection the person kept goes on.
	requireEnded := func(h *helper) {
		t.Helper()
		h.requireShutOut(t, h.door, h.pointer)
		refused := h.asksForTokens(t, h.refreshing())
		require.Equal(t, http.StatusBadRequest, refused.status, "%s", refused.body)
		require.Contains(t, string(refused.body), `"invalid_grant"`)
	}
	requireEnded(atOurs)
	require.Equal(t, second, atTheirs.requireLetIn(t))

	// They end that one too, on the page of their own front door.
	shown = grace.connections(t, theirPage)
	require.Equal(t, left.Connections, shown.Connections)
	left = read[identityhttp.WebAuthnLoginFinishResponse](t, grace.post(t, theirPage+"/connections/end", "",
		identityhttp.EndConnectionRequest{Ticket: shown.Ticket, SessionId: second.Who.SessionID}))
	require.Empty(t, left.Connections)
	requireEnded(atTheirs)
}

// AN ASSISTANT THAT THE INSTANCE DOES NOT LIST GETS NOWHERE, and the instance
// keeps nothing of it but the trail of what it tried.
//
// It knows all that the listed one knows: the address of the door, and what the
// door and the sign-in node tell everybody. One that says it is the listed one
// and wants the code somewhere else gets no further.
func TestAnUnknownAssistantGetsNowhere(t *testing.T) {
	serveNoticeboard(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	instance := startFreshInstance(t, ctx, "an assistant that the instance does not list")
	world := outside{"identity.test": instance.signInHTTP, "api.test": instance.apiHTTP}
	_, server := world.findsTheWayIn(t, helperDoor)
	require.Empty(t, server.RegistrationEndpoint, "nobody is told how to list themselves")

	begins := func(clientID, callback string) answered {
		t.Helper()
		return world.post(t, nodesIdentityOrigin+"/auth/webauthn/login/begin", "", identityhttp.WebAuthnLoginBeginRequest{
			ClientId: clientID, RedirectURI: callback, State: helperState,
			CodeChallenge: helperChallenge, CodeChallengeMethod: "S256", Resource: helperDoor,
		})
	}
	const listed, callback = "https://assistant.example/client.json", "https://assistant.example/callback"

	before := signInRows(t, ctx, instance)
	for name, unknown := range map[string]struct {
		clientID, callback string
		refreshes          string // what a refresh with that id is refused with
	}{
		"an id of its own":      {"https://elsewhere.example/client.json", callback, "invalid_client"},
		"a callback of its own": {listed, "https://elsewhere.example/callback", "invalid_grant"},
	} {
		t.Run(name, func(t *testing.T) {
			// The browser stays on a page that leads nowhere.
			page := world.get(t, asksToConnect(server.AuthorizationEndpoint, unknown.clientID, unknown.callback, helperDoor))
			require.Equal(t, http.StatusBadRequest, page.status, "%s", page.body)
			require.Contains(t, string(page.body), "This app is not allowed to connect here.")
			require.NotRegexp(t, `<(a|form|script|button)\b|\.example`, string(page.body))
			// What the page's script would ask next is refused too, and so is what comes
			// after it.
			refusedWith := func(code string, answer answered) {
				t.Helper()
				require.Equal(t, http.StatusBadRequest, answer.status, "%s", answer.body)
				require.Contains(t, string(answer.body), `"`+code+`"`)
			}
			refusedWith("invalid_client", begins(unknown.clientID, unknown.callback))
			client := &helper{outside: world, tokenEndpoint: server.TokenEndpoint}
			refusedWith("invalid_client", client.asksForTokens(t, url.Values{"grant_type": {"authorization_code"}, "code": {"made-up"},
				"code_verifier": {helperVerifier}, "client_id": {unknown.clientID}, "redirect_uri": {unknown.callback}, "resource": {helperDoor}}))
			refusedWith(unknown.refreshes, client.asksForTokens(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"made-up"},
				"client_id": {unknown.clientID}, "resource": {helperDoor}}))
		})
	}
	require.Equal(t, before, signInRows(t, ctx, instance))

	// The listed one is given the page there, and a challenge for the passkey.
	page := world.get(t, asksToConnect(server.AuthorizationEndpoint, listed, callback, helperDoor))
	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	require.Equal(t, http.StatusOK, begins(listed, callback).status)
	require.Equal(t, before["identity_webauthn_challenges"]+1, signInRows(t, ctx, instance)["identity_webauthn_challenges"])
}
