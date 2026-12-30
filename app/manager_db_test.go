package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/memql"
)

// managerAnswered is what a node answers about the Manager.
type managerAnswered struct {
	Manager                            *struct{ UserID, Name string }
	Invited, Name, Revision, Challenge string
	Roles, Permissions                 []string
	DaysToBringBack, ErasedAfterDays   int
	New, Create, Done                  bool
	ErrorCode                          string
	GoesOn                             []memql.GoesOn
	Options                            struct{ PublicKey struct{ Challenge string } }
}

func managerOnNode(t *testing.T, address, token string, request map[string]any) (int, managerAnswered) {
	t.Helper()
	status, body := shellAsksNode(t, address, "/auth/manager", token, request)
	var said managerAnswered
	if len(body) > 0 && body[0] == '{' {
		require.NoError(t, json.Unmarshal(body, &said), string(body))
	}
	return status, said
}

// confirms goes through an act about the Manager as its page does: it reads what the act comes
// to, asks for a challenge, and touches a passkey, or makes one. last changes what is sent then.
func confirms(t *testing.T, address, token string, passkey *nodesPasskey, handle string, request map[string]any, last map[string]any) (int, managerAnswered) {
	t.Helper()
	send := map[string]any{}
	for key, value := range request {
		send[key] = value
	}
	status, said := managerOnNode(t, address, token, send)
	if status != http.StatusOK {
		return status, said
	}
	send["revision"] = said.Revision
	if status, said = managerOnNode(t, address, token, send); status != http.StatusOK {
		return status, said
	}
	require.NotEmpty(t, said.Challenge)
	passkey.origin = nodesShellOrigin
	defer func() { passkey.origin = nodesIdentityOrigin }()
	send["challenge"] = said.Challenge
	if said.Create {
		send["credential"] = passkey.create(t, said.Options.PublicKey.Challenge)
	} else {
		send["credential"] = passkey.assert(t, said.Options.PublicKey.Challenge, handle)
	}
	for key, value := range last {
		send[key] = value
	}
	return managerOnNode(t, address, token, send)
}

func managerKey(t *testing.T, to string) string {
	t.Helper()
	select {
	case letter := <-mailedLetters:
		if letter.subject == "Your invitation was accepted" { // of the one before, to the Owner
			return managerKey(t, to)
		}
		require.Equal(t, []string{to, "You are invited to be the Manager"}, []string{letter.to, letter.subject})
		_, key, _ := strings.Cut(letter.text, nodesShellOrigin+"/identity/setup#manager=")
		return strings.Fields(key)[0]
	case <-time.After(10 * time.Second):
		t.Fatal("no letter came")
		return ""
	}
}

// THE OWNER NAMES A MANAGER, on running nodes: each of the two touches a passkey for what they
// saw, the key goes to the address alone, and somebody new comes in by it as the Manager. What
// is refused and what ends is tried in component/memql.
func TestTheOwnerNamesAManager(t *testing.T) {
	keepProcessState(t)
	for _, slug := range []string{"one", "another"} {
		auth.RegisterTeamRole(slug, "The role "+slug, "settings/automations")
		t.Cleanup(func() { auth.UnregisterTeamRole(slug) })
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	m := startManaged(t, ctx)
	a, b := m.signIn[0], m.signIn[1]
	owner := passkeySignIn(t, ctx, a, m.owner, m.handle, "owner").AccessToken
	manager := passkeySignIn(t, ctx, b, m.manager, theManager, "manager").AccessToken
	read := map[string]any{"action": "read"}

	status, _ := managerOnNode(t, a, "", read)
	require.Equal(t, http.StatusUnauthorized, status)
	status, said := managerOnNode(t, a, manager, read)
	require.Equal(t, []any{http.StatusForbidden, "manager_not_yours"}, []any{status, said.ErrorCode})
	status, said = managerOnNode(t, a, owner, read)
	require.Equal(t, []any{http.StatusOK, theManager}, []any{status, said.Manager.UserID})
	invites := func(email string) map[string]any { return map[string]any{"action": "invite", "email": email} }
	status, said = managerOnNode(t, a, owner, invites("next@example.test"))
	require.Equal(t, []any{http.StatusForbidden, "manager_there"}, []any{status, said.ErrorCode})

	// The Manager stops, and the passkey is good for what was chosen and nothing else.
	ends := map[string]any{"action": "end", "roles": []string{"shipped-one"}}
	for name, last := range map[string]map[string]any{
		"other roles": {"roles": []string{"shipped-another"}}, "whom to keep": {"keep": []string{}}, "removed": {"remove": true},
	} {
		status, said = confirms(t, a, owner, m.owner, m.handle, ends, last)
		require.Equal(t, []any{http.StatusForbidden, "passkey_refused"}, []any{status, said.ErrorCode}, name)
	}
	status, said = confirms(t, a, owner, m.manager, theManager, ends, nil)
	require.Equal(t, []any{http.StatusForbidden, "passkey_refused"}, []any{status, said.ErrorCode}, "the passkey of another")
	// A role that is not there is refused before anybody touches a passkey.
	_, said = managerOnNode(t, a, owner, map[string]any{"action": "end"})
	require.Equal(t, []int{30, 30}, []int{said.DaysToBringBack, said.ErasedAfterDays})
	status, said = managerOnNode(t, a, owner, map[string]any{"action": "end", "roles": []string{"none-such"}, "revision": said.Revision})
	require.Equal(t, []any{http.StatusForbidden, "role_unknown", ""}, []any{status, said.ErrorCode, said.Challenge})
	status, said = confirms(t, a, owner, m.owner, m.handle, ends, nil)
	require.Equal(t, []any{http.StatusOK, true}, []any{status, said.Done}, said.ErrorCode)

	// Somebody new.
	status, said = confirms(t, b, owner, m.owner, m.handle, invites("Next@example.test"), nil)
	require.Equal(t, []any{http.StatusOK, "next@example.test"}, []any{status, said.Invited}, said.ErrorCode)
	key := managerKey(t, "next@example.test")
	next := newNodesPasskey(t)
	accepts := map[string]any{"action": "accept", "key": key, "name": "Next"}
	status, said = managerOnNode(t, b, "", accepts)
	require.Equal(t, []any{http.StatusOK, true}, []any{status, said.New})
	status, said = confirms(t, b, "", next, "", accepts, map[string]any{"name": " "})
	require.Equal(t, []any{http.StatusForbidden, "manager_name_missing"}, []any{status, said.ErrorCode})
	status, said = confirms(t, b, "", next, "", accepts, map[string]any{"name": "Another"})
	require.Equal(t, []any{http.StatusForbidden, "passkey_refused"}, []any{status, said.ErrorCode}, "another name than the one they made it for")
	status, said = confirms(t, a, "", next, "", accepts, nil)
	require.Equal(t, []any{http.StatusOK, true}, []any{status, said.Done}, said.ErrorCode)
	status, said = managerOnNode(t, b, "", accepts)
	require.Equal(t, []any{http.StatusForbidden, "manager_offer_over"}, []any{status, said.ErrorCode}, "once")
	_, said = managerOnNode(t, b, owner, read)
	require.Equal(t, "Next", said.Manager.Name)
	token := passkeySignIn(t, ctx, b, next, said.Manager.UserID, "next").AccessToken
	require.Empty(t, waysBackOnNode(t, a, token, map[string]any{"action": "read"}), "they are the Manager")

	// They are removed, and somebody of the team takes the place with the passkey that they have.
	status, said = confirms(t, a, owner, m.owner, m.handle, map[string]any{"action": "end", "remove": true}, nil)
	require.Equal(t, []any{http.StatusOK, true}, []any{status, said.Done}, said.ErrorCode)
	status, said = confirms(t, a, owner, m.owner, m.handle, invites("manager@example.test"), nil)
	require.Equal(t, http.StatusOK, status, said.ErrorCode)
	again := managerKey(t, "manager@example.test")
	accepts = map[string]any{"action": "accept", "key": again}
	status, said = managerOnNode(t, a, "", accepts)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, []any{"Manager", []string{"The role one"}, false}, []any{said.Name, said.Roles, said.New}, "they see what ends")
	status, said = confirms(t, a, "", m.owner, m.handle, accepts, nil)
	require.Equal(t, []any{http.StatusForbidden, "passkey_refused"}, []any{status, said.ErrorCode})
	status, said = confirms(t, a, "", m.manager, theManager, accepts, nil)
	require.Equal(t, []any{http.StatusOK, true}, []any{status, said.Done}, said.ErrorCode)
	_, said = managerOnNode(t, b, owner, read)
	require.Equal(t, theManager, said.Manager.UserID)

	for _, log := range m.log {
		for _, secret := range []string{key, again} {
			require.Empty(t, log.linesWith(secret))
		}
	}
	var stored bool
	require.NoError(t, m.nodes[0].BunDB().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM "MemoryNodes" x WHERE position(? IN x::text) > 0) OR EXISTS (SELECT 1 FROM identity_ownership x WHERE position(? IN x::text) > 0)`, key, again).Scan(&stored))
	require.False(t, stored)
}

// An invitation whose letter did not go is none, and the next one goes at once.
func TestTheOwnerHearsThatAnInvitationDidNotGo(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	m := startManaged(t, ctx)
	owner := passkeySignIn(t, ctx, m.signIn[0], m.owner, m.handle, "owner").AccessToken
	_, said := confirms(t, m.signIn[0], owner, m.owner, m.handle, map[string]any{"action": "end", "remove": true}, nil)
	require.True(t, said.Done, said.ErrorCode)
	invite := map[string]any{"action": "invite", "email": "next@example.test"}
	refusesLetters.Store(true)
	t.Cleanup(func() { refusesLetters.Store(false) })
	status, said := confirms(t, m.signIn[0], owner, m.owner, m.handle, invite, nil)
	require.Equal(t, []any{http.StatusServiceUnavailable, "invitation_not_sent"}, []any{status, said.ErrorCode})
	refusesLetters.Store(false)
	status, said = confirms(t, m.signIn[0], owner, m.owner, m.handle, invite, nil)
	require.Equal(t, http.StatusOK, status, said.ErrorCode)
	key := managerKey(t, "next@example.test")
	status, said = managerOnNode(t, m.signIn[1], owner, map[string]any{"action": "withdraw"})
	require.Equal(t, []any{http.StatusOK, true}, []any{status, said.Done})
	status, said = managerOnNode(t, m.signIn[1], "", map[string]any{"action": "accept", "key": key})
	require.Equal(t, []any{http.StatusForbidden, "manager_offer_over"}, []any{status, said.ErrorCode})
}
