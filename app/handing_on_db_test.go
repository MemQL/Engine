package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/memql"
)

type handOverAsks struct {
	Create          bool
	Former, Manager *struct {
		UserID, Name string
		Suspended    bool
		GoesOn       []memql.GoesOn
	}
	Roles     []struct{ ID, Name string }
	Revision  string
	ErrorCode string
	Accepted  bool
	Challenge string
	Options   struct {
		PublicKey struct {
			Challenge string
			User      struct{ ID string }
		}
	}
}

func handOverOnNode(t *testing.T, address, token string, request map[string]any) (int, handOverAsks) {
	t.Helper()
	status, body := ownershipOnNode(t, address, token, request)
	var said handOverAsks
	if len(body) > 0 && body[0] == '{' {
		require.NoError(t, json.Unmarshal(body, &said), string(body))
	}
	return status, said
}

// AN INSTANCE IS HANDED ON WITH ITS TEAM, on running nodes: whoever accepts says what becomes of
// the former Owner and of the Manager, and each passkey is good for what was chosen with it and
// for nothing else. What the choices do is tried in component/memql.
func TestAnInstanceIsHandedOnWithItsTeam(t *testing.T) {
	keepProcessState(t)
	auth.RegisterTeamRole("one", "The role one", "settings/automations")
	t.Cleanup(func() { auth.UnregisterTeamRole("one") })
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	m := startManaged(t, ctx)
	a, b := m.signIn[0], m.signIn[1]
	owner := passkeySignIn(t, ctx, a, m.owner, m.handle, "owner").AccessToken

	// touches answers a challenge with a passkey. last changes what is sent with it.
	touches := func(address, token string, passkey *nodesPasskey, handle string, request, last map[string]any) (int, handOverAsks) {
		t.Helper()
		status, said := handOverOnNode(t, address, token, request)
		require.Equal(t, http.StatusOK, status, said.ErrorCode)
		passkey.origin = nodesShellOrigin
		defer func() { passkey.origin = nodesIdentityOrigin }()
		send := maps.Clone(request)
		send["challenge"] = said.Challenge
		if said.Create {
			send["credential"] = passkey.create(t, said.Options.PublicKey.Challenge)
		} else {
			send["credential"] = passkey.assert(t, said.Options.PublicKey.Challenge, handle)
		}
		maps.Copy(send, last)
		return handOverOnNode(t, address, token, send)
	}

	invites := map[string]any{"action": "invite", "scope": "instance", "email": "next@example.test"}
	wrong := maps.Clone(invites)
	wrong["team"] = []string{theManager}
	status, said := handOverOnNode(t, a, owner, wrong)
	require.Equal(t, []any{http.StatusForbidden, "handover_own_team", ""}, []any{status, said.ErrorCode, said.Challenge}, "before a passkey is touched")
	status, _ = touches(a, owner, m.owner, m.handle, invites, map[string]any{"team": []string{}})
	require.Equal(t, http.StatusForbidden, status, "another list than the one that was confirmed")
	status, _ = touches(a, owner, m.owner, m.handle, invites, nil)
	require.Equal(t, http.StatusOK, status)
	var proof string
	select {
	case letter := <-mailedInvitations:
		require.Equal(t, "the Owner", letter.Role)
		_, proof, _ = strings.Cut(letter.Link, "#handoff=")
	case <-time.After(5 * time.Second):
		t.Fatal("no invitation came")
	}

	memql.RegisterGoesOn("one", func(context.Context, *sql.DB, []string) (map[string][]memql.GoesOn, error) {
		return map[string][]memql.GoesOn{theManager: {{Kind: "website", ID: "w", Name: "Shop", Says: "It is read as this person."}}}, nil
	})
	t.Cleanup(func() { memql.UnregisterGoesOn("one") })
	goesOn := []memql.GoesOn{{App: "one", Kind: "website", ID: "w", Name: "Shop", Says: "It is read as this person."}}
	status, asks := handOverOnNode(t, b, "", map[string]any{"action": "review", "proof": proof})
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, []any{false, goesOn}, []any{asks.Manager.Suspended, asks.Manager.GoesOn})
	require.Empty(t, asks.Former.GoesOn)
	_, ends := managerOnNode(t, a, owner, map[string]any{"action": "end"})
	require.Equal(t, goesOn, ends.GoesOn)
	require.Equal(t, []any{true, m.handle, theManager}, []any{asks.Create, asks.Former.UserID, asks.Manager.UserID})
	require.Contains(t, asks.Roles, struct{ ID, Name string }{"shipped-one", "The role one"})
	accepts := map[string]any{"action": "accept", "proof": proof, "name": "Next"}
	for _, code := range []string{"handover_answer_missing", "handover_manager_missing", "role_unknown", ""} {
		status, said = handOverOnNode(t, b, "", accepts)
		if code == "" {
			require.Equal(t, http.StatusOK, status, said.ErrorCode)
			break
		}
		require.Equal(t, []any{http.StatusForbidden, code, ""}, []any{status, said.ErrorCode, said.Challenge}, "before a passkey is made")
		switch code {
		case "handover_answer_missing":
			accepts["revision"], accepts["former"] = asks.Revision, map[string]any{"is": "manager"}
		case "handover_manager_missing":
			accepts["manager"] = map[string]any{"is": "member", "roles": []string{"none-such"}}
		default:
			accepts["manager"] = map[string]any{"is": "member", "roles": []string{"shipped-one"}}
		}
	}
	next := newNodesPasskey(t)
	for name, last := range map[string]map[string]any{
		"another place for the former Owner": {"former": map[string]any{"is": "gone"}},
		"another for the Manager":            {"manager": map[string]any{"is": "gone"}},
		"another name":                       {"name": "Another"},
	} {
		status, _ = touches(b, "", next, "", accepts, last)
		require.Equal(t, http.StatusForbidden, status, name)
	}
	status, said = touches(b, "", next, "", accepts, nil)
	require.Equal(t, []any{http.StatusOK, true}, []any{status, said.Accepted}, said.ErrorCode)

	var handle string
	require.NoError(t, m.nodes[0].BunDB().QueryRowContext(ctx, `SELECT id FROM "MemoryNodes" WHERE concept = 'v1:identity:user' AND payload->>'role' = 'owner' ORDER BY "createdAt" DESC LIMIT 1`).Scan(&handle))
	token := passkeySignIn(t, ctx, a, next, strings.TrimPrefix(handle, "v1:identity:user:"), "next").AccessToken
	_, now := managerOnNode(t, a, token, map[string]any{"action": "read"})
	require.Equal(t, m.handle, now.Manager.UserID)
	former := passkeySignIn(t, ctx, b, m.owner, m.handle, "former").AccessToken
	status, now = managerOnNode(t, b, former, map[string]any{"action": "read"})
	require.Equal(t, []any{http.StatusForbidden, "manager_not_yours"}, []any{status, now.ErrorCode})
}
