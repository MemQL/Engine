package auth

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	componentAuth "github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// The two capabilities read the caller's identity off the request context, the
// one component/auth.UserIdentityFromContext resolves from the verified
// token's claims, and answer one node each.

// signedIn is a request context carrying a verified token's claims.
func signedIn(claims map[string]any) context.Context {
	return componentAuth.ContextWithClaims(context.Background(), claims)
}

// onePayload asserts a single node and decodes its payload.
func onePayload(t *testing.T, nodes []memorynodes.MemoryNode, err error) (memorynodes.MemoryNode, map[string]any) {
	t.Helper()
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(nodes[0].Payload, &payload))
	return nodes[0], payload
}

// The integration is named "auth" and offers exactly the two capabilities the
// DSL's authResolveUser and authCheckPermission name.
func TestTheAuthIntegrationOffersResolveUserAndCheckPermission(t *testing.T) {
	a := NewAuthIntegration()
	require.Equal(t, "auth", a.IntegrationName())
	byName := map[string]bool{}
	for _, c := range a.Capabilities() {
		require.NotNil(t, c.Handler, "%s has no handler", c.Name)
		byName[c.Name] = true
		if c.Name == "checkPermission" {
			require.Equal(t, map[string]string{"role": "string"}, c.ArgsSchema)
		}
	}
	require.Equal(t, map[string]bool{"resolveUser": true, "checkPermission": true}, byName)
}

// resolveUser answers who the caller is: subject, email, first and last name
// and role, as the token carries them, stamped with when it was resolved.
func TestResolveUserAnswersTheCallersIdentity(t *testing.T) {
	ctx := signedIn(map[string]any{
		"sub": "user-1", "email": "person@example.test",
		"given_name": "Given", "family_name": "Family", "role": "developer",
	})
	before := time.Now().UTC().Truncate(time.Second)

	nodes, err := NewAuthIntegration().handleResolveUser(ctx, nil, 0)
	node, payload := onePayload(t, nodes, err)

	require.Equal(t, "auth-user:user-1", node.ID)
	require.Equal(t, "integration:auth:user", node.Concept)
	require.Equal(t, memorynodes.NodeTypeObject, node.Type)
	require.Equal(t, "user-1", payload["subject"])
	require.Equal(t, "person@example.test", payload["email"])
	require.Equal(t, "Given", payload["firstName"])
	require.Equal(t, "Family", payload["lastName"])
	require.Equal(t, "developer", payload["role"])
	resolvedAt, err := time.Parse(time.RFC3339, payload["resolvedAt"].(string))
	require.NoError(t, err, "resolvedAt is not RFC 3339")
	require.False(t, resolvedAt.Before(before), "resolvedAt %s is earlier than the call", resolvedAt)
}

// A call that carries no identity is refused, and the error says why.
func TestResolveUserRefusesACallWithNoIdentity(t *testing.T) {
	nodes, err := NewAuthIntegration().handleResolveUser(context.Background(), nil, 0)
	require.Nil(t, nodes)
	require.ErrorContains(t, err, "no authenticated user in context")
	require.True(t, errors.Is(err, componentAuth.ErrUserIdentityNotFound))
}

// checkPermission is an EQUALITY of the caller's role string with the role
// asked for, not a rank or capability check: an owner asked about "developer"
// does not have it, and neither does a role spelled in another case.
func TestCheckPermissionComparesTheRoleStringForEquality(t *testing.T) {
	authtest.RolesDecide(t)
	cases := []struct {
		name     string
		callerIs string
		asked    string
		hasRole  bool
	}{
		{name: "the same role", callerIs: "owner", asked: "owner", hasRole: true},
		{name: "another role", callerIs: "viewer", asked: "owner", hasRole: false},
		{name: "a lower role than the caller's", callerIs: "owner", asked: "developer", hasRole: false},
		{name: "the same role in another case", callerIs: "owner", asked: "Owner", hasRole: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := signedIn(map[string]any{"sub": "user-1", "role": tc.callerIs})
			nodes, err := NewAuthIntegration().handleCheckPermission(ctx, map[string]any{"role": tc.asked}, 0)
			node, payload := onePayload(t, nodes, err)

			require.Equal(t, "auth-check:user-1:"+tc.asked, node.ID)
			require.Equal(t, "integration:auth:permission", node.Concept)
			require.Equal(t, memorynodes.NodeTypeObject, node.Type)
			require.Equal(t, "user-1", payload["subject"])
			require.Equal(t, tc.asked, payload["role"])
			require.Equal(t, tc.hasRole, payload["hasRole"])
			_, err = time.Parse(time.RFC3339, payload["checkedAt"].(string))
			require.NoError(t, err, "checkedAt is not RFC 3339")
		})
	}
}

// A role is required, and it is asked for before the caller is: a call with
// neither is refused for the missing role.
func TestCheckPermissionRequiresARole(t *testing.T) {
	ctx := signedIn(map[string]any{"sub": "user-1", "role": "owner"})
	for _, args := range []map[string]any{nil, {}, {"role": ""}, {"role": 7}} {
		nodes, err := NewAuthIntegration().handleCheckPermission(ctx, args, 0)
		require.Nil(t, nodes)
		require.EqualError(t, err, "auth.checkPermission requires role", "args %v", args)
	}
	_, err := NewAuthIntegration().handleCheckPermission(context.Background(), map[string]any{}, 0)
	require.EqualError(t, err, "auth.checkPermission requires role")
}

// A call that names a role but carries no identity is refused.
func TestCheckPermissionRefusesACallWithNoIdentity(t *testing.T) {
	nodes, err := NewAuthIntegration().handleCheckPermission(context.Background(), map[string]any{"role": "owner"}, 0)
	require.Nil(t, nodes)
	require.ErrorContains(t, err, "no authenticated user in context")
	require.True(t, errors.Is(err, componentAuth.ErrUserIdentityNotFound))
}
