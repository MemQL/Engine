package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// THE BULK TOOLS AT THE CLIENT BOUNDARY: who may handle an account's rows in
// bulk (AccountBulkAccess, client_boundary.go), and the move's two asks of it
// (account_move.go): the destination before anything is read, and the
// destination and each row's own account again under the authority lock.

// The rule with no database: the request memo says who is in which account
// (boundaryTestRequest) and, for a person outside their own session, what
// their stored role is (withStoredRole).
func TestOnlyAnAccountsOwnerOrDevelopersHandleItInBulk(t *testing.T) {
	e := &MemQLEngine{}
	places := map[string]map[string]auth.AccountRole{
		"staff-dev":     {"acme": auth.AccountDeveloper, "beta": auth.AccountViewer},
		"staff-owner":   {"acme": auth.AccountOwner},
		"staff-admin":   {"acme": auth.AccountAdmin},
		"staff-viewer":  {"acme": auth.AccountViewer},
		"staff-none":    {},
		"client-owner":  {"acme": auth.AccountOwner},
		"client-dev":    {"acme": auth.AccountDeveloper},
		"client-admin":  {"acme": auth.AccountAdmin},
		"client-member": {"acme": auth.AccountMember},
		"client-viewer": {"acme": auth.AccountViewer},
	}
	// A client's own person on a context that is not their own session: the
	// boundary reads their stored role (a client's, so not judged), and the
	// rule reads clientAccountRoles for them.
	clientPerson := func(user string) context.Context {
		ctx := boundaryTestRequest(places)
		withStoredRole(t, ctx, user, auth.Role("viewer"))
		return auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: user, Role: auth.Role("viewer")})
	}
	// Primary staff whose stored role is known, on a context that is not their
	// own session: judged, and read from their allowed set.
	staffBorrowed := func(user string, role auth.Role) context.Context {
		ctx := boundaryTestRequest(places)
		withStoredRole(t, ctx, user, role)
		return auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: user, Role: role})
	}
	operatorClaims := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}

	// every is an account nobody placed the caller in: only the cluster acting
	// for itself and an organization operator the boundary does not judge open
	// it (unjudgedOrganizationOperator).
	cases := []struct {
		who         string
		ctx         context.Context
		acme, every bool
	}{
		{"a primary developer the account placed as its Developer", boundaryTestSession(t, "staff-dev", auth.RoleDeveloper, places), true, false},
		{"the same developer outside their own session", staffBorrowed("staff-dev", auth.RoleDeveloper), true, false},
		{"a primary owner who owns the account", boundaryTestSession(t, "staff-owner", auth.RoleOwner, places), true, false},
		{"a primary admin placed as its Admin", boundaryTestSession(t, "staff-admin", auth.RoleAdmin, places), false, false},
		{"a primary owner placed as a Viewer", boundaryTestSession(t, "staff-viewer", auth.RoleOwner, places), false, false},
		{"a primary owner the account never admitted", boundaryTestSession(t, "staff-none", auth.RoleOwner, places), false, false},
		{"the client's own owner", clientPerson("client-owner"), true, false},
		{"the client's own owner in their own session", boundaryTestSession(t, "client-owner", auth.Role("viewer"), places), true, false},
		{"the client's own developer", clientPerson("client-dev"), true, false},
		{"the client's own admin", clientPerson("client-admin"), false, false},
		{"the client's own member", clientPerson("client-member"), false, false},
		{"the client's own viewer", clientPerson("client-viewer"), false, false},
		// The engine has no database, so this person's stored role cannot be
		// read: judged, and given no account at all, although the memo knows
		// they are its Developer.
		{"a primary developer whose stored role could not be read", auth.ContextWithAccess(boundaryTestRequest(places), &auth.AccessContext{UserId: "staff-dev", Role: auth.RoleDeveloper}), false, false},
		{"the cluster acting for itself", auth.ContextWithSystemActor(boundaryTestRequest(places), "accounts"), true, true},
		// The operator credential stays outside the boundary, and with it
		// the server's other owners that are no person.
		{"the operator credential", auth.ContextWithAccess(auth.ContextWithClaims(boundaryTestRequest(places), operatorClaims), auth.FallbackFromClaims(operatorClaims)), true, true},
		{"the local development shim", auth.ContextWithAccess(boundaryTestRequest(places), &auth.AccessContext{UserId: auth.LocalDevSubject, Role: auth.RoleOwner}), true, true},
		{"a server actor holding the owner role", auth.ContextWithAccess(boundaryTestRequest(places), &auth.AccessContext{UserId: "system:edge-publish", Role: auth.RoleOwner}), true, true},
		{"a connector", auth.ContextWithConnectorActor(boundaryTestRequest(places), "probe"), false, false},
		{"nobody", boundaryTestRequest(places), false, false},
	}
	for _, c := range cases {
		require.Equal(t, c.acme, e.AccountBulkAccess(c.ctx, "acme"), "%s, the client account acme", c.who)
		require.Equal(t, c.acme, e.AccountBulkAccess(c.ctx, accountCanonicalPrefix+"acme"), "%s, acme spelled canonical", c.who)
		require.Equal(t, c.every, e.AccountBulkAccess(c.ctx, "gamma"), "%s, an account nobody placed them in", c.who)
		require.True(t, e.AccountBulkAccess(c.ctx, "self"), "%s: the primary account is the part's question", c.who)
		require.True(t, e.AccountBulkAccess(c.ctx, selfAccountId), "%s: the primary account spelled canonical", c.who)
		require.False(t, e.AccountBulkAccess(c.ctx, ""), "%s: no account", c.who)
		require.False(t, e.AccountBulkAccess(c.ctx, "v1:catalog:item:acme"), "%s: an id that is not an account's", c.who)
	}
	// One role per account: Developer in acme does not carry to beta, where
	// the account made them a Viewer.
	require.False(t, e.AccountBulkAccess(boundaryTestSession(t, "staff-dev", auth.RoleDeveloper, places), "beta"))
}
