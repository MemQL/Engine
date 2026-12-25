package identity

import (
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	componentIdentity "github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/memql"
)

// invitingNode is the integration as a node has it, over an engine that finds nothing.
func invitingNode(t *testing.T, engine *beginFakeEngine) *IdentityIntegration {
	t.Helper()
	i := NewIdentityIntegrationWithEngine(engine, nil, nil)
	admin, err := adminops.New(&adminops.Service{Engine: engine, InvitationPage: true, Audit: &componentIdentity.SlogAuditLogger{}})
	require.NoError(t, err)
	i.UseAdminService(admin)
	return i
}

func inTheirSession(role auth.Role) context.Context {
	return auth.ContextWithClaims(appCtx(role, "caller"), map[string]any{"sub": "caller"})
}

// Each input goes where it belongs, any other is refused, and the reason of a refusal is
// what the caller is told. The rules are held by component/identity/adminops.
func TestInvitingTakesItsInputsAndTellsARefusal(t *testing.T) {
	engine := &beginFakeEngine{}
	i := invitingNode(t, engine)
	kit := map[string]any{"email": "kit@example.test", "role": "member", "accountId": "self", "groupId": nil}
	invite := func(ctx context.Context, changes map[string]any) error {
		args := map[string]any{}
		for _, some := range []map[string]any{kit, changes} {
			for key, value := range some {
				args[key] = value
			}
		}
		_, err := i.handlePersonInvite(ctx, args, 0)
		return err
	}
	requireRefusal(t, invite(inTheirSession(auth.RoleOwner), nil), adminops.CodeFailedPrecondition, "invitation_delivery_unavailable")
	requireRefusal(t, invite(inTheirSession(auth.RoleOwner), map[string]any{"email": "kit"}), adminops.CodeInvalidArgument, "malformed_email")
	requireRefusal(t, invite(inTheirSession(auth.RoleOwner), map[string]any{"role": "owner"}), adminops.CodeInvalidArgument, "account_role_invalid")
	requireRefusal(t, invite(appCtx(auth.RoleOwner, "caller"), nil), adminops.CodePermissionDenied, auth.PersonSessionRequired)
	assistant := auth.ContextWithAssistantSession(appCtx(auth.RoleOwner, "caller"), auth.AssistantCaller{UserID: "caller", SessionID: "s1", Account: "acme"})
	requireRefusal(t, invite(assistant, nil), adminops.CodePermissionDenied, "connection_in_another_account")
	requireRefusal(t, invite(assistant, map[string]any{"accountId": "", "groupId": "acct-other"}), adminops.CodePermissionDenied, "connection_in_another_account")
	requireRefusal(t, invite(assistant, map[string]any{"accountId": "acme"}), adminops.CodePermissionDenied, "approval_required")
	requireRefusal(t, invite(assistant, map[string]any{"approval": "q1"}), adminops.CodeInvalidArgument, "unsupported_argument")
	requireRefusal(t, invite(assistant, map[string]any{"email": 7}), adminops.CodeInvalidArgument, "unsupported_argument")

	// Asked before anybody approved, it takes the same inputs and refuses for the same.
	check := func(ctx context.Context, changes map[string]any) error {
		args := maps.Clone(kit)
		maps.Copy(args, changes)
		_, err := i.handlePersonInviteCheck(ctx, args, 0)
		return err
	}
	requireRefusal(t, check(inTheirSession(auth.RoleOwner), nil), adminops.CodeFailedPrecondition, "invitation_delivery_unavailable")
	requireRefusal(t, check(inTheirSession(auth.RoleOwner), map[string]any{"email": "kit"}), adminops.CodeInvalidArgument, "malformed_email")
	requireRefusal(t, check(inTheirSession(auth.RoleOwner), map[string]any{"role": "owner"}), adminops.CodeInvalidArgument, "account_role_invalid")
	requireRefusal(t, check(assistant, map[string]any{"accountId": "", "groupId": "acct-other"}), adminops.CodePermissionDenied, "connection_in_another_account")
	requireRefusal(t, check(assistant, map[string]any{"approval": "q1"}), adminops.CodeInvalidArgument, "unsupported_argument")
	require.NotContains(t, check(assistant, nil).Error(), "audit", "nothing is written of it")

	callOff := func(ctx context.Context, args map[string]any) error {
		_, err := i.handlePersonInvitationCallOff(ctx, args, 0)
		return err
	}
	requireRefusal(t, callOff(inTheirSession(auth.RoleOwner), map[string]any{"invitationId": "nobodys"}), adminops.CodeNotFound, "invitation_not_found")
	requireRefusal(t, callOff(inTheirSession(auth.RoleOwner), nil), adminops.CodeInvalidArgument, "missing_invitation_id")
	requireRefusal(t, callOff(inTheirSession(auth.RoleOwner), map[string]any{"id": "x"}), adminops.CodeInvalidArgument, "unsupported_argument")

	engine.err = errors.New("the read failed")
	err := callOff(inTheirSession(auth.RoleOwner), map[string]any{"invitationId": "theirs"})
	require.ErrorContains(t, err, "the read failed")
	var refused *memql.BuiltinRefusal
	require.False(t, errors.As(err, &refused), "the node's own failure is no refusal: %v", err)
}

// A node that was given no service says so, and does nothing.
func TestInvitingNeedsTheNodesService(t *testing.T) {
	engine := &beginFakeEngine{}
	i := NewIdentityIntegrationWithEngine(engine, nil, nil)
	_, err := i.handlePersonInvite(inTheirSession(auth.RoleOwner), map[string]any{"email": "kit@example.test"}, 0)
	require.ErrorContains(t, err, "no service")
	_, err = i.handlePersonInviteCheck(inTheirSession(auth.RoleOwner), map[string]any{"email": "kit@example.test"}, 0)
	require.ErrorContains(t, err, "no service")
	_, err = i.handlePersonInvitationCallOff(inTheirSession(auth.RoleOwner), map[string]any{"invitationId": "x"}, 0)
	require.ErrorContains(t, err, "no service")
	require.Empty(t, engine.statements)
}
