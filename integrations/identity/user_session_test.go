package identity

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/memql"
)

// The capability writes under the server's origin, and no caller borrows it:
// below the gate, only the audit sink reaches the engine.
func TestEndingAUsersSessionRefusesUnprivilegedCallersAndAudits(t *testing.T) {
	for _, role := range []auth.Role{"", auth.RoleReader, auth.RoleWriter} {
		t.Run(string(role), func(t *testing.T) {
			engine := &beginFakeEngine{}
			ctx := context.Background()
			if role != "" {
				ctx = appCtx(role, "caller")
			}
			_, err := NewIdentityIntegrationWithEngine(engine, nil, nil).handleRevokeUserSession(ctx, map[string]any{"sessionId": "theirs"}, 0)
			if role == "" {
				requireRefusal(t, err, adminops.CodeUnauthenticated, "no_authenticated_actor")
			} else {
				requireRefusal(t, err, adminops.CodePermissionDenied, memql.CodeCapabilityNotHeld)
			}
			require.Len(t, engine.statements, 1)
			require.True(t, strings.HasPrefix(engine.statements[0], "mutation createAuditEvent("))
			require.Contains(t, engine.statements[0], "admin_auth_forbidden")
		})
	}
}

func TestEndingAUsersSessionTakesASessionIdAndNothingElse(t *testing.T) {
	engine := &beginFakeEngine{}
	_, err := NewIdentityIntegrationWithEngine(engine, nil, nil).handleRevokeUserSession(appCtx(auth.RoleOwner, "caller"),
		map[string]any{"sessionId": "theirs", "revokedReason": "user_action"}, 0)
	requireRefusal(t, err, adminops.CodeInvalidArgument, "unsupported_argument")
	require.ErrorContains(t, err, "revokedReason")
	require.Empty(t, engine.statements)
	_, err = NewIdentityIntegration().handleRevokeUserSession(appCtx(auth.RoleOwner, "caller"), map[string]any{"sessionId": "theirs"}, 0)
	require.ErrorContains(t, err, "engine unavailable")
}

// A refusal is told from the node's own failure: it carries the operation's code
// and the reason its audit event records, which leads its text.
func TestEndingAUsersSessionTellsARefusalFromAFailure(t *testing.T) {
	end := func(engine *beginFakeEngine, sessionID any) error {
		_, err := NewIdentityIntegrationWithEngine(engine, nil, nil).handleRevokeUserSession(appCtx(auth.RoleOwner, "caller"),
			map[string]any{"sessionId": sessionID}, 0)
		return err
	}
	requireRefusal(t, end(&beginFakeEngine{}, "nobodys"), adminops.CodeNotFound, "session_not_found")
	requireRefusal(t, end(&beginFakeEngine{}, " "), adminops.CodeInvalidArgument, "missing_session_id")

	failed := errors.New("the read failed")
	err := end(&beginFakeEngine{err: failed}, "theirs")
	require.ErrorContains(t, err, failed.Error())
	var refused *memql.BuiltinRefusal
	require.False(t, errors.As(err, &refused), "the node's own failure is no refusal: %v", err)
}

func requireRefusal(t *testing.T, err error, status int32, code string) {
	t.Helper()
	var refused *memql.BuiltinRefusal
	require.ErrorAs(t, err, &refused)
	require.Equal(t, status, refused.Status)
	require.Equal(t, code, refused.Code)
	require.True(t, strings.HasPrefix(err.Error(), code+": "), err.Error())
}
