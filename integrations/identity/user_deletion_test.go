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
func TestCallingADeletionOffRefusesUnprivilegedCallersAndAudits(t *testing.T) {
	for _, role := range []auth.Role{"", auth.RoleReader, auth.RoleWriter} {
		t.Run(string(role), func(t *testing.T) {
			engine := &beginFakeEngine{}
			ctx := context.Background()
			if role != "" {
				ctx = appCtx(role, "caller")
			}
			_, err := NewIdentityIntegrationWithEngine(engine, nil, nil).handleCancelUserDeletion(ctx, map[string]any{"userId": "them"}, 0)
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

func TestCallingADeletionOffTakesAPersonAndNothingElse(t *testing.T) {
	engine := &beginFakeEngine{}
	_, err := NewIdentityIntegrationWithEngine(engine, nil, nil).handleCancelUserDeletion(appCtx(auth.RoleOwner, "caller"),
		map[string]any{"userId": "them", "deletionScheduledAt": "2026-05-01T08:00:00Z"}, 0)
	requireRefusal(t, err, adminops.CodeInvalidArgument, "unsupported_argument")
	require.ErrorContains(t, err, "deletionScheduledAt")
	require.Empty(t, engine.statements)
	_, err = NewIdentityIntegration().handleCancelUserDeletion(appCtx(auth.RoleOwner, "caller"), map[string]any{"userId": "them"}, 0)
	require.ErrorContains(t, err, "engine unavailable")
}

// A refusal is told from the node's own failure, as it is when a session is
// ended: it carries the operation's code and the reason its event records.
func TestCallingADeletionOffTellsARefusalFromAFailure(t *testing.T) {
	callOff := func(engine *beginFakeEngine, userID any) error {
		_, err := NewIdentityIntegrationWithEngine(engine, nil, nil).handleCancelUserDeletion(appCtx(auth.RoleOwner, "caller"),
			map[string]any{"userId": userID}, 0)
		return err
	}
	requireRefusal(t, callOff(&beginFakeEngine{}, "nobody"), adminops.CodeNotFound, "user_not_found")
	requireRefusal(t, callOff(&beginFakeEngine{}, " "), adminops.CodeInvalidArgument, "missing_user_id")

	failed := errors.New("the read failed")
	err := callOff(&beginFakeEngine{err: failed}, "them")
	require.ErrorContains(t, err, failed.Error())
	var refused *memql.BuiltinRefusal
	require.False(t, errors.As(err, &refused), "the node's own failure is no refusal: %v", err)
}
