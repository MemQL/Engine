package identity

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// Even direct integration invocation cannot borrow the internal origin used
// by the underlying user mutation. Only the audit sink reaches the engine.
func TestDisplayNameCapabilityRefusesUnprivilegedCallersAndAudits(t *testing.T) {
	for _, role := range []auth.Role{"", auth.RoleReader, auth.RoleWriter} {
		t.Run(string(role), func(t *testing.T) {
			engine := &beginFakeEngine{}
			integration := NewIdentityIntegrationWithEngine(engine, nil, nil)
			ctx := context.Background()
			if role != "" {
				ctx = appCtx(role, "caller")
			}
			_, err := integration.handleSetUserDisplayName(ctx, map[string]any{"userId": "target", "displayName": "Name"}, 0)
			require.Error(t, err)
			require.Len(t, engine.statements, 1)
			require.True(t, strings.HasPrefix(engine.statements[0], "mutation createAuditEvent("))
			require.Contains(t, engine.statements[0], "admin_auth_forbidden")
		})
	}
}

func TestDisplayNameCapabilityRefusesExtraPayloadAndMissingEngine(t *testing.T) {
	engine := &beginFakeEngine{}
	integration := NewIdentityIntegrationWithEngine(engine, nil, nil)
	_, err := integration.handleSetUserDisplayName(appCtx(auth.RoleOwner, "caller"), map[string]any{
		"userId": "target", "displayName": "Name", "payload": map[string]any{"role": "owner"},
	}, 0)
	require.ErrorContains(t, err, "unsupported argument")
	require.Empty(t, engine.statements)
	_, err = NewIdentityIntegration().handleSetUserDisplayName(appCtx(auth.RoleOwner, "caller"), map[string]any{"userId": "target", "displayName": "Name"}, 0)
	require.ErrorContains(t, err, "engine unavailable")
}

func appCtx(role auth.Role, userId string) context.Context {
	return auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId:       userId,
		PrimaryEmail: userId + "@example.test",
		Role:         role,
	})
}

// beginFakeEngine records the MemQL text the capability issues.
//
// IntegrationEngineAccess has a method this flow never uses, so the rest is
// EMBEDDED AS A NIL INTERFACE: an unexpected call panics with the method name
// rather than returning a plausible zero value, which is the difference
// between a test that reports a new dependency and one that quietly tolerates
// it.
type beginFakeEngine struct {
	memqlengine.IntegrationEngineAccess

	mu         sync.Mutex
	statements []string
	err        error
}

func (f *beginFakeEngine) Execute(_ context.Context, q string) (*memqlengine.ExecuteResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statements = append(f.statements, q)
	if f.err != nil {
		return nil, f.err
	}
	return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{}}, nil
}
