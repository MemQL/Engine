package identity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/adminops"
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

// unreadGrants cannot read what was granted to anybody.
type unreadGrants struct{}

func (unreadGrants) ActiveGrantsForUser(context.Context, string) ([]auth.Grant, error) {
	return nil, errors.New("statement timeout")
}

func (g unreadGrants) ActiveGrantsForGroups(ctx context.Context, _ []string) ([]auth.Grant, error) {
	return g.ActiveGrantsForUser(ctx, "")
}

// While nobody can read whether the caller may change a person, each of the three calls says
// that and to try again, with a code of its own that the stream passes on. Only the audit sink
// reaches the engine.
func TestAChangeOfAPersonSaysToTryAgainWhileTheCallersRightsCannotBeRead(t *testing.T) {
	grants := auth.InstalledGrantSource()
	t.Cleanup(func() { auth.SetGrantSource(grants) })
	auth.SetGrantSource(unreadGrants{})
	for name, call := range map[string]struct {
		handle func(*IdentityIntegration, context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error)
		args   map[string]any
	}{
		"setUserDisplayName": {(*IdentityIntegration).handleSetUserDisplayName, map[string]any{"userId": "target", "displayName": "Name"}},
		"revokeUserSession":  {(*IdentityIntegration).handleRevokeUserSession, map[string]any{"sessionId": "theirs"}},
		"cancelUserDeletion": {(*IdentityIntegration).handleCancelUserDeletion, map[string]any{"userId": "target"}},
	} {
		t.Run(name, func(t *testing.T) {
			engine := &beginFakeEngine{}
			_, err := call.handle(NewIdentityIntegrationWithEngine(engine, nil, nil), appCtx(auth.RoleOwner, "caller"), call.args, 0)
			requireRefusal(t, err, adminops.CodeUnavailable, "access_unavailable")
			require.ErrorContains(t, err, "could not be read just now; try again")
			require.Len(t, engine.statements, 1)
			require.True(t, strings.HasPrefix(engine.statements[0], "mutation createAuditEvent("))
			require.Contains(t, engine.statements[0], "access_unavailable")
		})
	}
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

// WHERE PLACES DECIDE, WHOEVER CHANGES SOMEBODY OR MOVES THEIR ROWS IS SIGNED IN THEMSELVES. A
// connection and a token are refused before anything is read or stored, whatever their person may
// do. Where roles decide, it goes by the role as before.
func TestOnlyAPersonInTheirOwnSessionChangesAnotherOrMovesTheirRows(t *testing.T) {
	for name, call := range map[string]struct {
		handle func(*IdentityIntegration, context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error)
		args   map[string]any
	}{
		"setUserDisplayName":   {(*IdentityIntegration).handleSetUserDisplayName, map[string]any{"userId": "target", "displayName": "Name"}},
		"revokeUserSession":    {(*IdentityIntegration).handleRevokeUserSession, map[string]any{"sessionId": "theirs"}},
		"cancelUserDeletion":   {(*IdentityIntegration).handleCancelUserDeletion, map[string]any{"userId": "target"}},
		"transferRowOwnership": {(*IdentityIntegration).handleTransferRowOwnership, map[string]any{"fromUserId": "target", "toUserId": "heir"}},
	} {
		t.Run(name, func(t *testing.T) {
			asks := func(ctx context.Context) (refused bool, statements int) {
				engine := &beginFakeEngine{}
				_, err := call.handle(NewIdentityIntegrationWithEngine(engine, nil, nil), ctx, call.args, 0)
				require.Error(t, err) // the fake engine has nobody
				return auth.IsPersonSessionRequired(err), len(engine.statements)
			}
			signedIn := inTheirSession(auth.RoleOwner)
			others := map[string]context.Context{
				"a connection": auth.ContextWithAssistantSession(auth.ContextWithClaims(signedIn, map[string]any{"sub": "caller", "class": "assistant"}),
					auth.AssistantCaller{UserID: "caller", SessionID: "session", Account: "self", Approval: "an-approval"}),
				"a token":    auth.ContextWithClaims(signedIn, map[string]any{"sub": "caller", "pat_id": "a-token"}),
				"a badge":    auth.ContextWithClaims(signedIn, map[string]any{"sub": "caller", "class": auth.ForwardedClassBadge}),
				"no session": appCtx(auth.RoleOwner, "caller"),
			}
			defer auth.SetPlacesDecide(true)()
			for who, ctx := range others {
				refused, statements := asks(ctx)
				require.True(t, refused, who)
				require.Zero(t, statements, who)
			}
			shim := map[string]any{"sub": auth.LocalDevSubject, "role": string(auth.RoleOwner)}
			for who, ctx := range map[string]context.Context{
				"a person":                signedIn,
				"the operator credential": operatorCredentialCall(),
				"sign-in is turned off":   auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), shim), auth.FallbackFromClaims(shim)),
			} {
				refused, _ := asks(ctx)
				require.False(t, refused, who)
			}
			defer auth.SetPlacesDecide(false)()
			for who, ctx := range others {
				refused, _ := asks(ctx)
				require.False(t, refused, who)
			}
		})
	}
}
