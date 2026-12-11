package memql

// OPEN STREAMS. A stream lives for minutes or hours, and a memo kept for its
// life would keep what the client boundary read about its person for that
// long. So:
//
//   - a stream's own memo (accountScopeMemo.stream) answers from a child at
//     most two seconds old (recentAccountScopeMemo), so a place given or taken
//     on any replica is seen within seconds, and a read that failed is the
//     answer for one window only;
//   - the account directory is never kept for a stream's life
//     (accountScopeMemo.directoryHolder);
//   - for an actor the boundary never judges, the judged test answers from
//     the actor alone (boundaryMayJudge), so a memo kept for a stream's life
//     holds no answer the boundary read.
//
// The tests that cross replicas seed and change rows through engine A and read
// through engine B, two engines over one Postgres sharing no memory.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// recentAccountScopeMemo hands every event of one window the same child,
// replaces it once it is older than the window, and never makes a child the
// next caller would mistake for a stream's own memo.
func TestTheStreamMemosChildLastsOneWindow(t *testing.T) {
	e := &MemQLEngine{}
	stream := &accountScopeMemo{engine: e, stream: true}
	now := time.Now()

	first := recentAccountScopeMemo(stream, now)
	require.NotNil(t, first)
	require.NotSame(t, stream, first, "the child is a memo of its own")
	require.Same(t, e, first.engine, "the child answers through the stream's engine")
	require.False(t, first.stream, "the child holds what it reads itself, the directory included")
	require.Same(t, first, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge/2)), "within the window")
	require.Same(t, first, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge)), "at exactly the window it is still at most that old")
	second := recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge+time.Millisecond))
	require.NotSame(t, first, second, "older than the window, the child is replaced")
	require.Same(t, second, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge+time.Millisecond)))
	require.NotSame(t, second, recentAccountScopeMemo(stream, now), "a time before the child's is no age the child can vouch for")
	require.Nil(t, recentAccountScopeMemo(nil, now))

	// Concurrent askers of one window share one child.
	fresh := &accountScopeMemo{engine: e, stream: true}
	var wg sync.WaitGroup
	children := make([]*accountScopeMemo, 16)
	for i := range children {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			children[i] = recentAccountScopeMemo(fresh, now)
		}(i)
	}
	wg.Wait()
	for _, child := range children {
		require.Same(t, children[0], child)
	}
}

// streamReplicas is two engines over one isolated schema, with the hierarchy
// fixture written through the first.
func streamReplicas(t *testing.T) (a, b *MemQLEngine) {
	t.Helper()
	a, b, _, _, _ = twoReplicaEngines(t)
	t.Cleanup(a.cache.close)
	t.Cleanup(b.cache.close)
	seedHierarchy(t, a)
	return a, b
}

// ownStream is the context of a stream a person's own sign-in opened: over
// base, the person's own session (auth.CarryOwnSession), the rank memo, and the
// memo a stream holds for its life (accountScopeMemo.stream). role is what
// their sign-in read off their user row.
func ownStream(t *testing.T, e *MemQLEngine, base context.Context, user string, role auth.Role) (context.Context, *auth.AccessContext) {
	t.Helper()
	own := ownSessionContext(t, context.Background(), user, role)
	ac, _ := auth.AccessFromContext(own)
	require.True(t, auth.RoleIsOwnSession(own), "precondition: the sign-in is the person's own session")
	stream := contextWithRankScopeMemo(auth.CarryOwnSession(base, own), e)
	return context.WithValue(stream, accountScopeMemoKey{}, &accountScopeMemo{engine: e, stream: true}), ac
}

// streamMemo is the memo a stream's context carries for its life.
func streamMemo(t *testing.T, stream context.Context) *accountScopeMemo {
	t.Helper()
	memo, _ := stream.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	require.NotNil(t, memo, "the stream carries no account memo")
	return memo
}

// The shared account directory (accountAccessFor's reads: every user, group,
// membership, invitation and grant) is never kept for a stream's life. Asked
// through a stream's context, it is read again at most a window after a
// membership changed on the other replica, whether the boundary judges the
// stream or not, and the stream's own memo never holds it.
func TestAStreamsAccountDirectoryIsReadAgainWithinTheWindow(t *testing.T) {
	a, b := streamReplicas(t)
	member, memberActor := ownStream(t, b, context.Background(), "member", clientOwnerRole)
	owner, ownerActor := ownStream(t, b, context.Background(), "primary-owner", auth.RoleOwner)
	streams := map[string]context.Context{
		"a client member's stream": auth.ContextWithAccess(member, memberActor),
		"a judged person's stream": auth.ContextWithAccess(owner, ownerActor),
	}
	role := func(ctx context.Context) auth.AccountRole {
		t.Helper()
		state, err := b.accountAccessFor(ctx, "client")
		require.NoError(t, err)
		return state.role("developer-a")
	}
	for name, ctx := range streams {
		require.Equal(t, auth.AccountViewer, role(ctx), "precondition (%s): developer-a is a Viewer of client", name)
	}

	_, err := accessChange(t, a, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"developer-a"}, "role": "developer"})
	require.NoError(t, err)

	for name, ctx := range streams {
		deadline := time.Now().Add(5 * time.Second)
		for role(ctx) != auth.AccountDeveloper {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the directory still answered the role it read before the change after five seconds", name)
			}
			time.Sleep(100 * time.Millisecond)
		}
		_, held := streamMemo(t, ctx).access.Load(accountDirectoryKey{})
		require.False(t, held, "%s: the stream's own memo holds the directory", name)
	}
}

// boundaryMayJudge answers from the access context alone. False is a promise:
// humanContentOperator then answers false with no read, in every context the
// actor is carried in, so a stream that keeps its memo for its life holds no
// answer the boundary read. True only means the full test must be asked.
func TestBoundaryMayJudgeIsTheJudgedTestWithNoRead(t *testing.T) {
	previous := auth.InstalledCapabilityCatalog()
	auth.SetCapabilityCatalog(nil)
	t.Cleanup(func() { auth.SetCapabilityCatalog(previous) })

	signedIn := func(role auth.Role, extra map[string]any) *auth.AccessContext {
		claims := map[string]any{"sub": conceptIdentityUser + ":u"}
		for k, v := range extra {
			claims[k] = v
		}
		ac, err := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
			return map[string]any{"role": string(role)}, nil
		}), nil).LoadFromClaims(context.Background(), claims)
		require.NoError(t, err)
		return ac
	}
	own := func(role auth.Role) *auth.AccessContext { return signedIn(role, nil) }
	changed := *own(auth.Role("viewer"))
	changed.Role = auth.RoleWriter
	fallback := auth.FallbackFromClaims(map[string]any{"sub": conceptIdentityUser + ":u", "role": "viewer"})

	for _, tc := range []struct {
		name string
		ac   *auth.AccessContext
		may  bool
	}{
		{"an operator's sign-in", own(auth.RoleDeveloper), true},
		{"an owner's sign-in", own(auth.RoleOwner), true},
		{"a client member's sign-in", own(auth.Role("viewer")), false},
		{"a primary member's sign-in", own(auth.Role("user")), false},
		{"a role scoped to one client", own(auth.Role("client-lead-350")), false},
		{"a personal access token of a client member", signedIn(auth.Role("viewer"), map[string]any{"pat_id": "v1:identity:identity:pat"}), false},
		{"a badge", signedIn(auth.Role("viewer"), map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "viewer"}), true},
		{"a role test", signedIn(auth.Role("viewer"), map[string]any{"class": auth.RoleTestClass, "role_test_session": "s"}), true},
		{"a copy of a sign-in's actor whose role was changed", &changed, true},
		{"an actor built from a token's claims", fallback, true},
		{"a literal the server built", &auth.AccessContext{UserId: "u", Role: auth.RoleWriter}, true},
		{"a literal holding no role", &auth.AccessContext{UserId: "u"}, true},
		{"borrowed authority", &auth.AccessContext{UserId: "u", Role: auth.RoleWriter, Unranked: true, RoleStandIn: true}, true},
		{"the operator credential", &auth.AccessContext{UserId: auth.OperatorSubject, Role: auth.RoleOwner}, false},
		{"a server actor holding the owner role", &auth.AccessContext{UserId: "system:edge-publish", Role: auth.RoleOwner}, false},
		{"the local development shim", &auth.AccessContext{UserId: auth.LocalDevSubject, Role: auth.RoleOwner}, false},
		{"the cluster acting", &auth.AccessContext{UserId: "x", Role: auth.RoleOwner, Synthetic: true, Unranked: true}, false},
		{"nobody signed in", auth.AnonymousActor(), false},
		{"a connector", auth.ConnectorActor("sync"), false},
		{"no actor", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.may, boundaryMayJudge(tc.ac))
			if tc.may || tc.ac == nil {
				return
			}
			// Asked where the person's session is not carried (a request
			// memo whose engine has no database), the judged test is still
			// false, and nothing asked for the stored role.
			ctx := auth.ContextWithAccess(boundaryTestRequest(nil), tc.ac)
			require.False(t, contentEngine(ctx).humanContentOperator(ctx))
			require.False(t, storedRoleAsked(ctx, tc.ac.UserId), "the judged test read a stored role it promised not to need")
		})
	}
}
