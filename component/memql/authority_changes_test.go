package memql

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// theOwner is whose calls they are, but for the cluster's own.
const theOwner = conceptIdentityUser + ":the-owner"

// callers is a cluster owner's calls by what they came in with, and whether each may
// change who may do what.
func callers(t *testing.T) map[string]struct {
	ctx context.Context
	may bool
} {
	t.Helper()
	const person = theOwner
	resolver := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
		return map[string]any{"role": string(auth.RoleOwner)}, nil
	}), nil)
	with := func(claims map[string]any) context.Context {
		t.Helper()
		claims["sub"] = person
		ac, err := resolver.LoadFromClaims(context.Background(), claims)
		require.NoError(t, err)
		return auth.ContextWithAccess(auth.ContextWithToken(auth.ContextWithClaims(context.Background(), claims), auth.BuildTokenInfo(claims)), ac)
	}
	badgeAt := func(terminal auth.Role) context.Context {
		return with(map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": string(terminal)})
	}
	program := func() context.Context { return with(map[string]any{"class": auth.ForwardedClassAppSession}) }
	// passedOn is a program's call on the node that carries it out for another one. All that
	// this one has of it is what the other said.
	passedOn := func() context.Context {
		t.Helper()
		ac, _ := auth.AccessFromContext(program())
		says, err := auth.ForwardedAuthorityForUser(ac, auth.ForwardedClassAppSession, "", time.Now().Add(time.Hour), time.Now())
		require.NoError(t, err)
		actor, err := auth.VerifyForwardedAuthority(says, time.Now())
		require.NoError(t, err)
		return auth.BindForwardedContext(context.Background(), says.Principal().Claims, actor, says)
	}
	carriedOn := func(grant map[string]any) context.Context {
		t.Helper()
		ctx, err := auth.ContextWithPersistedOwner(context.Background(), person, grant, resolver)
		require.NoError(t, err)
		return ctx
	}
	// asOwner puts the owner's role on whoever comes with a badge. No terminal gives it
	// (auth.UsableBadgeCeiling). It is here so that their role refuses them nothing, and
	// what does is the badge.
	asOwner := func(ctx context.Context) context.Context {
		t.Helper()
		ac, _ := auth.AccessFromContext(ctx)
		actor := *ac
		actor.Role = auth.RoleOwner
		ctx = auth.ContextWithAccess(ctx, &actor)
		require.True(t, auth.BadgeCredential(ctx))
		return ctx
	}
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	return map[string]struct {
		ctx context.Context
		may bool
	}{
		"a badge with the owner's role":             {asOwner(badgeAt(auth.RoleDeveloper)), false},
		"a badge at an administrator's terminal":    {badgeAt(auth.RoleAdmin), false},
		"a badge at a viewer's terminal":            {badgeAt("viewer"), false},
		"the server's code for a badge":             {auth.ContextWithInternalOrigin(asOwner(badgeAt(auth.RoleDeveloper))), false},
		"work carried on with a badge's grant":      {asOwner(carriedOn(map[string]any{"roleCeiling": "developer", "credentialClass": auth.ForwardedClassBadge, "expiresAt": soon})), false},
		"a program that runs for them":              {program(), false},
		"such a program, for another node":          {passedOn(), false},
		"the server's code for such a program":      {auth.ContextWithInternalOrigin(program()), false},
		"work carried on without a grant":           {carriedOn(nil), false},
		"their own session":                         {with(map[string]any{}), true},
		"a personal access token":                   {with(map[string]any{"pat_id": "v1:identity:identity:pat"}), true},
		"work carried on with a session's grant":    {carriedOn(map[string]any{"roleCeiling": "owner", "credentialClass": auth.ForwardedClassUser}), true},
		"the server's code for their own session":   {auth.ContextWithInternalOrigin(with(map[string]any{})), true},
		"the cluster's own work, for no one person": {auth.ContextWithInternalOrigin(systemActorContext(context.Background())), true},
	}
}

// everyOperation is a call of each builtin, on an engine whose handlers only say in
// reached that they ran.
func everyOperation(t *testing.T, reached *string) (*MemQLEngine, []*BuiltinFunctionExpression) {
	t.Helper()
	installSeededCatalog(t)
	e := treeBuiltinEngine(t)
	require.NoError(t, e.initBuiltinExecutorHandlers())
	var calls []*BuiltinFunctionExpression
	e.functions.Range(func(_ string, fn *Function) bool {
		if fn.IsBuiltin() && fn.Enabled {
			executor := fn.Executor
			calls = append(calls, &BuiltinFunctionExpression{Name: fn.Name, Executor: executor})
			e.builtinExecutorHandlers[executor] = func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
				*reached = executor
				return nil, nil
			}
		}
		return true
	})
	require.Greater(t, len(calls), len(authorityOperations))
	return e, calls
}

// AN OPERATION THAT CHANGES WHO MAY DO WHAT is refused to a badge before its handler
// runs, and before it is asked what the terminal's role may do. So is it to a program that
// runs for somebody, and to work carried on without a grant. Every other operation answers
// them, and every one answers the owner's own session and their personal access tokens.
func TestNoOperationChangesWhoMayDoWhatForABadge(t *testing.T) {
	authtest.RolesDecide(t)
	var reached string
	e, calls := everyOperation(t, &reached)
	refused := 0
	for who, caller := range callers(t) {
		for _, call := range calls {
			reached = ""
			_, err := e.evaluateBuiltinFunctionExpression(caller.ctx, call, 0)
			if caller.may || !authorityOperations[call.Executor] {
				assert.False(t, auth.IsPersonSessionRequired(err), "%s, %s: %v", who, call.Name, err)
				if ac, _ := auth.AccessFromContext(caller.ctx); ac.IsClusterOwner() {
					assert.NoError(t, err, "%s, %s", who, call.Name)
					assert.Equal(t, call.Executor, reached, "%s, %s", who, call.Name)
				}
				continue
			}
			refused++
			assert.True(t, auth.IsPersonSessionRequired(err), "%s, %s: %v", who, call.Name, err)
			assert.Empty(t, reached, "%s, %s: its handler ran", who, call.Name)
			if err != nil {
				assert.Regexp(t, "^"+auth.PersonSessionRequired+": ", err.Error(), "%s, %s", who, call.Name)
			}
		}
	}
	require.Equal(t, 9*23, refused)
}

// aWrite is a client's own, and guarded where it changes who may do what.
type aWrite struct {
	concept, mutation string // no mutation for a bare insert
	guarded           bool
}

func (w aWrite) by(ctx context.Context, e *MemQLEngine) error {
	_, _, err := e.executeWrite(ctx, MutationNode{Concept: w.concept, Name: w.mutation, Construct: w.mutation, ID: "x", PayloadRaw: `{"name": "x"}`}, true)
	return err
}

// everyWrite is each write a client has over a kind that says who may do what, and two
// bare ones, on an engine without a database.
func everyWrite(t *testing.T) (*MemQLEngine, []aWrite) {
	t.Helper()
	e := newQuietEngine(t)
	require.NoError(t, e.Init(loadedConceptRegistry(t)))
	writes := []aWrite{
		{conceptAccount, "", true},
		{"v1:platform:globalVariable", "", false},
	}
	for kind := range authorityKinds {
		is, err := memorynodes.Get(kind)
		require.NoError(t, err)
		for _, name := range is.WrittenThrough {
			key := writerKey(is, name)
			writes = append(writes, aWrite{kind, key, !ownRowMutations[key]})
		}
	}
	require.Len(t, writes, 2+4+2+1+7)
	return e, writes
}

// WHAT A CLIENT WRITES ITSELF. A mutation over a kind that says who may do what is
// refused at the write, named or bare, but for the name, the photo and the preferences
// of whoever calls it. A kind no client writes has its own answer, and so has every
// other kind. What the server writes is let through, and in an operation it is what
// whoever called that may write. There is no database here, so whatever is let through
// asks for one.
func TestNoWriteChangesWhoMayDoWhatForABadge(t *testing.T) {
	authtest.RolesDecide(t)
	e, writes := everyWrite(t)
	for who, caller := range callers(t) {
		if ac, _ := auth.AccessFromContext(caller.ctx); !ac.IsClusterOwner() {
			continue
		}
		internal := auth.OriginFromContext(caller.ctx).IsInternal()
		inside, err := startOperation(caller.ctx, "integration.fixture.act")
		require.NoError(t, err)
		for _, w := range writes {
			for as, ctx := range map[string]context.Context{"": caller.ctx, "the server, in an operation": auth.ContextWithInternalOrigin(inside)} {
				err := w.by(ctx, e)
				require.Error(t, err)
				if caller.may || !w.guarded || internal && as == "" {
					assert.ErrorContains(t, err, "database", "%s, %s, %s by %q", who, as, w.concept, w.mutation)
					continue
				}
				assert.True(t, auth.IsPersonSessionRequired(err), "%s, %s, %s by %q: %v", who, as, w.concept, w.mutation, err)
				assert.Regexp(t, "^"+w.concept+": "+auth.PersonSessionRequired+": ", err.Error())
			}
		}
		_, _, err = e.executeWrite(caller.ctx, MutationNode{Concept: conceptRbacRole, ID: "x", PayloadRaw: `{}`}, false)
		if !internal {
			assert.ErrorContains(t, err, "@serverWritten requires internal origin", "%s", who)
		}
	}
}

// IT IS CHANGED WITH A CREDENTIAL THAT STANDS. Each of the same operations and writes asks
// about the credential that its caller came with, once and before anything is done, and is
// refused with what that says. Whatever changes nothing of the kind does not ask, and
// neither do a badge and a program, which are refused as they are, nor what the server does
// for itself.
func TestWhoMayDoWhatIsChangedWithACredentialThatStands(t *testing.T) {
	authtest.RolesDecide(t)
	var reached string
	asked, ended := 0, errors.New("the credential has ended")
	operations, calls := everyOperation(t, &reached)
	e, writes := everyWrite(t)
	asks := map[bool]int{}
	for who, caller := range callers(t) {
		ac, _ := auth.AccessFromContext(caller.ctx)
		asksIt := func(changes bool, what string, does func(context.Context) error) {
			t.Helper()
			changes = changes && caller.may && ac.UserId == theOwner
			asks[changes]++
			reached, asked = "", 0
			err := does(auth.ContextWithCredentialStanding(caller.ctx, theOwner, func() error { asked++; return ended }))
			if !changes {
				assert.NotErrorIs(t, err, ended, "%s, %s", who, what)
				assert.Zero(t, asked, "%s, %s", who, what)
				return
			}
			assert.ErrorIs(t, err, ended, "%s, %s", who, what)
			assert.Equal(t, 1, asked, "%s, %s: how often it asked", who, what)
			assert.Empty(t, reached, "%s, %s: its handler ran", who, what)
			does(auth.ContextWithCredentialStanding(caller.ctx, theOwner, func() error { asked++; return nil }))
			assert.Equal(t, 2, asked, "%s, %s: how often it asked", who, what)
		}
		for _, call := range calls {
			asksIt(authorityOperations[call.Executor], call.Name, func(ctx context.Context) error {
				_, err := operations.evaluateBuiltinFunctionExpression(ctx, call, 0)
				return err
			})
		}
		for _, w := range writes {
			asksIt(w.guarded && !auth.OriginFromContext(caller.ctx).IsInternal(), w.concept+" by "+w.mutation, func(ctx context.Context) error {
				return w.by(ctx, e)
			})
		}
	}
	require.NotZero(t, asks[true])
	require.NotZero(t, asks[false])
}

// aGrant is a row of a kind that says who may do what, as the server stores one.
func aGrant(ctx context.Context) error {
	return refuseAuthorityWrite(ctx, &memorynodes.Concept{Name: "v1:rbac:grant"}, MutationNode{})
}

// ONE ANSWER FOR ONE OPERATION. It is asked for before an operation of the list begins,
// and at the first row of this kind that any other stores. It holds for the rest of the
// operation, whoever the next row is stored as: one that ends its caller's session on the
// way does all that it does. A handler may store from several goroutines, and each of them
// waits for the answer.
func TestTheAnswerHoldsForTheRestOfAnOperation(t *testing.T) {
	authtest.RolesDecide(t)
	ended := errors.New("the credential has ended")
	for _, tc := range []struct {
		executor string
		first    error // what is said the first time; from then on it has ended
	}{
		{"integration.fixture.act", nil},
		{"integration.fixture.act", ended},
		{"integration.rbac.grantSet", nil},
	} {
		var asked atomic.Int32
		ctx, err := startOperation(auth.ContextWithCredentialStanding(callers(t)["their own session"].ctx, theOwner, func() error {
			time.Sleep(20 * time.Millisecond)
			if asked.Add(1) == 1 {
				return tc.first
			}
			return ended
		}), tc.executor)
		require.NoError(t, err)
		answers := make(chan error, 3*8)
		for range 8 {
			for _, as := range []context.Context{ctx, auth.ContextWithInternalOrigin(ctx), auth.ContextWithInternalOrigin(systemActorContext(ctx))} {
				go func() { answers <- aGrant(as) }()
			}
		}
		for range cap(answers) {
			assert.ErrorIs(t, <-answers, tc.first, "%s", tc.executor)
		}
		assert.EqualValues(t, 1, asked.Load(), "%s: how often it asked", tc.executor)
	}
}

// AN OPERATION THAT CALLS ANOTHER asks for whoever called it inside the other too, as
// whomever its handler calls that. The other asks about its own caller besides. And a row
// that the handler stores as a client asks about that client, though not about the
// credential again.
func TestAnOperationThatAnotherCallsIsAskedForBoth(t *testing.T) {
	authtest.RolesDecide(t)
	are, ended := callers(t), errors.New("the credential has ended")
	system := systemActorContext
	with := func(who string) func(context.Context) context.Context {
		return func(ctx context.Context) context.Context {
			ac, _ := auth.AccessFromContext(are[who].ctx)
			return auth.ContextWithAccess(ctx, ac)
		}
	}
	hasEnded := func(err error) bool { return errors.Is(err, ended) }
	for name, tc := range map[string]struct {
		called  string // what whoever calls the first came with
		stands  error  // what is said of their credential
		goesOn  func(context.Context) context.Context
		refused func(error) bool // nil where it is let through
		asked   int              // how often about the credential, for the first operation
		besides int              // and for the other
	}{
		"for the same person":                             {"their own session", nil, with("their own session"), nil, 1, 1},
		"for the same person, whose credential has ended": {"their own session", ended, with("their own session"), hasEnded, 1, 0},
		"as the system":                                   {"their own session", nil, system, nil, 1, 0},
		"as the system, for a credential that has ended":  {"their own session", ended, system, hasEnded, 1, 0},
		"as the system, for a badge":                      {"a badge with the owner's role", nil, system, auth.IsPersonSessionRequired, 0, 0},
		"with a person's rights, for a badge":             {"a badge with the owner's role", nil, with("their own session"), auth.IsPersonSessionRequired, 0, 0},
		"with work that has no grant":                     {"their own session", nil, with("work carried on without a grant"), auth.IsPersonSessionRequired, 1, 0},
	} {
		for _, other := range []string{"", "integration.fixture.other", "integration.rbac.grantSet"} {
			asked, want := 0, tc.asked
			first, err := startOperation(auth.ContextWithCredentialStanding(are[tc.called].ctx, theOwner, func() error { asked++; return tc.stands }), "integration.fixture.act")
			require.NoError(t, err)
			ctx := tc.goesOn(first)
			if other != "" {
				want += tc.besides
				if ctx, err = startOperation(auth.ContextWithInternalOrigin(ctx), other); err == nil {
					err = aGrant(ctx)
				}
			} else {
				err = aGrant(ctx)
			}
			if tc.refused == nil {
				assert.NoError(t, err, "%s, %s", name, other)
			} else {
				assert.True(t, tc.refused(err), "%s, %s: %v", name, other, err)
			}
			assert.Equal(t, want, asked, "%s, %s: how often it asked", name, other)
		}
	}
}

// Where there is nothing to ask of whoever calls, an operation has the context it was
// called with: in the server's own work, for itself or on the way of somebody's request,
// and for a person whose way in has nothing that can end.
func TestAnOperationWithNothingToAskHasItsCallersContext(t *testing.T) {
	authtest.RolesDecide(t)
	are := callers(t)
	ended := func() error { return errors.New("the credential has ended") }
	for name, ctx := range map[string]context.Context{
		"the cluster's own work":             are["the cluster's own work, for no one person"].ctx,
		"the system, on somebody's request":  auth.ContextWithInternalOrigin(systemActorContext(auth.ContextWithCredentialStanding(are["their own session"].ctx, theOwner, ended))),
		"a session with nothing to ask with": are["their own session"].ctx,
	} {
		for _, executor := range []string{"integration.fixture.act", "integration.rbac.grantSet"} {
			inside, err := startOperation(ctx, executor)
			assert.NoError(t, err, "%s, %s", name, executor)
			assert.True(t, inside == ctx, "%s, %s: it has a context of its own", name, executor)
		}
	}
}
