package memql

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// identity_credential_self_scope_test.go guards the self-scoping of the
// credential listings.
//
// A listing that filters on `userId==args.userId` -- a CALLER-SUPPLIED id with
// no check that the caller IS that user -- lets any authenticated client
// enumerate a stranger's credential metadata just by passing their id. So the
// PAT listing is split into a self-scoped half (`patIdentitiesForSelf`:
// `userId==actor.userId`, no userId arg) serving a person's own tokens and a
// capability-gated half (`patIdentitiesForUser`) serving the operator CLI. The
// badge listing is split the same way: `badgesForSelf` and
// `badgeIdentitiesForUser`.
//
// FIDELITY. These tests do not grep the .memql source and they do not
// hand-build an expression. They boot a REAL engine with the REAL embedded DSL,
// parse the EXACT query string a caller sends
// (`query patIdentitiesForSelf()`, `query patIdentitiesForUser(userId:"...")`),
// and then run the engine's own post-filter pipeline over it:
//
//	parseWithFunctionsAmbient  -> the production plan, caller args bound
//	expandSpecReferences       -> identityIsApiKey / identityIsBadge inlined
//	resolveActorComparisons... -> actor.userId / actor.role folded to constants
//	nodeMatchesExpression      -> the SAME predicate the executor applies per row
//
// That last step is the one that makes this a row-level proof: a row that does
// not match here is a row the executor drops, so "does not match" IS "returns
// zero rows". No database is required, which is why this guard runs in CI
// rather than skipping.

// selfScopeEngine boots a real MemQLEngine with the full embedded DSL loaded
// (no DB). Parser, spec registry, shape registry and named-query resolution are
// all live; only the DB-backed row fetch is absent, and these tests supply
// their own rows.
func selfScopeEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	// BORROWS THE PACKAGE-SHARED db-less engine. Read-only, so sharing is
	// safe; shared_dbless_engine_test.go names the tests that may not, and
	// why.
	return sharedDblessEngine(t)
}

// identityRowNode builds a v1:identity:identity row owned by userId, carrying
// the fields every filter under test reads: userId (the ownership key) and
// identityType (what identityIsApiKey / identityIsBadge discriminate on).
func identityRowNode(t *testing.T, id, userId, identityType string) memorynodes.MemoryNode {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"userId":       userId,
		"identityType": identityType,
		"label":        "row for " + userId,
		"active":       true,
	})
	require.NoError(t, err)
	return memorynodes.MemoryNode{
		ID:      id,
		Concept: "v1:identity:identity",
		Payload: raw,
	}
}

// evaluableFilter parses a query string through the real engine and returns the
// filter in exactly the form executeCombinedFilterQuery post-filters with.
func evaluableFilter(t *testing.T, eng *MemQLEngine, ctx context.Context, queryString string) ExpressionNode {
	t.Helper()
	ambient := buildAmbientEnvelope(ctx, eng)
	plan, err := eng.parseWithFunctionsAmbient(queryString, eng.functions,
		auth.OriginFromContext(ctx), ambient)
	require.NoErrorf(t, err, "parsing %q against the loaded DSL", queryString)
	require.NotNilf(t, plan.Root, "query %q produced no filter", queryString)

	expr := unwrapToFilter(plan.Root)
	expanded, err := eng.expandSpecReferences(expr)
	require.NoError(t, err)
	resolved, err := resolveActorComparisonsToConstants(ctx, expanded)
	require.NoError(t, err)
	resolved, err = resolveActorReferences(ctx, resolved)
	require.NoError(t, err)
	// The executor lowers the symbolic rank and account nodes before it
	// post-filters (evaluateExpressionSetWithContext), and so must this: every
	// read of a kind that records an account carries the client boundary's
	// node, which the post-filter cannot evaluate symbolic.
	ctx = contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, eng), eng)
	return eng.lowerAccountScope(ctx, eng.lowerRankScope(ctx, resolved))
}

func matchesFilter(t *testing.T, node memorynodes.MemoryNode, expr ExpressionNode) bool {
	t.Helper()
	ok, err := nodeMatchesExpression(node, expr, map[string]map[string]any{})
	require.NoError(t, err)
	return ok
}

// selfScopeUserCtx is an ordinary authenticated caller -- the shape a person's
// own token listing runs under, with the signed-in user on the request context.
func selfScopeUserCtx(userId string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.RoleWriter,
	})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}

// selfScopeOperatorCtx is the operator CLI's context: it runs as the system
// actor, which carries role=owner.
func selfScopeOperatorCtx(userId string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.RoleOwner,
	})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}

const (
	selfScopeAlice = "v1:identity:user:person-a"
	selfScopeBob   = "v1:identity:user:person-b"
)

// TestPatSelfQueryDeniesAStrangersTokens: an authenticated caller who tries to
// read a stranger's tokens gets ZERO rows from the self-scoped query.
func TestPatSelfQueryDeniesAStrangersTokens(t *testing.T) {
	eng := selfScopeEngine(t)

	alicePAT := identityRowNode(t, "v1:identity:identity:pat-alice", selfScopeAlice, "api_key")
	bobPAT := identityRowNode(t, "v1:identity:identity:pat-bob", selfScopeBob, "api_key")

	// Alice is the authenticated caller. The query takes no userId at all, so
	// Bob's rows are unreachable no matter what she sends.
	filter := evaluableFilter(t, eng, selfScopeUserCtx(selfScopeAlice), `query patIdentitiesForSelf()`)

	assert.False(t, matchesFilter(t, bobPAT, filter),
		"an authenticated caller matched a STRANGER's PAT row through the self-scoped query -- "+
			"the filter is keyed on a caller-supplied id")
	assert.True(t, matchesFilter(t, alicePAT, filter),
		"the caller must still see her OWN PATs, or a person's own token listing is empty for everyone")
}

// The self-scoped query must not merely ignore a userId argument -- it must not
// declare one, so there is no caller-supplied id in the filter at all.
func TestPatSelfQueryDeclaresNoUserIdArg(t *testing.T) {
	eng := selfScopeEngine(t)
	fn, err := eng.functions.Get("patIdentitiesForSelf")
	require.NoError(t, err)

	if fn.ArgsSchema != nil {
		for _, f := range fn.ArgsSchema.Fields {
			assert.NotEqual(t, "userId", f.Name,
				"the self-scoped query declares a userId arg; the caller must not be able to "+
					"name whose tokens get listed")
		}
	}
}

// TestPatAdminQueryStillServesTheOperatorCLI is the other half: the operator
// path still returns rows. An operator listing somebody else's tokens does so
// on purpose, so the gated arm must keep admitting it.
func TestPatAdminQueryStillServesTheOperatorCLI(t *testing.T) {
	eng := selfScopeEngine(t)
	bobPAT := identityRowNode(t, "v1:identity:identity:pat-bob", selfScopeBob, "api_key")
	q := `query patIdentitiesForUser(userId:"` + selfScopeBob + `")`

	cliFilter := evaluableFilter(t, eng, selfScopeOperatorCtx("system:identity-svc"), q)
	assert.True(t, matchesFilter(t, bobPAT, cliFilter),
		"the operator CLI got ZERO rows -- the gated arm of the split must still serve it")

	// THE GATE IS AN ANNOTATION, not a conjunct: `@requiresCapability("update",
	// "principal")` refuses the CALL, so the filter is the same for everybody
	// and the question is asked one layer earlier.
	//
	// THAT IS THE STRONGER ANSWER. An emptied result is indistinguishable from
	// "this person has no tokens", which is the wrong thing to tell somebody
	// who is simply not allowed to look; and a filter gate is only as good as
	// its position in the boolean tree, while an annotation has no position to
	// get wrong.
	fn, err := eng.functions.Get("patIdentitiesForUser")
	require.NoError(t, err)

	if err := eng.refuseBelowRequiredCapability(selfScopeUserCtx(selfScopeAlice), fn, "patIdentitiesForUser"); err == nil {
		t.Error("a NON-admin caller was ADMITTED to the admin-gated PAT query -- " +
			"@requiresCapability(\"update\", \"principal\") is not holding")
	}
	if err := eng.refuseBelowRequiredCapability(selfScopeOperatorCtx("system:identity-svc"), fn, "patIdentitiesForUser"); err != nil {
		t.Errorf("the operator CLI was refused by the capability gate: %v", err)
	}
}

// Badges follow the PAT split, and this is its self half.
func TestBadgeSelfQueryDeniesAStrangersBadges(t *testing.T) {
	eng := selfScopeEngine(t)

	aliceBadge := identityRowNode(t, "v1:identity:identity:badge-alice", selfScopeAlice, "badge")
	bobBadge := identityRowNode(t, "v1:identity:identity:badge-bob", selfScopeBob, "badge")

	filter := evaluableFilter(t, eng, selfScopeUserCtx(selfScopeAlice), `query badgesForSelf()`)

	assert.False(t, matchesFilter(t, bobBadge, filter),
		"an authenticated caller matched a STRANGER's badge row through the self-scoped "+
			"query")
	assert.True(t, matchesFilter(t, aliceBadge, filter),
		"the caller must still see her OWN badges")
}

func TestBadgeSelfQueryDeclaresNoUserIdArg(t *testing.T) {
	eng := selfScopeEngine(t)
	fn, err := eng.functions.Get("badgesForSelf")
	require.NoError(t, err)

	if fn.ArgsSchema != nil {
		for _, f := range fn.ArgsSchema.Fields {
			assert.NotEqual(t, "userId", f.Name,
				"the self-scoped badge query declares a userId arg")
		}
	}
}

// The badges of somebody else are listed by badgeIdentitiesForUser, for the
// audience of patIdentitiesForUser and behind the same capability.
func TestBadgeAdminQueryAsksForWhatItsTokenTwinAsks(t *testing.T) {
	eng := selfScopeEngine(t)
	bobBadge := identityRowNode(t, "v1:identity:identity:badge-bob", selfScopeBob, "badge")
	bobPAT := identityRowNode(t, "v1:identity:identity:pat-bob", selfScopeBob, "api_key")
	aliceBadge := identityRowNode(t, "v1:identity:identity:badge-alice", selfScopeAlice, "badge")

	filter := evaluableFilter(t, eng, selfScopeOperatorCtx("system:identity-svc"),
		`query badgeIdentitiesForUser(userId:"`+selfScopeBob+`")`)
	assert.True(t, matchesFilter(t, bobBadge, filter), "the badge of the person who was named")
	assert.False(t, matchesFilter(t, bobPAT, filter), "another credential of theirs")
	assert.False(t, matchesFilter(t, aliceBadge, filter), "the badge of somebody else")

	fn, err := eng.functions.Get("badgeIdentitiesForUser")
	require.NoError(t, err)
	assert.Error(t, eng.refuseBelowRequiredCapability(selfScopeUserCtx(selfScopeAlice), fn, "badgeIdentitiesForUser"))
	assert.NoError(t, eng.refuseBelowRequiredCapability(selfScopeOperatorCtx("system:identity-svc"), fn, "badgeIdentitiesForUser"))
}

// badgesForUser is no query. A person's badges have the two names above, one
// that takes no id and one that is gated.
func TestRetiredCallerSuppliedBadgeQueryIsGone(t *testing.T) {
	eng := selfScopeEngine(t)
	_, err := eng.functions.Get("badgesForUser")
	assert.Error(t, err,
		"badgesForUser is registered; badgesForSelf lists one's own badges and "+
			"badgeIdentitiesForUser somebody else's")
}
