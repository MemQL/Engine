package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// activeStatusNode builds an in-memory node whose payload carries
// status=="active" -- the row shape the post-filter evaluates against.
func activeStatusNode(t *testing.T) memorynodes.MemoryNode {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"status": "active"})
	require.NoError(t, err)
	return memorynodes.MemoryNode{
		ID:      "v1:catalog:item:unit",
		Concept: "v1:catalog:item",
		Payload: raw,
	}
}

// executor_actor_postfilter_db_test.go guards an `actor.isClusterOwner ==
// true` term in a query filter on the post-filter path. The SQL-compile path
// resolves actor fields (the gate is a query-time constant bound into the
// WHERE clause), but executeCombinedFilterQuery ALSO post-filters every
// candidate via the ctx-less nodeMatchesExpression, which has no actor.*
// handling. Left unresolved, the term fails with `field "actor.isClusterOwner"
// is not supported in queries` whenever the SQL scan returns at least one
// candidate row, so the query would work only when its result set is empty.
//
// So actor.* comparisons resolve to their query-time boolean constant
// BEFORE post-filtering (the gate is already enforced once in the SQL WHERE),
// preserving AND/OR truth values without re-resolving actor state the
// post-filter cannot see. The actor gate stays enforced exactly once.
//
// Postgres-gated: skips when no DB is reachable, like
// executor_mutation_readmerge_db_test.go (whose sharedReadMergeEngine helper
// this reuses).

func clusterOwnerCtx(userId string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.RoleOwner,
	})
	// Mutations resolve their actor from the TokenInfo (mutationActor ->
	// ActorFromContext); the query resolves actor.* from the AccessContext.
	// Carry both so seeding AND reading work under one context.
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}

func nonClusterOwnerCtx(userId string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.RoleWriter,
	})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}

// TestActorComparisonPostFilterResolvesToConstant is a DB-free unit guard on
// the resolution helper: an actor.* comparison resolves to its query-time
// boolean constant so the ctx-less post-filter evaluator can run it.
func TestActorComparisonPostFilterResolvesToConstant(t *testing.T) {
	expr := &LogicalExpression{
		Op:    LogicalAnd,
		Left:  actorCmp("isClusterOwner", OpEq, true),
		Right: payloadCmp("status", OpEq, "active"),
	}

	// Cluster owner: the actor term resolves to TRUE, so the AND reduces to the
	// payload predicate -- an active row matches.
	ownerExpr, err := resolveActorComparisonsToConstants(clusterOwnerCtx("u1"), expr)
	require.NoError(t, err)
	node := activeStatusNode(t)
	match, err := nodeMatchesExpression(node, ownerExpr, map[string]map[string]any{})
	require.NoError(t, err, "post-filter must not error on a resolved actor term")
	require.True(t, match)

	// Non-cluster owner: the actor term resolves to FALSE, so the AND is false
	// regardless of the payload -- the row is filtered out.
	nonOwnerExpr, err := resolveActorComparisonsToConstants(nonClusterOwnerCtx("u2"), expr)
	require.NoError(t, err)
	match, err = nodeMatchesExpression(node, nonOwnerExpr, map[string]map[string]any{})
	require.NoError(t, err)
	require.False(t, match, "non-owner actor constant must drop the AND to false")

	// The raw, unresolved actor comparison is still unsupported in the
	// ctx-less post-filter (it must be resolved first).
	_, err = nodeMatchesExpression(node, expr, map[string]map[string]any{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not supported in queries")
}

// TestActorGate_NoAccessContext_DeniesOnBothPaths: with NO AccessContext,
// the admin gate must DENY on both paths a query takes -- which is what
// makes an admin-gated query return zero rows.
//
// `actor.isClusterOwner==true` is the entire gate on the admin-tier
// constructs, so an actor envelope that resolved `isClusterOwner` to TRUE
// on a nil context would be a silent fail-open: those queries would return
// EVERY row rather than none. This asserts the end property, at the DB-free
// helper level, so it runs without Postgres.
//
// Scope, stated honestly: this asserts the GATE denies, not that a query
// executes and returns nothing. The step between the two is that the gate
// is a top-level `&&` conjunct in an admin construct, so a false leaf
// zeroes the result. That composition is a corpus property rather than an
// engine one.
func TestActorGate_NoAccessContext_DeniesOnBothPaths(t *testing.T) {
	// A request that never carried auth. Not "dev mode": with
	// MEMQL_IDENTITY_ENABLED=false the local-dev interceptor injects
	// claims that resolve to a real owner AccessContext, so
	// dev mode does NOT reach here nil.
	noAuth := context.Background()

	gate := actorCmp("isClusterOwner", OpEq, true)
	gated := &LogicalExpression{
		Op:    LogicalAnd,
		Left:  gate,
		Right: payloadCmp("status", OpEq, "active"),
	}
	node := activeStatusNode(t)

	// Path 1 -- the in-process post-filter. The actor term must resolve
	// to FALSE, dropping the AND regardless of the payload.
	resolved, err := resolveActorComparisonsToConstants(noAuth, gated)
	require.NoError(t, err)
	postFilterMatch, err := nodeMatchesExpression(node, resolved, map[string]map[string]any{})
	require.NoError(t, err)
	// assert, not require: the agreement check below must stay reachable
	// when one path regresses, or it is decoration.
	assert.False(t, postFilterMatch,
		"an active row MATCHED the cluster-owner-gated filter with NO AccessContext -- "+
			"the admin gate is fail-open")

	// Path 2 -- the SQL push-down. The gate compiles to a bound `? op ?`
	// and the LEFT bind is the resolved actor value; it must be false, so
	// the DB returns nothing. Asserting the bound VALUE rather than the
	// SQL text is the point -- the fragment is byte-identical whether the
	// gate is open or shut, so a text assertion passes either way. (The
	// text itself is already pinned by TestCompileActorFieldComparison.)
	compiled, err := compileActorFieldComparison(noAuth, gate)
	require.NoError(t, err)
	require.Len(t, compiled.args, 2)
	assert.Equal(t, false, compiled.args[0],
		"the actor constant bound into the WHERE clause must be FALSE with no AccessContext; "+
			"binding true makes every admin-tier query return the full table")

	// Both paths must agree, or a combined-filter query returns different
	// rows depending on which one ran. Modelled through the compiled
	// OPERATOR rather than assuming equality, so changing the gate's
	// operator cannot silently invalidate the comparison.
	sqlGateOpen, err := sqlBoundComparisonHolds(compiled)
	require.NoError(t, err)
	assert.Equal(t, postFilterMatch, sqlGateOpen,
		"SQL bind and post-filter disagree about a nil AccessContext")

	// Control: a real cluster owner still passes, so this is a gate and
	// not a denial of service on the admin surface.
	ownerResolved, err := resolveActorComparisonsToConstants(clusterOwnerCtx("u-owner"), gated)
	require.NoError(t, err)
	ownerMatch, err := nodeMatchesExpression(node, ownerResolved, map[string]map[string]any{})
	require.NoError(t, err)
	assert.True(t, ownerMatch, "a real cluster owner must still see the row")
}

// sqlBoundComparisonHolds evaluates a compiled `? op ?` fragment over its
// own bound arguments, so the test models what the DB does with the
// emitted operator instead of hardcoding equality.
func sqlBoundComparisonHolds(compiled compiledExpression) (bool, error) {
	// Self-guarded: the sole call site checks this too, but the helper is
	// package-level and a future caller should not have to know.
	if len(compiled.args) != 2 {
		return false, fmt.Errorf("actor-gate fragment %q has %d bound args, want 2",
			compiled.sql, len(compiled.args))
	}
	switch compiled.sql {
	case "? = ?":
		return compiled.args[0] == compiled.args[1], nil
	case "? <> ?":
		return compiled.args[0] != compiled.args[1], nil
	}
	return false, fmt.Errorf("unmodelled actor-gate fragment %q -- extend sqlBoundComparisonHolds "+
		"deliberately rather than letting a new operator go unchecked", compiled.sql)
}
