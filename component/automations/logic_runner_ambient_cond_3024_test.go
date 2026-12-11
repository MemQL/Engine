package automations

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// logic_runner_ambient_cond_3024_test.go -- the MULTI-STEP half of memql#3024.
//
// An ambient predicate -- a condition over `actor.*` or `config.*` choosing a
// value -- in a multi-step logic body runs on the LogicRunner's own evaluator,
// not through the engine's arg expansion. Deleting the load refusal that used
// to make the shape unreachable raised the
// question this file answers: does this path resolve ambient, or did the load
// error just trade a loud failure for a silent constant?
//
// The distinguishing assertion is always "two different actors (or
// snapshots) give two different answers". Checking only the owner case would
// pass against a constant that happens to return the then branch. The
// predicate is written the edition-2026 way, `p ? a : b`, evaluated over the
// runner's evaluator exactly as a logic step's expression is.
func TestLogicRunner_AmbientCondPredicateDiscriminatesByActor(t *testing.T) {
	runner := NewLogicRunner(nil, nil, nil)

	eval := func(role, expr string) any {
		t.Helper()
		ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
			UserId: "u-" + role,
			Role:   auth.Role(role),
		})
		val, err := evalV1(runner.newEvaluatorForLogic(ctx, map[string]any{"a": "x"}), expr)
		require.NoErrorf(t, err, "evaluating %q for role %q", expr, role)
		return val
	}

	for name, expr := range map[string]string{
		"role":           `actor.role == "owner" ? "elevated" : "plain"`,
		"isClusterOwner": `actor.isClusterOwner == true ? "elevated" : "plain"`,
	} {
		t.Run(name, func(t *testing.T) {
			owner := eval("owner", expr)
			reader := eval("reader", expr)

			require.Equal(t, "elevated", owner, "an owner actor must take the then branch")
			require.Equal(t, "plain", reader, "a reader actor must take the else branch")
			require.NotEqualf(t, owner, reader,
				"%s returned %#v for BOTH actors -- the ambient predicate is not evaluated "+
					"against the bound actor envelope, so the gate is open or closed by accident "+
					"rather than by the role (memql#3024).", expr, owner)
		})
	}
}

// TestLogicRunner_AmbientCondPredicateDeniesWithoutActor is the fail-closed
// direction, and the reason the runner binds the envelope unconditionally
// (#2801): an unbound `actor.*` used to render as its own path text in the
// string evaluator, a non-empty and therefore TRUTHY string -- fail-open on
// the one field that gates admin work.
func TestLogicRunner_AmbientCondPredicateDeniesWithoutActor(t *testing.T) {
	runner := NewLogicRunner(nil, nil, nil)

	// context.Background() carries no AccessContext.
	val, err := evalV1(runner.newEvaluatorForLogic(context.Background(), map[string]any{}),
		`actor.isClusterOwner == true ? "ALLOW" : "DENY"`)
	require.NoError(t, err)
	require.Equal(t, "DENY", val,
		"with no resolved actor the owner gate must DENY (#2380 / #2801). ActorEnvelopeMap "+
			"denies for a nil context, and binding it always is what keeps that true.")
}
