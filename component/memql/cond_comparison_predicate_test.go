package memql

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// cond_comparison_predicate_test.go -- a conditional whose predicate is a
// COMPARISON over an arg, rather than a bare arg ref, must discriminate:
//
//	logic roleGate(role: "owner")  -> "elevated"
//	logic roleGate(role: "reader") -> "plain"
//
// for `return args.role == "owner" ? "elevated" : "plain"`. Were it a
// constant, **any role gate written this way would be open or closed by
// accident, never by the role**.
//
// # Why these tests are shaped this way
//
// A logic's return statement is evaluated by the LogicRunner with EvalExpr
// over the call's arguments. These tests drive the REAL parse and compile via
// tryParseNewFunctionSyntax and that evaluator, not a hand-built AST: a
// hand-built test constructs the nodes it expects, never the
// ComparisonExpression the parser actually emits.
//
// The distinguishing assertion is always "two different inputs give two
// different answers". A test that only checked the true branch would pass
// against a constant for the `!=` and `<` shapes, where the else branch
// happens to be the expected answer.

// condProbeSource builds a single-statement logic whose body is `expr`.
func condProbeSource(expr string) string {
	return fmt.Sprintf(`
@description("predicate-shape probe")
logic condProbe {
  args {
    role  string   @required
    n     int      @required
    flag  boolean  @required
  }
  return %s
}
`, expr)
}

// evalCondProbe loads `expr` as a logic body and evaluates its return
// statement's value against args with EvalExpr, the evaluator the LogicRunner
// runs it with.
func evalCondProbe(t *testing.T, expr string, args map[string]any) any {
	t.Helper()
	fn, err := tryParseNewFunctionSyntax("condProbe", "logic", condProbeSource(expr), "predicate-shape-test", memorynodes.DefaultRegistry())
	require.NoErrorf(t, err, "the probe body %q must parse", expr)

	got, err := EvalExpr(context.Background(), statementReturnExpr(t, fn), MapScope{"args": args}, EvalOptions{})
	require.NoErrorf(t, err, "evaluating %q", expr)
	return got
}

// TestCond_ComparisonPredicateOverArgsDiscriminates: every operator gets two
// inputs that must yield DIFFERENT answers. A constant predicate would return
// the else branch twice.
func TestCond_ComparisonPredicateOverArgsDiscriminates(t *testing.T) {
	hi := map[string]any{"role": "owner", "n": 10, "flag": true}
	lo := map[string]any{"role": "reader", "n": 1, "flag": false}

	for _, tc := range []struct {
		name   string
		expr   string
		wantHi any
		wantLo any
	}{
		{"eq", `args.role == "owner" ? "elevated" : "plain"`, "elevated", "plain"},
		{"ne", `args.role != "owner" ? "elevated" : "plain"`, "plain", "elevated"},
		{"gt", `args.n > 5 ? "elevated" : "plain"`, "elevated", "plain"},
		{"ge", `args.n >= 5 ? "elevated" : "plain"`, "elevated", "plain"},
		{"lt", `args.n < 5 ? "elevated" : "plain"`, "plain", "elevated"},
		{"le", `args.n <= 5 ? "elevated" : "plain"`, "plain", "elevated"},

		// The predicate must still work when the conditional is not the root
		// node.
		{"nested in coalesce", `(args.role == "owner" ? "elevated" : "plain") ?? "fallback"`, "elevated", "plain"},
		{"nested in a join", `"role-" + (args.role == "owner" ? "elevated" : "plain")`, "role-elevated", "role-plain"},

		// The bare arg-ref shape, kept here so a change to the arg-ref path
		// that breaks it is caught next to its sibling.
		{"bare arg-ref predicate", `args.flag ? "elevated" : "plain"`, "elevated", "plain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotHi := evalCondProbe(t, tc.expr, hi)
			gotLo := evalCondProbe(t, tc.expr, lo)

			require.Equalf(t, tc.wantHi, gotHi,
				"%s: wrong branch for the high input.\nA comparison predicate parses to a "+
					"ComparisonExpression over FieldReference{Raw:\"args.X\"}, which "+
					"substituteArgRefValue does not rewrite; if the field walk cannot reach "+
					"the args map the LHS is nil and the cond is a constant.", tc.expr)
			require.Equalf(t, tc.wantLo, gotLo, "%s: wrong branch for the low input", tc.expr)

			// The load-bearing one. Both branches being reachable is what
			// makes this a gate rather than a constant.
			require.NotEqualf(t, gotHi, gotLo,
				"%s returned %#v for BOTH inputs -- the predicate is not being evaluated "+
					"against the supplied args, so the gate is open or closed by accident "+
					"rather than by its condition.", tc.expr, gotHi)
		})
	}
}

// TestCond_CompoundPredicatesDiscriminate: a condition is `&&`, `||` or `!`
// over booleans, in every position, so a conjunction, disjunction or negation
// inside a conditional's predicate loads, and the two-inputs assertion shows
// it discriminates rather than folds to a constant.
func TestCond_CompoundPredicatesDiscriminate(t *testing.T) {
	hi := map[string]any{"role": "owner", "n": 10, "flag": true}
	lo := map[string]any{"role": "reader", "n": 1, "flag": false}
	for _, tc := range []struct {
		name, expr     string
		wantHi, wantLo any
	}{
		{"conjunction", `args.role == "owner" && args.n > 5 ? "elevated" : "plain"`, "elevated", "plain"},
		{"disjunction", `args.role == "owner" || args.n > 5 ? "elevated" : "plain"`, "elevated", "plain"},
		{"negation", `!(args.role == "owner") ? "elevated" : "plain"`, "plain", "elevated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotHi, gotLo := evalCondProbe(t, tc.expr, hi), evalCondProbe(t, tc.expr, lo)
			require.Equal(t, tc.wantHi, gotHi, "%s: wrong branch for the high input", tc.expr)
			require.Equal(t, tc.wantLo, gotLo, "%s: wrong branch for the low input", tc.expr)
			require.NotEqual(t, gotHi, gotLo, "%s returned the same value for both inputs: a silent constant", tc.expr)
		})
	}
}
