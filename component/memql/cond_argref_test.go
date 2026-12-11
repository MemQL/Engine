package memql

import (
	"reflect"
	"strings"
	"testing"
)

// cond() with arg-ref operands. expandExpressionWithArgs rewrites every arg
// through substituteArgRefValue, so an *ArgRefExpression operand reaches
// evalCollCond as a plain Go value, not an ExpressionNode. The two steps must
// agree about what a cond operand is, or the obvious
// `cond(args.flag, args.a, args.b)` fails.
func TestCond_ArgRefOperandsSurviveExpansion(t *testing.T) {
	v := newFunctionValidatorWithOrigin(nil, nil, 0)
	args := map[string]any{"flag": true, "a": "yes", "b": "no"}
	node := &FunctionCallExpression{Name: "cond", Args: map[string]any{
		"0": &ArgRefExpression{Path: "flag"},
		"1": &ArgRefExpression{Path: "a"},
		"2": &ArgRefExpression{Path: "b"},
	}}

	out, err := v.expandExpressionWithArgs(node, args)
	if err != nil {
		t.Fatalf("expanding cond with arg-ref operands: %v", err)
	}
	call, ok := out.(*FunctionCallExpression)
	if !ok {
		t.Fatalf("expansion must keep cond a call for the evaluator, got %T", out)
	}

	got, err := evalCollScalar(call, args, nil)
	if err != nil {
		t.Fatalf("`cond(args.flag, args.a, args.b)` must evaluate. Expansion resolves each "+
			"arg-ref operand to a plain value and evalCollCond then demands an ExpressionNode, "+
			"so the two ends disagree.\n  error: %v", err)
	}
	if got != "yes" {
		t.Errorf("a true predicate must select the `then` operand; got %#v", got)
	}
}

// The false branch, so an evaluator cannot pass by always taking operand 1.
func TestCond_ArgRefOperandsSelectTheElseBranch(t *testing.T) {
	v := newFunctionValidatorWithOrigin(nil, nil, 0)
	args := map[string]any{"flag": false, "a": "yes", "b": "no"}
	node := &FunctionCallExpression{Name: "cond", Args: map[string]any{
		"0": &ArgRefExpression{Path: "flag"},
		"1": &ArgRefExpression{Path: "a"},
		"2": &ArgRefExpression{Path: "b"},
	}}
	out, err := v.expandExpressionWithArgs(node, args)
	if err != nil {
		t.Fatalf("expanding: %v", err)
	}
	got, err := evalCollScalar(out.(*FunctionCallExpression), args, nil)
	if err != nil {
		t.Fatalf("false-predicate cond must evaluate: %v", err)
	}
	if got != "no" {
		t.Errorf("a false predicate must select the `else` operand; got %#v", got)
	}
}

// The error string the disagreement produces, pinned so a regression is
// recognisable rather than merely red.
func TestCond_ArgRefOperandsDoNotProduceTheNotAnExpressionError(t *testing.T) {
	v := newFunctionValidatorWithOrigin(nil, nil, 0)
	args := map[string]any{"flag": true, "a": 1, "b": 2}
	node := &FunctionCallExpression{Name: "cond", Args: map[string]any{
		"0": &ArgRefExpression{Path: "flag"},
		"1": &ArgRefExpression{Path: "a"},
		"2": &ArgRefExpression{Path: "b"},
	}}
	out, err := v.expandExpressionWithArgs(node, args)
	if err != nil {
		t.Fatalf("expanding: %v", err)
	}
	if _, err := evalCollScalar(out.(*FunctionCallExpression), args, nil); err != nil {
		if strings.Contains(err.Error(), "is not an expression") {
			t.Fatalf("expansion resolved the operand and the evaluator "+
				"rejected the result.\n  error: %v", err)
		}
		t.Fatalf("cond with arg-ref operands failed: %v", err)
	}
}

// TestCond_ShortCircuitsTheUnchosenBranch: evalCollCond reads both the
// predicate and the chosen branch through evalCollPositionalOperand, and
// laziness is the property that path could lose by folding eagerly (as the
// sibling TestCoalesceShortCircuits guards for coalesce). `cond(true, a, 1/0)`
// must return a.
func TestCond_ShortCircuitsTheUnchosenBranch(t *testing.T) {
	boom := &ArithmeticExpression{
		Left:  &LiteralValueNode{Value: 1},
		Op:    "/",
		Right: &LiteralValueNode{Value: 0},
	}
	t.Run("true predicate does not evaluate the else branch", func(t *testing.T) {
		node := &FunctionCallExpression{Name: "cond", Args: map[string]any{
			"0": &LiteralValueNode{Value: true},
			"1": &LiteralValueNode{Value: "chosen"},
			"2": boom,
		}}
		got, err := evalCollCond(node, map[string]any{}, nil)
		if err != nil {
			t.Fatalf("the else branch must not be evaluated when the predicate is true; got %v", err)
		}
		if got != "chosen" {
			t.Errorf("cond = %#v, want %q", got, "chosen")
		}
	})
	t.Run("false predicate does not evaluate the then branch", func(t *testing.T) {
		node := &FunctionCallExpression{Name: "cond", Args: map[string]any{
			"0": &LiteralValueNode{Value: false},
			"1": boom,
			"2": &LiteralValueNode{Value: "chosen"},
		}}
		got, err := evalCollCond(node, map[string]any{}, nil)
		if err != nil {
			t.Fatalf("the then branch must not be evaluated when the predicate is false; got %v", err)
		}
		if got != "chosen" {
			t.Errorf("cond = %#v, want %q", got, "chosen")
		}
	})
}

// TestCond_TruthinessIsPinnedIndependently states cond's expected result per
// predicate value outright, rather than comparing it to another function: a
// function over the SAME truthiness rule (IsTruthy) would move with it, and the
// comparison would assert nothing.
func TestCond_TruthinessIsPinnedIndependently(t *testing.T) {
	for _, tc := range []struct {
		name string
		pred any
		want any
	}{
		{"true", true, "yes"},
		{"false", false, "no"},
		{"nil is falsy", nil, "no"},
		{"empty string is falsy", "", "no"},
		{"non-empty string is truthy", "nonempty", "yes"},
		{"zero is falsy", 0, "no"},
		{"one is truthy", 1, "yes"},
		// The STRICT rule, which has one implementation (IsTruthy). Truthiness
		// matters most on a gate, and a permissive rule fails OPEN there:
		// handed the string "false" -- exactly what a JSON or HTTP caller
		// sends for a stringified boolean -- `return cond(args.allowed, true,
		// false)` would open it.
		//
		// This test pins the single-statement path.
		{`the string "false" is falsy`, "false", "no"},
		{`the string "0" is falsy`, "0", "no"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := &FunctionCallExpression{Name: "cond", Args: map[string]any{
				"0": &LiteralValueNode{Value: tc.pred},
				"1": &LiteralValueNode{Value: "yes"},
				"2": &LiteralValueNode{Value: "no"},
			}}
			got, err := evalCollCond(node, map[string]any{}, nil)
			if err != nil {
				t.Fatalf("evalCollCond(pred=%#v): %v", tc.pred, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("cond(%#v, \"yes\", \"no\") = %#v, want %#v", tc.pred, got, tc.want)
			}
		})
	}

	// A nil chosen branch must survive as nil rather than being treated as
	// absent -- cond is not coalesce.
	node := &FunctionCallExpression{Name: "cond", Args: map[string]any{
		"0": &LiteralValueNode{Value: true},
		"1": &LiteralValueNode{Value: nil},
		"2": &LiteralValueNode{Value: "no"},
	}}
	got, err := evalCollCond(node, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("evalCollCond with a nil then-branch: %v", err)
	}
	if got != nil {
		t.Errorf("cond(true, nil, \"no\") = %#v, want nil", got)
	}
}

// TestCond_ArityAndOperandDiagnostics pins the messages an author sees when a
// cond is malformed: the arity check, and the operand failures, which carry
// `cond() arg N: ` so that a failing branch says which construct produced it
// instead of a bare `division by zero`.
func TestCond_ArityAndOperandDiagnostics(t *testing.T) {
	lit := func(v any) *LiteralValueNode { return &LiteralValueNode{Value: v} }
	boom := &ArithmeticExpression{Left: lit(1), Op: "/", Right: lit(0)}

	t.Run("too few operands", func(t *testing.T) {
		_, err := evalCollCond(&FunctionCallExpression{Name: "cond", Args: map[string]any{
			"0": lit(true), "1": lit("a"),
		}}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "requires three arguments") {
			t.Fatalf("a two-operand cond must be rejected by the arity check; got %v", err)
		}
	})
	t.Run("too many operands", func(t *testing.T) {
		_, err := evalCollCond(&FunctionCallExpression{Name: "cond", Args: map[string]any{
			"0": lit(true), "1": lit("a"), "2": lit("b"), "3": lit("c"),
		}}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "requires three arguments") {
			t.Fatalf("a four-operand cond must be rejected by the arity check; got %v", err)
		}
	})
	t.Run("a failing predicate names the operand once", func(t *testing.T) {
		_, err := evalCollCond(&FunctionCallExpression{Name: "cond", Args: map[string]any{
			"0": boom, "1": lit("a"), "2": lit("b"),
		}}, nil, nil)
		if err == nil {
			t.Fatal("a predicate that cannot evaluate must error")
		}
		if got := strings.Count(err.Error(), "cond()"); got != 1 {
			t.Errorf("the message must name cond once, not stutter; got %d in %q", got, err.Error())
		}
		if !strings.Contains(err.Error(), "arg 0") {
			t.Errorf("the message must say WHICH operand failed, or the subtest name promises "+
				"more than it checks; got %q", err.Error())
		}
	})
	t.Run("a failing branch names its index", func(t *testing.T) {
		_, err := evalCollCond(&FunctionCallExpression{Name: "cond", Args: map[string]any{
			"0": lit(true), "1": boom, "2": lit("b"),
		}}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "cond() arg 1") {
			t.Fatalf("a failing branch must say which operand failed; got %v", err)
		}
	})
}
