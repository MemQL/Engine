package memql

import (
	"testing"
)

// nested_call_arg_eval_test.go -- an expression passed as an argument to a
// NESTED construct call must reach argument validation as a value, never as a
// raw AST node:
//
//	function "rowsForUser": argument validation failed:
//	argument "userId": expected string, got *ast.CoalesceExpr
//
// Every logic's body runs on the LogicRunner, which evaluates each argument
// before the call. What this file pins is the contract beside it: `??`
// evaluates no operand it does not need.

// TestCoalesceShortCircuits pins that ?? does not evaluate operands it does not
// need. An eager fold turns `a ?? (b / 0)` into a hard error where the correct
// answer is `a` -- and breaks cond().
func TestCoalesceShortCircuits(t *testing.T) {
	node := &FunctionCallExpression{Name: "coalesce", Args: map[string]any{
		"0": &LiteralValueNode{Value: "present"},
		"1": &ArithmeticExpression{
			Left:  &LiteralValueNode{Value: 1},
			Op:    "/",
			Right: &LiteralValueNode{Value: 0},
		},
	}}
	got, err := evalCollCoalesce(node, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("coalesce short-circuit: the first operand is present, so the "+
			"division-by-zero fallback must never be evaluated; got %v", err)
	}
	if got != "present" {
		t.Fatalf("coalesce = %#v, want %q", got, "present")
	}
}
