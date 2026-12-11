package memql

import (
	"context"
	"strings"
	"testing"
)

// A non-identifier-led ==/!= in a conditional's predicate must load, and it
// arrives as BinaryComparisonExpr, the one comparison shape. The loader-level
// test pins the behaviour; the NotExpr tests pin that the converter never
// converts through a bang negation (boolean inversion) and keeps the scope
// gate.

// At the loader: a nested conditional whose predicate compares a coalesced
// value to a literal must load -- and, since the LogicRunner evaluates the
// returned expression with EvalExpr, it must answer the branch the predicate
// picks. The one spelling is `? :` over `??`, and `??` binds tighter than
// `==`, so the unparenthesised predicate compares the coalesced value exactly
// as the parenthesised one does.
func TestLogicNestedCondCoalescePredicate_Loads(t *testing.T) {
	for name, predicate := range map[string]string{
		"operator-spelling": `args.b ?? "" == "y"`,
		"parenthesised":     `(args.b ?? "") == "y"`,
	} {
		t.Run(name, func(t *testing.T) {
			src := strings.Join([]string{
				"@description(\"nested cond coalesce predicate probe\")",
				"logic logicNestedCondProbe {",
				"  args {",
				"    a string @required",
				"    b string",
				"  }",
				"  return args.a == \"x\" ? (" + predicate + " ? \"1\" : \"2\") : \"3\"",
				"}",
			}, "\n")

			fn, err := tryParseNewFunctionSyntax("logicNestedCondProbe", "logic", src, "common.logic.memql", dotAccessLoadRegistry())
			if err != nil {
				t.Fatalf("nested conditional with a %s predicate must load: %v", name, err)
			}
			ret := statementReturnExpr(t, fn)
			for _, tc := range []struct {
				args map[string]any
				want string
			}{
				{map[string]any{"a": "x", "b": "y"}, "1"},
				{map[string]any{"a": "x"}, "2"},
				{map[string]any{"a": "z", "b": "y"}, "3"},
			} {
				got, err := EvalExpr(context.Background(), ret, MapScope{"args": tc.args}, EvalOptions{})
				if err != nil || got != tc.want {
					t.Errorf("args %v: %#v, %v; want %q", tc.args, got, err, tc.want)
				}
			}
		})
	}
}
