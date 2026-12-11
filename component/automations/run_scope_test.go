package automations

// run_scope_test.go -- RunScope's name resolution, root by root, and the
// round trip of the compiled value-leaf encoding (memql#5367).

import (
	"context"
	"reflect"
	"testing"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// evalV1Src parses src and evaluates it over e.
func evalV1Src(t *testing.T, e *Evaluator, src string) (any, error) {
	t.Helper()
	n, err := languageParser.ParseV1Expression(src)
	if err != nil {
		t.Fatalf("parse %s: %v", src, err)
	}
	return e.EvalV1(context.Background(), n)
}

// evalV1 parses src and evaluates it over e -- the spelling for a probe that
// has no *testing.T. A parse error is returned as the error.
func evalV1(e *Evaluator, src string) (any, error) {
	n, err := languageParser.ParseV1Expression(src)
	if err != nil {
		return nil, err
	}
	return e.EvalV1(context.Background(), n)
}

// evalV1Cond parses src and evaluates it over e as a condition.
func evalV1Cond(t *testing.T, e *Evaluator, src string) (bool, error) {
	t.Helper()
	n, err := languageParser.ParseV1Expression(src)
	if err != nil {
		t.Fatalf("parse %s: %v", src, err)
	}
	return e.EvalV1Condition(context.Background(), n)
}

// TestRunScopeEmptyRead: a query statement that read no rows reads as no
// rows, whichever form the engine's empty answer takes -- no bundle, a bundle
// with no nodes, an empty flat output.
func TestRunScopeEmptyRead(t *testing.T) {
	for name, empty := range map[string]*memql.ExecuteResult{
		"no bundle":         {},
		"a bundle, no rows": {Bundle: &memqlv1.GraphBundle{}},
		"an empty output":   memql.NewResultWithOutput([]any{}),
	} {
		t.Run(name, func(t *testing.T) {
			e := NewEvaluator()
			e.enterStatements()
			e.Bind("rows", functionStatementValue("query", empty))
			for src, want := range map[string]any{
				"rows.empty()":             true,
				"rows.count()":             int64(0),
				"rows.first() ?? \"none\"": "none",
			} {
				got, err := evalV1Src(t, e, src)
				if err != nil {
					t.Fatalf("%s: %v", src, err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("%s = %#v (%T), want %#v", src, got, got, want)
				}
			}
		})
	}
}
