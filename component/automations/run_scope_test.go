package automations

// run_scope_test.go -- RunScope's name resolution, root by root, and the
// round trip of the compiled value-leaf encoding (memql#5367).

import (
	"context"
	"errors"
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

// TestRunScopeResolution walks the lookup order in run_scope.go's file
// comment -- the statement frames, then the roots -- over an evaluator seeded
// as the executor seeds one.
func TestRunScopeResolution(t *testing.T) {
	e := NewEvaluator()
	e.SetCustom("event", map[string]any{
		"topic": "probe.fired", "kind": "message",
		"payload": map[string]any{"x": "hello", "n": float64(2)},
	})
	e.SetCustom("args", map[string]any{"x": "argX"})
	e.SetCustom("now", "2026-09-13T10:00:00Z")
	e.SetCustom("actor", map[string]any{"userId": "user-7"})
	e.SetVariableResolver(func(_ context.Context, name string) (string, error) {
		if name == "known" {
			return "value", nil
		}
		return "", errors.New("no such variable")
	})
	e.enterStatements()
	e.Bind("rows", functionStatementValue("query", rowsResult(
		map[string]any{"id": "r1", "payload": map[string]any{"active": true}},
		map[string]any{"id": "r2", "payload": map[string]any{"active": false}},
	)))
	e.Bind("flat", map[string]any{"y": "Y"})
	e.names.declare("skipped")

	item := e.ChildFrame()
	item.Bind("thing", map[string]any{"name": "it"})

	cases := []struct {
		name string
		e    *Evaluator
		src  string
		want any
	}{
		{"event root", e, "event.payload.x", "hello"},
		{"args root", e, "args.x", "argX"},
		{"an args field the run did not bind is absent", e, "args.opt ?? \"fallback\"", "fallback"},
		{"actor", e, "actor.userId", "user-7"},
		{"a statement name is its rows", e, "rows.count()", int64(2)},
		{"a row reads its intrinsics", e, "rows.first().id", "r1"},
		{"a row reads its payload fields directly", e, "rows.where(r => r.active).count()", int64(1)},
		{"a statement name is its value", e, "flat.y", "Y"},
		{"a name no statement bound is absent", e, "skipped ?? \"absent\"", "absent"},
		{"var() resolves", e, "var(\"known\")", "value"},
		{"the loop variable in its own frame", item, "thing.name", "it"},
		{"the frames around the loop's", item, "flat.y", "Y"},
		{"the run clock", e, "now", "2026-09-13T10:00:00Z"},
		{"an unseeded root is absent", e, "partition ?? \"none\"", "none"},
		{"an unseeded actor is the denying envelope", NewEvaluator(), "actor.isClusterOwner", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := evalV1Src(t, c.e, c.src)
			if err != nil {
				t.Fatalf("%s: %v", c.src, err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("%s = %#v (%T), want %#v (%T)", c.src, got, got, c.want, c.want)
			}
		})
	}

	// An unknown name is an error, never its own text -- and so is each tier
	// the statement runtime retired: the step-result roots, the loop item, the
	// input and error roots, a bare args field, a loop variable outside its
	// loop.
	for _, src := range []string{
		`typo == "typo"`,
		`steps.rows.status`,
		`automation.errors`,
		`item.name`,
		`input`,
		`ctx.input`,
		`error`,
		`x`,
		`payload.x`,
		`thing.name`,
	} {
		t.Run("unknown: "+src, func(t *testing.T) {
			_, err := evalV1Src(t, e, src)
			var ee *memql.ExprError
			if !errors.As(err, &ee) || ee.Code != "unknown_name" {
				t.Fatalf("%s: want unknown_name, got %v", src, err)
			}
		})
	}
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
