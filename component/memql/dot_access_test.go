package memql

import (
	"context"
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	parser "github.com/MemQL/Engine/component/language/parser"
)

// dot_access_test.go pins that a DotAccess after a step/collection
// accessor (`rows.first().createdAt`) must convert at load and evaluate
// in-memory, instead of failing function load with "unsupported parser
// expression type: *ast.DotAccessExpr".

func dotAccessSampleArgs() map[string]any {
	return map[string]any{
		"rows": []any{
			map[string]any{
				"id":        "r1",
				"createdAt": "2026-01-01T00:00:00Z",
				"score":     10,
				"payload":   map[string]any{"name": "alice"},
			},
			map[string]any{
				"id":        "r2",
				"createdAt": "2026-02-02T00:00:00Z",
				"score":     30,
				"payload":   map[string]any{"name": "bob"},
			},
		},
		"empty":   []any{},
		"scalars": []any{1, 2, 3},
	}
}

// TestDotAccessRejectedInQueryFilterScope pins the in-memory-only gate: the
// default converter (specs / query filters) rejects the surface at load, the
// same way collection methods are rejected -- DotAccess never reaches SQL
// compilation.
func TestDotAccessRejectedInQueryFilterScope(t *testing.T) {
	pexpr, err := parser.ParseExpression(`args.rows.first().createdAt`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	_, err = NewASTConverter().ConvertExpression(pexpr)
	if err == nil {
		t.Fatalf("default converter must reject a dot access on a call result")
	}
	if !strings.Contains(err.Error(), "not allowed in specs or query filters") &&
		!strings.Contains(err.Error(), "not in specs or query filters") {
		t.Errorf("unexpected error %q; want the scope rejection", err.Error())
	}
}

func dotAccessLoadRegistry() memoryNodes.Registry {
	return newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:common:thing": {Name: "v1:common:thing"},
	})
}

// TestLogicDotAccess_CallResultObjectRejectedAtLoad is the loader-altitude
// twin of the converter gate: a logic plucking a field off a construct call's
// result must fail tryParseNewFunctionSyntax (load), not defer to a runtime
// failure. A construct call is a statement of its own -- the runner journals
// it -- so the refusal names the fix: bind the call first and read the name.
func TestLogicDotAccess_CallResultObjectRejectedAtLoad(t *testing.T) {
	src := strings.Join([]string{
		"@description(\"call-result field access must fail at load\")",
		"logic logicCallResultPluck {",
		"  args {",
		"    id string @required",
		"  }",
		"  return (query getUser(id: args.id)).name",
		"}",
	}, "\n")

	_, err := tryParseNewFunctionSyntax("logicCallResultPluck", "logic", src, "common.logic.memql", dotAccessLoadRegistry())
	if err == nil {
		t.Fatalf("load must reject a field access on a construct call's result")
	}
	for _, want := range []string{"a construct call is a statement of its own", "bind it", "[body_call_in_expression]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("load error = %q; want the bind-it-first refusal (%q)", err.Error(), want)
		}
	}
}

// TestLogicDotAccessLoads is the load check at the
// function-loader altitude: a logic returning a scalar field plucked off a
// collection accessor loads end-to-end. Its compiled body is the return, whose
// value the LogicRunner parses and evaluates with EvalExpr -- and that value
// plucks the field the body names.
func TestLogicDotAccessLoads(t *testing.T) {
	src := strings.Join([]string{
		"@description(\"pluck the newest row's createdAt\")",
		"logic logicNewestCreatedAt {",
		"  args {",
		"    rows object @required",
		"  }",
		"  return args.rows.first().createdAt",
		"}",
	}, "\n")

	fn, err := tryParseNewFunctionSyntax("logicNewestCreatedAt", "logic", src, "common.logic.memql", dotAccessLoadRegistry())
	if err != nil {
		t.Fatalf("load logic with .first().field return: %v", err)
	}
	got, err := EvalExpr(context.Background(), statementReturnExpr(t, fn), MapScope{"args": dotAccessSampleArgs()}, EvalOptions{})
	if err != nil || got != "2026-01-01T00:00:00Z" {
		t.Fatalf("the returned expression = %#v, %v; want the first row's createdAt", got, err)
	}
}

// TestLogicDotAccessLoads_MultiStep pins the multi-step shape from the
// issue: `q := query ...` then `return q.first().createdAt`. The compiled body
// is the query step binding q, then the return reading it.
func TestLogicDotAccessLoads_MultiStep(t *testing.T) {
	src := strings.Join([]string{
		"@description(\"pluck a field off a step result\")",
		"logic logicPluckStepField {",
		"  args {",
		"    id string @required",
		"  }",
		"  q := query queryThing(id: args.id)",
		"  return q.first().createdAt",
		"}",
	}, "\n")

	fn, err := tryParseNewFunctionSyntax("logicPluckStepField", "logic", src, "common.logic.memql", dotAccessLoadRegistry())
	if err != nil {
		t.Fatalf("load multi-step logic with .first().field return: %v", err)
	}
	if len(fn.LogicBody) != 2 || fn.LogicBody[0]["binds"] != "q" || fn.LogicBody[0]["type"] != "function" {
		t.Fatalf("LogicBody = %v, want the query step binding q, then the return", fn.LogicBody)
	}
	if got := ast.FormatExpr(statementReturnExpr(t, fn)); got != "q.first().createdAt" {
		t.Fatalf("the return carries %q, want the return expression", got)
	}
}
