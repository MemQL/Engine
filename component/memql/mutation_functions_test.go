package memql

import (
	"context"
	"encoding/json"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
)

// Locks in the bare `args.<name>` shorthand inside an `insert <X> {
// ... }` block: the rewriter expands it to the explicit entry
// (expandBareMirror, component/language/parser/rewriter.go), so
// `args.name` alone produces `{ name: <arg-value> }`.
func TestMutationInsertShorthand_ArgsRefInfersKey(t *testing.T) {
	registry := newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:catalog:item": {Name: "v1:catalog:item"},
	})
	src := `mutation item mutationCreateItemShorthand {
  args {
    partitionId  string  @required
    name     string  @required
    status   string
  }
  insert {
    id: args.partitionId
    args.name
    args.status
    active: true
  }
}`
	fn, err := tryParseNewFunctionSyntax("mutationCreateItemShorthand", "mutation", src, "test.memql", registry)
	require.NoError(t, err)
	require.NotNil(t, fn.MutationTemplate)

	engine := &MemQLEngine{}
	mutation, err := engine.renderMutationTemplate(context.Background(), fn.MutationTemplate, map[string]any{
		"partitionId": "item-7",
		"name":        "Item Seven",
		"status":      "active",
	})
	require.NoError(t, err)
	require.Equal(t, "item-7", mutation.ID)

	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(mutation.PayloadRaw), &payload))
	// Shorthand entries infer key from the args path:
	require.Equal(t, "Item Seven", payload["name"])
	require.Equal(t, "active", payload["status"])
	// Verbose entries continue to work alongside the shorthand:
	require.Equal(t, true, payload["active"])
}

// In the multi-construct file layout, the slicer prepends ALL file-top
// `use ...` declarations to every emitted slice so the per-construct
// parser has its imports. The signature-bound concept (`mutation
// <Concept> <name>`) names the construct's single concept directly,
// so the file-top use count is unrelated to "one concept per
// mutation." Counting file-top uses against signature-bound
// constructs would reject every mutation in a multi-construct file
// that imports more than one concept.
func TestSignatureBoundMutationAcceptsMultipleFileTopUses(t *testing.T) {
	registry := newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:catalog:item":     {Name: "v1:catalog:item"},
		"v1:identity:request": {Name: "v1:identity:request"},
	})
	src := `use catalog.concepts.{ item }
use identity.concepts.{ request }

mutation item mutationCreateDailyItem {
  args {
    partitionId       string  @required
    name          string  @required
    dailyDateKey  string  @required
  }
  insert {
    id: args.partitionId
    args.name
    args.dailyDateKey
    kind: "daily"
    private: true
    status: "active"
    active: true
  }
}`
	fn, err := tryParseNewFunctionSyntax("mutationCreateDailyItem", "mutation", src, "test.memql", registry)
	require.NoError(t, err)
	require.NotNil(t, fn)
	require.NotNil(t, fn.MutationTemplate)
	require.Equal(t, "v1:catalog:item", fn.MutationTemplate.Concept)
}

// A procedural-form mutation (no signature-bound concept) with two
// file-top uses does not load. The procedural author form is refused
// at load, before the single-use rule (one `use` is the concept
// binding, so two are ambiguous) is reached.
func TestLegacyProceduralMutationRejectsMultipleUses(t *testing.T) {
	registry := newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:catalog:item":     {Name: "v1:catalog:item"},
		"v1:identity:request": {Name: "v1:identity:request"},
	})
	src := `use catalog.concepts.{ item }
use identity.concepts.{ request }

func (Mutation) mutationProceduralForm(ctx any) (any, error) {
  return insert { id: ctx.input.id }, nil
}`
	_, err := tryParseNewFunctionSyntax("mutationProceduralForm", "mutation", src, "test.memql", registry)
	require.Error(t, err)
}

func TestResolvePlanFunctions_TopLevelMutationCall(t *testing.T) {
	reg := newFunctionRegistry()
	require.NoError(t, reg.add(&Function{
		Name:         "createItem",
		FunctionKind: "mutation",
		Enabled:      true,
		MutationTemplate: &FunctionMutationTemplate{
			Concept:         "v1:catalog:item",
			IDTemplate:      &languageParser.ArgRefExpr{Path: "partitionId"},
			PayloadTemplate: map[string]any{"name": &languageParser.ArgRefExpr{Path: "name"}},
		},
	}))

	plan := &QueryPlan{
		Root: &FunctionCallExpression{
			Name: "createItem",
			Args: map[string]any{"name": "X"},
		},
	}
	require.NoError(t, resolvePlanFunctions(plan, reg, nil))
	require.Nil(t, plan.Root)
	require.NotNil(t, plan.MutationCall)
	require.Equal(t, "createItem", plan.MutationCall.Name)
}

func TestResolvePlanFunctions_SpecCallExpands(t *testing.T) {
	specs := newSpecRegistry()
	require.NoError(t, specs.add(&Spec{
		Name: "specIsOpen",
		Expr: &ComparisonExpression{
			Field: FieldReference{
				Raw:   "payload.status",
				Parts: []string{"payload", "status"},
			},
			Operator: OpEq,
			Value:    "open",
		},
	}))

	plan := &QueryPlan{
		Root: &FunctionCallExpression{
			Name: "specIsOpen",
			Args: map[string]any{},
		},
	}

	require.NoError(t, resolvePlanFunctions(plan, nil, specs))
	_, isCall := plan.Root.(*FunctionCallExpression)
	require.False(t, isCall, "spec call should be expanded before execution")
}

func TestResolvePlanFunctions_SpecCallRejectsArgs(t *testing.T) {
	specs := newSpecRegistry()
	require.NoError(t, specs.add(&Spec{
		Name: "specIsOpen",
		Expr: &ComparisonExpression{
			Field: FieldReference{
				Raw:   "payload.status",
				Parts: []string{"payload", "status"},
			},
			Operator: OpEq,
			Value:    "open",
		},
	}))

	plan := &QueryPlan{
		Root: &FunctionCallExpression{
			Name: "specIsOpen",
			Args: map[string]any{"unexpected": true},
		},
	}

	err := resolvePlanFunctions(plan, nil, specs)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not accept arguments")
}
