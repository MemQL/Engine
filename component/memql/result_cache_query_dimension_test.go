package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The per-query cache dimension.
//
// WHY A COUNTER. Whether caching works for a query is a hit ratio, an
// aggregate, which is what a counter is for: the per-FQN counter pair in
// component/metrics is always on and costs one counter increment on a path
// that has already done a cache lookup.
//
// The name is bounded BY CONSTRUCTION: it is a registered query construct's
// name or nothing. See metrics.AdhocQueryLabel.
func TestQueryFunctionNameForPlanRoot_NamesTheQueryConstruct(t *testing.T) {
	reg := newFunctionRegistry()
	require.NoError(t, reg.add(&Function{
		Name:         "catalogEntries",
		FunctionKind: "query",
		Enabled:      true,
		Expr: &ComparisonExpression{
			Field:    FieldReference{Raw: "concept", Parts: []string{"concept"}},
			Operator: OpEq,
			Value:    "v1:catalog:entry",
		},
	}))

	got := queryFunctionNameForPlanRoot(&FunctionCallExpression{Name: "catalogEntries", Args: map[string]any{}}, reg)
	require.Equal(t, "catalogEntries", got)
}

// The name has to survive the directive wrappers, because the real corpus is
// full of them -- sort / paginate / shape are on most reads. Resolving
// through them is what keeps a paginated query from reporting as ad-hoc.
func TestQueryFunctionNameForPlanRoot_ResolvesThroughDirectiveWrappers(t *testing.T) {
	reg := newFunctionRegistry()
	require.NoError(t, reg.add(&Function{
		Name:         "sitesAll",
		FunctionKind: "query",
		Enabled:      true,
		Expr: &ComparisonExpression{
			Field:    FieldReference{Raw: "concept", Parts: []string{"concept"}},
			Operator: OpEq,
			Value:    "v1:platform:site",
		},
	}))

	call := &FunctionCallExpression{Name: "sitesAll", Args: map[string]any{}}
	wrapped := &SortExpression{Target: &CountExpression{Target: call}}

	require.Equal(t, "sitesAll", queryFunctionNameForPlanRoot(wrapped, reg))
}

// A mutation call is not a cacheable read and must contribute no per-query
// series -- otherwise the denominator of every hit ratio is wrong.
func TestQueryFunctionNameForPlanRoot_IgnoresNonQueryKinds(t *testing.T) {
	reg := newFunctionRegistry()
	require.NoError(t, reg.add(&Function{
		Name:         "createRecord",
		FunctionKind: "mutation",
		Enabled:      true,
	}))

	require.Equal(t, "", queryFunctionNameForPlanRoot(&FunctionCallExpression{Name: "createRecord", Args: map[string]any{}}, reg))
}

// An ad-hoc filter expression resolves to no name. The recorder folds "" into
// metrics.AdhocQueryLabel; what matters here is that nothing else -- least of
// all the query text -- is offered as a substitute.
func TestQueryFunctionNameForPlanRoot_AdhocExpressionHasNoName(t *testing.T) {
	reg := newFunctionRegistry()
	adhoc := &ComparisonExpression{
		Field:    FieldReference{Raw: "concept", Parts: []string{"concept"}},
		Operator: OpEq,
		Value:    "v1:catalog:item",
	}
	require.Equal(t, "", queryFunctionNameForPlanRoot(adhoc, reg))
	require.Equal(t, "", queryFunctionNameForPlanRoot(nil, reg))
	require.Equal(t, "", queryFunctionNameForPlanRoot(adhoc, nil))
}

// The stamp has to happen BEFORE expansion, for the same reason BoundConcept
// does: afterwards the plan root is the function's body and there is no name
// left to read. This pins the ordering rather than the mechanism.
func TestResolvePlanFunctions_StampsSourceFunctionBeforeExpansion(t *testing.T) {
	reg := newFunctionRegistry()
	require.NoError(t, reg.add(&Function{
		Name:         "activeRecords",
		FunctionKind: "query",
		Enabled:      true,
		BoundConcept: "v1:test:record",
		Expr: &ComparisonExpression{
			Field:    FieldReference{Raw: "concept", Parts: []string{"concept"}},
			Operator: OpEq,
			Value:    "v1:test:record",
		},
	}))

	plan := &QueryPlan{Root: &FunctionCallExpression{Name: "activeRecords", Args: map[string]any{}}}
	require.NoError(t, resolvePlanFunctions(plan, reg, nil))

	require.Equal(t, "activeRecords", plan.SourceFunction,
		"the plan lost the query's name during expansion -- every read would report as ad-hoc")
	require.Equal(t, "v1:test:record", plan.BoundConcept,
		"the sibling stamp must be unaffected")
}
