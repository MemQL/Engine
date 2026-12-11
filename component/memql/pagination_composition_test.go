package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func composedPageFunction(name, owner string, cap int) *Function {
	root := ExpressionNode(irConceptEq(keysetConcept))
	if owner != "" {
		root = &LogicalExpression{Op: LogicalAnd, Left: root, Right: &ComparisonExpression{
			Field: FieldReference{Raw: "createdBy", Parts: []string{"createdBy"}}, Operator: OpEq, Value: owner,
		}}
	}
	return &Function{Name: name, FunctionKind: "query", Enabled: true, RequiresRank: "writer", Expr: &SortExpression{
		Fields: []SortField{{Field: "createdAt", Direction: SortDirectionDesc}},
		Target: &PaginateExpression{Target: root, Limit: &cap},
	}}
}

func TestNamedQueryPaginationNarrowsWithoutMutatingDeclaredCap(t *testing.T) {
	registry := newFunctionRegistry()
	fn := composedPageFunction("composedPage", "", 50)
	require.NoError(t, registry.add(fn))
	e := &MemQLEngine{initialized: true, functions: registry}
	original := canonicalExpression(fn.Expr)
	for _, tc := range []struct {
		call string
		want int
	}{
		{`paginate(query composedPage(), 10)`, 10},
		{`paginate(query composedPage(), 100)`, 50},
		{`query composedPage()`, 50},
		{`paginate(query composedPage(), 1)`, 1},
		{`paginate(query composedPage(), 50)`, 50},
	} {
		plan, err := e.Parse(tc.call)
		require.NoError(t, err, tc.call)
		require.NotNil(t, plan.Limit)
		require.Equal(t, tc.want, *plan.Limit, tc.call)
		require.Equal(t, []SortField{{Field: "createdAt", Direction: SortDirectionDesc}}, plan.Sort)
		require.Equal(t, map[string]string{"composedPage": "writer"}, plan.RequiredRanks)
		require.Equal(t, original, canonicalExpression(fn.Expr), "another caller still gets the declared cap")
	}
}

func TestNamedQueryPaginationKeepsDuplicateAndInvalidCapRejections(t *testing.T) {
	registry := newFunctionRegistry()
	require.NoError(t, registry.add(composedPageFunction("composedPage", "", 50)))
	bad := composedPageFunction("badPage", "", 50)
	limit := 30
	bad.Expr = &PaginateExpression{Target: bad.Expr, Limit: &limit}
	require.NoError(t, registry.add(bad))
	e := &MemQLEngine{initialized: true, functions: registry}
	for _, query := range []string{
		`paginate(paginate(concept==v1:test:item, 50), 10)`,
		`paginate(paginate(query composedPage(), 30), 10)`,
		`query badPage()`, `paginate(query badPage(), 10)`,
	} {
		_, err := e.Parse(query)
		require.ErrorContains(t, err, "multiple paginate()", query)
	}
	for _, cap := range []string{"0", "-1", "1.5", `"10"`, "true"} {
		_, err := e.Parse("paginate(query composedPage(), " + cap + ")")
		require.Error(t, err, "invalid outer cap %s must not be hidden by the inner cap", cap)
	}
}

func TestNamedQueryPaginationComposesNestedDeclarationsAndKeepsBothRanks(t *testing.T) {
	registry := newFunctionRegistry()
	inner := composedPageFunction("innerPage", "", 50)
	require.NoError(t, registry.add(inner))
	cap := 20
	outer := &Function{Name: "outerPage", FunctionKind: "query", Enabled: true, RequiresRank: "developer",
		Expr: &PaginateExpression{Target: &FunctionCallExpression{Name: "innerPage"}, Limit: &cap}}
	require.NoError(t, registry.add(outer))
	innerOriginal, outerOriginal := canonicalExpression(inner.Expr), canonicalExpression(outer.Expr)
	e := &MemQLEngine{initialized: true, functions: registry}
	for _, tc := range []struct {
		query string
		cap   int
	}{
		{`query outerPage()`, 20},
		{`paginate(query outerPage(), 10)`, 10},
		{`paginate(query outerPage(), 100)`, 20},
	} {
		plan, err := e.Parse(tc.query)
		require.NoError(t, err, tc.query)
		require.Equal(t, tc.cap, *plan.Limit)
		require.Equal(t, map[string]string{"innerPage": "writer", "outerPage": "developer"}, plan.RequiredRanks)
		require.Equal(t, innerOriginal, canonicalExpression(inner.Expr))
		require.Equal(t, outerOriginal, canonicalExpression(outer.Expr))
	}
}
