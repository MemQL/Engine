package memql

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// latest_scan_lower_bound_db_test.go -- the latest-key enumeration narrowed by
// a row.createdAt lower bound (latestScanLowerBounds, latest_scan_keys.go).

func irCreatedAt(op ComparisonOperator, value any) *ComparisonExpression {
	return &ComparisonExpression{Field: FieldReference{Raw: "createdAt", Parts: []string{"createdAt"}}, Operator: op, Value: value}
}

func irAnd(left, right ExpressionNode) ExpressionNode {
	return &LogicalExpression{Op: LogicalAnd, Left: left, Right: right}
}

// The bound is pushed for exactly one shape: a top-level AND conjunct
// `createdAt >= <plan constant>`. Every other shape -- under OR or NOT, inside
// a wrapper, another operator, a value that is not a constant instant --
// enumerates exactly what the concept alone enumerates, byte for byte.
func TestLatestScanKeysPushesOnlyATopLevelCreatedAtLowerBound(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	concept := irConceptEq(keysetConcept)
	const since = "2026-11-01T00:00:00Z"
	const bound = `("createdAt" >= '2026-11-01 00:00:00+00:00')`
	plain := eng.latestScanKeys(context.Background(), concept, nil)
	require.NotNil(t, plain)
	require.NotContains(t, plain.String(), `"createdAt" >=`)

	// A watermark walk's shape: the concept, the bound, and a row predicate
	// beside them, the bound written in either order.
	for name, expr := range map[string]ExpressionNode{
		"the walk's shape":       irAnd(irAnd(concept, irCreatedAt(OpGe, since)), irPayloadCmp("status", OpEq, "active")),
		"the bound written last": irAnd(concept, irAnd(irPayloadCmp("status", OpEq, "active"), irCreatedAt(OpGe, since))),
	} {
		t.Run(name, func(t *testing.T) {
			keys := eng.latestScanKeys(context.Background(), expr, nil)
			require.NotNil(t, keys)
			require.Contains(t, keys.String(), bound)
			require.NotContains(t, keys.String(), "payload", "the enumeration still reads no historical JSON")
		})
	}
	asOf := time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)
	keys := eng.latestScanKeys(context.Background(), irAnd(concept, irCreatedAt(OpGe, since)), &asOf)
	require.Contains(t, keys.String(), bound)
	require.Contains(t, keys.String(), `"createdAt" <= '2026-11-05 00:00:00+00:00'`, "an asOf read keeps its own bound")

	for name, expr := range map[string]ExpressionNode{
		"under an OR":             irAnd(concept, &LogicalExpression{Op: LogicalOr, Left: irCreatedAt(OpGe, since), Right: irPayloadCmp("status", OpEq, "active")}),
		"under a NOT":             irAnd(concept, irNot(irCreatedAt(OpGe, since))),
		"inside a relationship":   irAnd(concept, &RelationshipExpression{Function: RelOwns, Target: irCreatedAt(OpGe, since)}),
		"strictly after":          irAnd(concept, irCreatedAt(OpGt, since)),
		"an upper bound":          irAnd(concept, irCreatedAt(OpLe, since)),
		"before":                  irAnd(concept, irCreatedAt(OpLt, since)),
		"an equality":             irAnd(concept, irCreatedAt(OpEq, since)),
		"against another field":   irAnd(concept, irCreatedAt(OpGe, &FieldOperand{Field: irPayloadField("since")})),
		"an unevaluated constant": irAnd(concept, irCreatedAt(OpGe, irPlanConstReading("args"))),
		"a number":                irAnd(concept, irCreatedAt(OpGe, 5)),
		"text that is no instant": irAnd(concept, irCreatedAt(OpGe, "yesterday")),
		"a payload field":         irAnd(concept, irPayloadCmp("createdAt", OpGe, since)),
	} {
		t.Run(name, func(t *testing.T) {
			keys := eng.latestScanKeys(context.Background(), expr, nil)
			require.NotNil(t, keys)
			require.Equal(t, plain.String(), keys.String(), "a shape other than the bound one must enumerate as the concept alone does")
		})
	}
}
