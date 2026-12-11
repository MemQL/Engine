package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// A mirror concept. What these tests need is a concept that declares
// @origin for the connector the context names, not this one in particular.
const testMirrorConcept = "v1:probe:item"

// testEngineOverLoadedTree returns an engine whose registry is the
// embedded DSL tree, which is where the shipped declarations live.
func testEngineOverLoadedTree(t *testing.T) *MemQLEngine {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	return &MemQLEngine{concepts: memoryNodes.DefaultRegistry()}
}

func connectorCtx(name string) context.Context {
	return auth.ContextWithConnectorActor(context.Background(), name)
}

// A relaxed plan's canonical expression is byte-identical to what an
// ordinary caller writes over the same concept, so the caller identity
// MUST stay in the cache signature or the connector's tier-free result
// is served to whoever asks next.
func TestARelaxedPlanStillFoldsTheCallerIntoTheCacheKey(t *testing.T) {
	e := testEngineOverLoadedTree(t)
	plan := &QueryPlan{
		BoundConcept: testMirrorConcept,
		Root:         &ComparisonExpression{Field: FieldReference{Raw: "present", Parts: []string{"present"}}, Operator: OpEq, Value: true},
	}
	if err := enforceRowAuthzOnPlan(plan); err != nil {
		t.Fatalf("enforceRowAuthzOnPlan: %v", err)
	}
	ctx := connectorCtx("probe")
	relaxRowAuthzForConnector(ctx, plan)

	plain := &QueryPlan{
		BoundConcept: testMirrorConcept,
		Root:         &ComparisonExpression{Field: FieldReference{Raw: "present", Parts: []string{"present"}}, Operator: OpEq, Value: true},
	}
	if canonicalExpression(plan.Root) != canonicalExpression(plain.Root) {
		t.Skip("the relaxed root is not identical to a plain one here; the collision this guards is not reachable in this shape")
	}
	relaxed := e.planCacheSignature(ctx, plan)
	other := e.planCacheSignature(callerCtx("u1"), plain)
	if relaxed == other {
		t.Fatalf("a relaxed connector plan and an ordinary caller's plan share the cache signature %q -- "+
			"the connector's tier-free result would be served to the next caller", relaxed)
	}
}
