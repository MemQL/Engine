package memql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// A mirror concept. What these tests need is a concept that declares
// @origin for the connector the context names, not this one in particular.
// The probe overlay below declares it.
const testMirrorConcept = "v1:probe:item"

// probeMirrorDomain is the overlay domain that holds testMirrorConcept.
const probeMirrorDomain = "probe"

// probeMirrorConcepts declares the mirror: data the connector named "probe"
// owns and the engine holds as a read-only copy, behind a clusterOwner tier.
const probeMirrorConcepts = `/// A mirror: the probe connector owns this data.
@origin("probe")
@rowAuthz(clusterOwner)
concept item {
  title string
}
`

// testEngineOverLoadedTree returns an engine whose registry is the
// embedded DSL tree plus the probe overlay, so the mirror these tests read
// is declared the way a mounted domain declares one. The overlay is removed,
// and the concept registry restored, when the test ends.
func testEngineOverLoadedTree(t *testing.T) *MemQLEngine {
	t.Helper()
	before := memoryNodes.All()
	memqldsl.RegisterTree(probeMirrorDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql": {Data: []byte(probeMirrorConcepts)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(probeMirrorDomain)
		memoryNodes.ReplaceAll(before)
	})
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	return &MemQLEngine{concepts: memoryNodes.DefaultRegistry()}
}

func connectorCtx(name string) context.Context {
	return auth.ContextWithConnectorActor(context.Background(), name)
}

// The mirror's declaration, read back through the registry. If this
// fails the rest of the file is measuring nothing, which is why it is
// asserted rather than assumed.
func TestTheShippedMirrorIsDeclaredAsOne(t *testing.T) {
	testEngineOverLoadedTree(t)
	c, err := memoryNodes.Get(testMirrorConcept)
	if err != nil || c == nil {
		t.Fatalf("Get(%s): %v", testMirrorConcept, err)
	}
	if !c.IsMirror() {
		t.Fatalf("%s DataState = %q, want mirror -- the mirror guard has nothing to guard otherwise",
			testMirrorConcept, c.DataState())
	}
	if got := c.EffectiveOrigin(); got != "probe" {
		t.Errorf("EffectiveOrigin() = %q, want \"probe\"", got)
	}
}

// A connector actor reads the concepts that name it, and nothing
// else -- whatever tier those other concepts declare, including none.
func TestConnectorRowAdmissionIsScopedToTheConceptsThatNameIt(t *testing.T) {
	testEngineOverLoadedTree(t)
	probe := connectorCtx("probe")

	if got := rowAuthzAdmits(probe, testMirrorConcept, "item-1", []byte(`{}`)); got != rowAuthzAdmit {
		t.Errorf("the probe connector was DENIED %s, the mirror its own @origin names (admission=%d)", testMirrorConcept, got)
	}

	// A clusterOwner-tier concept it does not name. The connector is not
	// a cluster owner, so the tier would deny it anyway -- which is why
	// the interesting case is the next one.
	if got := rowAuthzAdmits(probe, "v1:platform:outboundRequest", "job1", []byte(`{}`)); got != rowAuthzDeny {
		t.Errorf("the probe connector reached v1:platform:outboundRequest (admission=%d)", got)
	}

	// AN UNDECLARED CONCEPT. This is the case that makes the rule
	// targeted rather than a bypass: an undeclared concept admits
	// everyone, so a connector falling through to the ordinary tiers
	// would inherit that.
	undeclared := firstUndeclaredNonMirrorConcept(t)
	if got := rowAuthzAdmits(probe, undeclared, "x", []byte(`{}`)); got != rowAuthzDeny {
		t.Errorf("the probe connector reached %s, an UNDECLARED concept that does not name it (admission=%d). "+
			"Falling through to the tier would hand a connector everything the tree has not gated",
			undeclared, got)
	}

	// A second connector gets the mirror image of the same answer.
	if got := rowAuthzAdmits(connectorCtx("acme"), testMirrorConcept, "p1", []byte(`{}`)); got != rowAuthzDeny {
		t.Errorf("the acme connector reached the probe connector's mirror (admission=%d)", got)
	}
}

// firstUndeclaredNonMirrorConcept finds a concept declaring no row-authz
// tier -- the population that admits everyone.
func firstUndeclaredNonMirrorConcept(t *testing.T) string {
	t.Helper()
	best := ""
	for _, c := range memoryNodes.List() {
		if c == nil || c.RowAuthz != nil || c.IsMirror() {
			continue
		}
		if best == "" || c.Name < best {
			best = c.Name
		}
	}
	if best == "" {
		t.Skip("no undeclared concept in the tree; the fall-through case cannot be measured here")
	}
	return best
}

// An ordinary caller is completely unaffected by the connector branch:
// it must answer "not a connector" and fall through to the tier.
func TestOrdinaryCallersFallThroughTheConnectorBranch(t *testing.T) {
	testEngineOverLoadedTree(t)
	if got := rowAuthzAdmits(ownerRoleCtx("owner1"), testMirrorConcept, "p1", []byte(`{}`)); got != rowAuthzAdmit {
		t.Errorf("a cluster owner was denied a clusterOwner-tier mirror (admission=%d) -- reading a mirror is not writing one", got)
	}
	if got := rowAuthzAdmits(callerCtx("u1"), testMirrorConcept, "p1", []byte(`{}`)); got != rowAuthzDeny {
		t.Errorf("an ordinary user reached a clusterOwner-tier concept (admission=%d)", got)
	}
}

// The tier predicate enforceRowAuthzOnPlan injects would otherwise
// return ZERO ROWS to the connector that maintains the mirror -- an
// empty result, not an error, indistinguishable from "the mirror is
// empty".
func TestTheInjectedTierIsRelaxedForTheConnectorThatOwnsTheConcept(t *testing.T) {
	testEngineOverLoadedTree(t)

	build := func(t *testing.T) *QueryPlan {
		t.Helper()
		plan := &QueryPlan{
			BoundConcept: testMirrorConcept,
			Root:         &ComparisonExpression{Field: FieldReference{Raw: "present", Parts: []string{"present"}}, Operator: OpEq, Value: true},
		}
		if err := enforceRowAuthzOnPlan(plan); err != nil {
			t.Fatalf("enforceRowAuthzOnPlan: %v", err)
		}
		if !plan.RowAuthzInjected {
			t.Fatalf("the tier was not injected, so there is nothing to relax -- this test would pass vacuously")
		}
		return plan
	}

	t.Run("the named connector", func(t *testing.T) {
		plan := build(t)
		before := canonicalExpression(plan.Root)
		relaxRowAuthzForConnector(connectorCtx("probe"), plan)
		if !plan.RowAuthzRelaxedForConnector {
			t.Fatal("the connector's plan was not relaxed; its reconcile read would return nothing")
		}
		if after := canonicalExpression(plan.Root); after == before {
			t.Errorf("the plan root is unchanged (%s) -- the injected term is still there", after)
		}
	})

	t.Run("a different connector keeps the tier", func(t *testing.T) {
		plan := build(t)
		relaxRowAuthzForConnector(connectorCtx("acme"), plan)
		if plan.RowAuthzRelaxedForConnector {
			t.Error("a connector the concept does not name had the tier relaxed for it")
		}
	})

	t.Run("an ordinary caller keeps the tier", func(t *testing.T) {
		plan := build(t)
		relaxRowAuthzForConnector(callerCtx("u1"), plan)
		if plan.RowAuthzRelaxedForConnector {
			t.Error("an ordinary caller had the tier relaxed for them")
		}
	})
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

// The virtual read: one row per concept, describing what the registry
// declares. Never persisted.
func TestDataOriginsProjectsEveryConceptFromTheLiveRegistry(t *testing.T) {
	e := testEngineOverLoadedTree(t)
	// An OWNER context, because the read is owner-only (the sibling test
	// below pins that).
	nodes, err := e.evaluateDataOriginsExpression(ownerRoleCtx("owner-1"))
	if err != nil {
		t.Fatalf("evaluateDataOriginsExpression: %v", err)
	}
	registered := len(memoryNodes.List())
	if len(nodes) != registered {
		t.Fatalf("dataOrigins produced %d rows for %d registered concepts -- one row per concept is the contract",
			len(nodes), registered)
	}

	byId := make(map[string]map[string]any, len(nodes))
	for _, n := range nodes {
		var payload map[string]any
		if err := json.Unmarshal(n.Payload, &payload); err != nil {
			t.Fatalf("row %s payload: %v", n.ID, err)
		}
		byId[n.ID] = payload
		if got, _ := payload["origin"].(string); strings.TrimSpace(got) == "" {
			t.Fatalf("row %s reports an empty origin -- a client would have to re-derive the default", n.ID)
		}
	}

	mirror, ok := byId[testMirrorConcept]
	if !ok {
		t.Fatalf("dataOrigins has no row for %s", testMirrorConcept)
	}
	if got, _ := mirror["dataState"].(string); got != "mirror" {
		t.Errorf("%s dataState = %q, want \"mirror\"", testMirrorConcept, got)
	}
	if got, _ := mirror["origin"].(string); got != "probe" {
		t.Errorf("%s origin = %q, want \"probe\"", testMirrorConcept, got)
	}
	connectors, _ := mirror["connectors"].([]any)
	if len(connectors) != 1 || connectors[0] != "probe" {
		t.Errorf("%s connectors = %v, want [probe]", testMirrorConcept, connectors)
	}
}

// The inventory is OWNER-ONLY.
//
// v1:platform:dataOrigin is a virtual projection: it is never persisted,
// so there is no row for a @rowAuthz tier to gate, and the concept
// declares none. An undeclared concept is delivered to every caller, so
// without the check in the executor the full map of every external system
// this deployment mirrors from and pushes to would be readable by anyone
// who could reach a builtin at all.
func TestDataOriginsIsOwnerOnly(t *testing.T) {
	e := testEngineOverLoadedTree(t)

	// The negative control comes first, and it must fail for the RIGHT
	// reason: an empty result would also "pass" a test that only checked
	// for no rows, and an unrelated error would too. Assert the sentence.
	for _, ctx := range []struct {
		name string
		ctx  context.Context
	}{
		{"no actor at all", context.Background()},
		{"an ordinary writer", callerCtx("u1")},
	} {
		nodes, err := e.evaluateDataOriginsExpression(ctx.ctx)
		if err == nil {
			t.Fatalf("%s: dataOrigins returned %d rows and no error -- the inventory names every external "+
				"system this deployment talks to, and this caller is not the operator", ctx.name, len(nodes))
		}
		if !strings.Contains(err.Error(), "owner-only") {
			t.Fatalf("%s: refused with %q, want a sentence naming the owner gate -- a refusal for some "+
				"other reason would pass this test while leaving the read open", ctx.name, err)
		}
		if len(nodes) != 0 {
			t.Fatalf("%s: refused AND returned %d rows", ctx.name, len(nodes))
		}
	}

	// The reachable positive: the same call, as an owner, still answers.
	// Without this a gate that refused everybody would pass the half above.
	nodes, err := e.evaluateDataOriginsExpression(ownerRoleCtx("owner-1"))
	if err != nil {
		t.Fatalf("owner: evaluateDataOriginsExpression: %v", err)
	}
	if len(nodes) == 0 {
		t.Fatal("owner: dataOrigins returned no rows -- the gate refuses everybody, " +
			"which would make the negative half above meaningless")
	}
}
