package memql

import (
	"os"
	"strings"
	"testing"
)

// Row-authz ENFORCEMENT, read path: the predicate a declared tier
// computes is ANDed into the read.

// declaredOwnedConcept declares `@rowAuthz(owner="ownerUserId")` and
// declaredClusterOwnerConcept `@rowAuthz(clusterOwner)`, once
// withDeclaredTierConcepts has registered them for the test.
const (
	declaredOwnedConcept        = "v1:fixture:ownedRow"
	declaredClusterOwnerConcept = "v1:fixture:operatorJob"
)

// probeEngine builds a DB-free engine whose function registry contains
// exactly the named probes, each a query construct BOUND to
// boundConcept with the given filter as its body.
//
// The probes are the point. Every query in the tree over a declared
// concept already carries the tier's term as a top-level conjunct, so a
// test built only from tree constructs cannot tell enforcement from the
// author's own filter. A probe is a construct over a declared concept that does
// NOT carry the term -- exactly the shape a new query would arrive in.
func probeEngine(t *testing.T, boundConcept string, probes map[string]string) *MemQLEngine {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	reg := newFunctionRegistry()
	for name, filter := range probes {
		parsed, err := parseViaLangparser(filter)
		if err != nil {
			t.Fatalf("probe %s: parse %q: %v", name, filter, err)
		}
		fn := &Function{
			Name:         name,
			FunctionKind: "query",
			BoundConcept: boundConcept,
			Expr:         parsed,
			ExprSource:   filter,
			Enabled:      true,
		}
		if err := reg.Upsert(fn); err != nil {
			t.Fatalf("probe %s: register: %v", name, err)
		}
	}
	return &MemQLEngine{initialized: true, functions: reg}
}

// THE WIRING GUARDS.
//
// The gates above are unit-testable in isolation, and isolation is
// exactly how a gate ends up correct and uncalled. These read the
// executor's source and assert the two read paths still invoke them: the
// failure being guarded against is silent and total.

func executorFuncBody(t *testing.T, signature string) string {
	t.Helper()
	src, err := os.ReadFile("executor.go")
	if err != nil {
		t.Fatalf("read executor.go: %v", err)
	}
	text := string(src)
	start := strings.Index(text, signature)
	if start < 0 {
		t.Fatalf("%q not found in executor.go -- this guard needs re-aiming", signature)
	}
	end := strings.Index(text[start+1:], "\nfunc ")
	if end < 0 {
		end = len(text) - start - 1
	}
	return text[start : start+1+end]
}

// The FILTERED read path applies the per-row gate. This is what covers
// a raw client-supplied query string, which has no declared binding for
// the plan-level injection to resolve a tier from.
func TestFilteredReadPathAppliesTheRowGate(t *testing.T) {
	body := executorFuncBody(t, "func (e *MemQLEngine) evaluateExpressionSet(")
	if !strings.Contains(body, "filterRowAuthzSet(") {
		t.Fatal("evaluateExpressionSet does not apply filterRowAuthzSet. That is the seam every " +
			"filter-bearing read passes through, and the only enforcement a read with no declared " +
			"binding gets -- a raw query string reaches rows of a declared concept without it.")
	}
}

// GRAPH EXPANSION applies the traversal gate, BEFORE the row is added
// to the bundle and BEFORE the depth guard.
//
// Placement is the whole assertion. After addNode the row is already in
// the caller's result; after the depth guard the gate only ever sees
// the root row, which the filter path already covered, and never a row
// traversal walked INTO -- the only rows this gate exists for.
func TestGraphExpansionAppliesTheTraversalGateBeforeItEmitsTheRow(t *testing.T) {
	body := executorFuncBody(t, "func (e *MemQLEngine) expandGraph(")

	gate := strings.Index(body, "admitRowAuthzTraversal(")
	add := strings.Index(body, "builder.addNode(")
	depthGuard := strings.Index(body, "if depth == 0 {")

	if gate < 0 {
		t.Fatal("expandGraph does not apply admitRowAuthzTraversal -- graph expansion reaches " +
			"rows through relationship definitions with no filter at all, so nothing else " +
			"enforces there.")
	}
	if add < 0 || depthGuard < 0 {
		t.Fatal("expandGraph's addNode / depth guard not found -- this guard needs re-aiming")
	}
	if gate > add {
		t.Fatal("the traversal gate now runs AFTER builder.addNode: the row is already in the " +
			"caller's bundle by the time it is checked.")
	}
	if gate > depthGuard {
		t.Fatal("the traversal gate now runs after the `depth == 0` return. The default depth is " +
			"1, so children are visited with depth 0 and return before reaching it -- the gate " +
			"would only ever see the root row.")
	}
}

// The plan path enforces BEFORE the bare-payload rewrite, or the
// injected term keeps a bare field reference no compile stage resolves.
func TestPlanEnforcementRunsBeforeTheBarePayloadRewrite(t *testing.T) {
	src, err := os.ReadFile("parser.go")
	if err != nil {
		t.Fatalf("read parser.go: %v", err)
	}
	text := string(src)
	enforce := strings.Index(text, "enforceRowAuthzOnPlan(plan)")
	rewrite := strings.Index(text, "rewriteFilterFieldRefs(plan.Root)")
	if enforce < 0 {
		t.Fatal("the plan path does not call enforceRowAuthzOnPlan -- no declared tier is ANDed " +
			"into any read")
	}
	if rewrite < 0 {
		t.Fatal("rewriteFilterFieldRefs not found in parser.go -- this guard needs re-aiming")
	}
	if enforce > rewrite {
		t.Fatal("enforcement now runs AFTER the bare-payload rewrite. The tier renders " +
			"`ownerUserId==actor.userId`; it is that rewrite which turns the bare property into " +
			"the `payload.ownerUserId` the SQL pushdown consumes, so an injected term that " +
			"misses it resolves to nothing.")
	}
}

// Both read paths a declared tier must reach carry its enforcement: the
// filter path (every filter-bearing read passes evaluateExpressionSet) and
// graph expansion, which walks relationships from a row the caller already has
// and never reaches the filter path.
func TestBothReadPathsAreEnforced(t *testing.T) {
	enforcementByPath := map[string]struct{ fn, call string }{
		"filter": {
			fn:   "func (e *MemQLEngine) evaluateExpressionSet(",
			call: "filterRowAuthzSet(",
		},
		"graph expansion": {
			fn:   "func (e *MemQLEngine) expandGraph(",
			call: "admitRowAuthzTraversal(",
		},
	}
	for path, site := range enforcementByPath {
		body := executorFuncBody(t, site.fn)
		if !strings.Contains(body, site.call) {
			t.Errorf("the %s read path is not enforced: %s does not call %s",
				path, site.fn, site.call)
		}
	}
}
