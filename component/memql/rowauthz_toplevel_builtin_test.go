package memql

import (
	"os"
	"strings"
	"testing"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// THE TOP-LEVEL BUILTIN SEAM.
//
// A Logic whose whole body is `return <builtin>({...})` resolves to a bare
// *BuiltinFunctionExpression at plan.Root, and executeWith short-circuits it
// straight to evaluateBuiltinFunctionExpression. On its own, that branch
// reaches NEITHER row-authz mechanism:
//
//   - The INJECTION seam (enforceRowAuthzOnPlan, called from parser.go)
//     returns early unless plan.BoundConcept is set, and a builtin call binds
//     no concept. Arguably correct by construction -- there is no filter to
//     AND a predicate into -- which is exactly why the second mechanism has
//     to cover it.
//   - The ROW GATE (filterRowAuthzSet) is applied inside
//     evaluateExpressionSet, and the branch returns from executeWith before
//     reaching the executor at all.
//
// The NESTED spelling of the identical call is gated: executor.go's
// `case *BuiltinFunctionExpression` sits inside evaluateExpressionSetWithContext,
// whose only non-recursive caller is evaluateExpressionSet, which applies the
// gate to whatever comes back. Without a gate of its own, the same builtin
// would be enforced one syntactic level down and unenforced at the top. These
// tests are siblings of TestFilteredReadPathAppliesTheRowGate and
// TestGraphExpansionAppliesTheTraversalGateBeforeItEmitsTheRow.
//
// WHY THIS MATTERS FOR REAL ROWS. Most builtins return a synthetic result
// envelope under a made-up concept (`memql:validate`) that declares no tier,
// and nothing here changes for them. But an integration capability is
// registered into the same dispatch map, and one may run SQL against the node
// store and hand back the rows it reads under the row's REAL concept and REAL
// payload, taking the concept from its query or from caller args. Those are
// graph rows of a declared concept reaching a caller having passed no per-row
// authorization.
//
// DELIBERATELY NOT DB-GATED. Every assertion here is about which rows survive
// a gate, and the rows are supplied by the probe handler, so a database adds
// nothing but a reason to skip. A security gate whose test self-skips wherever
// Postgres is not running is a gate that is off on most machines most of the
// time.

// UNDECIDABLE FAILS CLOSED, matching graph expansion rather than the filtered
// read.
//
// The `granted` tier's predicate is a relationship spec, decidable only via the
// join a filter performs. The filtered path admits it because for a bound
// construct that filter carries the spec as a top-level conjunct. A
// top-level builtin ran no filter and had nothing injected, so there is no
// performed join to defer to. This is the one place the builtin gate differs
// from filterRowAuthzSet, and it is the same asymmetry
// TestTraversalGateFailsClosedWhereTheFilterGateDefers pins for traversal.
func TestTopLevelBuiltinRowGateFailsClosedOnAnUndecidableTier(t *testing.T) {
	name := registerProbeConcept(t, "v1:rowauthzprobe:builtinGrantedThing",
		&langparser.RowAuthzDecl{Tier: langparser.RowAuthzGranted, Spec: "itemMember"})
	row := rowOf(t, name, name+":g1", map[string]any{"itemId": "item-1"})

	if got := rowAuthzAdmits(callerCtx("user-a"), row.Concept, row.ID, row.Payload); got != rowAuthzUndecided {
		t.Fatalf("the granted tier resolved to %v against a lone row, want undecided -- this "+
			"fixture measures nothing otherwise", got)
	}
	if !admitRowAuthzNode(callerCtx("user-a"), row) {
		t.Error("the FILTERED path denied a granted-tier row; there the filter carries the spec")
	}
	if admitRowAuthzBuiltinResult(callerCtx("user-a"), row) {
		t.Fatal("a top-level builtin admitted a granted-tier row. No filter ran and no predicate " +
			"was injected, so there is no join for the undecidable verdict to defer to -- it " +
			"must fail closed, exactly as the traversal gate does")
	}
}

// A row with an EMPTY concept is admitted, and that is a recorded decision
// rather than a gap.
//
// rowAuthzDeclFor("") answers nil, so such a row lands in rowAuthzAdmits'
// UNDECLARED branch, which admits. Denying it here alone would give one row two
// different answers depending on which seam it left through -- the traversal
// gate, whose semantics this one copies, admits it too. It also costs nothing
// against the hole being closed: a row with no concept is by definition not a
// row of a concept that declared a tier. Changing this is a change to the
// undeclared branch, applying to every seam at once.
func TestTopLevelBuiltinRowGateAdmitsAConceptlessRow(t *testing.T) {
	row := memorynodes.MemoryNode{ID: "loose-row", Payload: []byte(`{"anything":true}`)}

	if !admitRowAuthzBuiltinResult(callerCtx("user-a"), row) {
		t.Fatal("a row with no concept was denied by the builtin gate but is admitted by the " +
			"filtered and traversal gates. One row must not get two answers depending on which " +
			"seam it left through; if concept-less rows should be denied, change rowAuthzAdmits' " +
			"undeclared branch so every seam agrees")
	}
	if !admitRowAuthzTraversal(callerCtx("user-a"), row) {
		t.Fatal("the traversal gate denies a concept-less row -- the builtin gate copied its " +
			"semantics on the strength of that, so the two have drifted")
	}
}

// THE WIRING GUARD, the sibling of TestFilteredReadPathAppliesTheRowGate.
//
// The gates above are unit-testable in isolation, and isolation is exactly how
// a gate ends up correct and uncalled. This reads the source and asserts the
// branch still applies it to what setOutput is handed -- once setOutput has the
// rows they are the caller's result.
//
// It asserts the ungated spelling is ABSENT rather than an ordering between two
// string offsets, because the gate is an ARGUMENT to setOutput
// (`setOutput(nodesToMap(filterRowAuthzBuiltinNodes(ctx, nodes)))`), so the
// gate's offset is legitimately the larger one. An offset comparison here reads
// correct and fails on correct code.
func TestTopLevelBuiltinBranchGatesWhatItReturns(t *testing.T) {
	src, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatalf("read engine.go: %v", err)
	}
	text := string(src)

	branch := strings.Index(text, "if builtinCall, ok := plan.Root.(*BuiltinFunctionExpression); ok {")
	if branch < 0 {
		t.Fatal("the top-level-builtin branch is gone from engine.go -- this guard needs re-aiming")
	}
	body := text[branch:]
	if end := strings.Index(body, "\n\t}\n"); end > 0 {
		body = body[:end]
	}
	if !strings.Contains(body, "return result, nil") {
		t.Fatalf("the extracted branch body does not end in `return result, nil`, so this guard is "+
			"reading the wrong region and would pass on anything:\n%s", body)
	}

	if !strings.Contains(body, "filterRowAuthzBuiltinNodes(") {
		t.Fatal("the top-level-builtin branch does not apply filterRowAuthzBuiltinNodes.\n" +
			"That branch returns from executeWith before the executor, so it reaches NEITHER " +
			"row-authz mechanism on its own: enforceRowAuthzOnPlan injects nothing (a builtin " +
			"call binds no concept) and filterRowAuthzSet lives in evaluateExpressionSet, which " +
			"is never reached. Without this call, rows an integration capability read out of the " +
			"node store are handed to the caller unauthorized.")
	}
	if strings.Contains(body, "setOutput(nodesToMap(nodes))") {
		t.Fatal("the branch hands setOutput the UNGATED node slice. The gate must wrap the " +
			"handler's rows on their way into the result, not sit beside them.")
	}
}
