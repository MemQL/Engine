package memql

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/dslgate"
)

// THE LAND-TIME GATE for row-authz enforcement.
//
// Enforcement ANDs a declared tier's predicate into every read of the
// concept. For the constructs in the tree that is a no-op ONLY while
// every one of them already carries the term as a top-level conjunct.
// One new query over a declared concept that omits the conjunct turns
// enforcement from a no-op into a silent result-set change for whoever
// calls it.
//
// So the measurement is re-derived HERE, at build time, and a
// would-narrow or undecidable entry FAILS. The response to a failure is
// to adjudicate the entry -- fix the query, or declare the read's
// broader scope deliberately -- never to widen the gate.

type gateRow struct {
	construct string
	concept   string
	tier      string
	predicate string
	verdict   implicationVerdict
	reason    string
	// rankTier records that the concept declares a rank branch whose
	// injected term has no author spelling.
	rankTier bool
	// callerScoped records that the filter carries a top-level conjunct
	// that scopes the read to the caller -- the property this gate keeps
	// checking when implication stops being decidable.
	callerScoped bool
}

// measureDeclaredReads runs the analyzer over every query construct in
// the registry whose DECLARED BINDING names a concept carrying a tier.
//
// Resolution is from fn.BoundConcept, the same source enforcement uses
// at runtime. A gate that found its concepts by reading filter text
// would go quiet for exactly the spellings enforcement covers and this
// gate exists to watch.
func measureDeclaredReads(registry *FunctionRegistry) (measured []gateRow, undeclared int, queries int) {
	for _, fn := range registry.List() {
		if fn == nil || fn.FunctionKind != "query" {
			continue
		}
		queries++
		bound := strings.TrimSpace(fn.BoundConcept)
		if bound == "" {
			continue
		}
		concept, err := memoryNodes.Get(bound)
		if err != nil || concept == nil {
			continue
		}
		if concept.RowAuthz == nil {
			undeclared++
			continue
		}
		verdict, reason := analyzeImplication(fn.Expr, concept.RowAuthz)
		switch {
		case decidedByItsGate(fn, concept):
			// The concept leaves this read to the query's own gate, and
			// enforcement injects nothing into it (rowauthz_gated_queries.go).
			verdict, reason = verdictImplied, ""
		case theFloorAdmitsEveryCaller(fn, concept.RowAuthz):
			verdict, reason = verdictImplied, ""
		}
		measured = append(measured, gateRow{
			construct:    fn.Name,
			concept:      bound,
			tier:         string(concept.RowAuthz.Tier),
			predicate:    InjectedPredicate(concept.RowAuthz),
			verdict:      verdict,
			reason:       reason,
			rankTier:     concept.RowAuthz.RankVisible,
			callerScoped: filterIsCallerScoped(fn.Expr, concept.RowAuthz),
		})
	}
	sort.Slice(measured, func(i, j int) bool {
		if measured[i].concept != measured[j].concept {
			return measured[i].concept < measured[j].concept
		}
		return measured[i].construct < measured[j].construct
	})
	return measured, undeclared, queries
}

func TestTheFloorAdmitsEveryCallerFromItsRankUp(t *testing.T) {
	for _, tc := range []struct {
		asks, floor string
		want        bool
	}{
		{"admin", "admin", true},
		{"owner", "admin", true},
		{"admin", "developer", false}, // a developer outranks an administrator
		{"admin", "writer", true},
		{"writer", "writer", false}, // a role of one organization passes the rank, and no floor
		{"", "admin", false},
		{"admin", "", false},
	} {
		decl := &langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner, RankFloor: tc.floor}
		if got := theFloorAdmitsEveryCaller(&Function{RequiresRank: tc.asks}, decl); got != tc.want {
			t.Errorf("a query for %q over a floor of %q: every caller admitted is %v, want %v", tc.asks, tc.floor, got, tc.want)
		}
	}
}

func loadedTreeRegistry(t *testing.T) *FunctionRegistry {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	registry := newFunctionRegistry()
	if _, _, err := LoadUnifiedFunctions(nil, registry, memoryNodes.DefaultRegistry()); err != nil {
		t.Fatalf("LoadUnifiedFunctions: %v", err)
	}
	return registry
}

// tierDecidesTheRead names the constructs whose filter deliberately carries NO
// caller-scope conjunct because the concept's tier is the whole answer.
//
// AN ADJUDICATION, WHICH IS WHAT THIS GATE ASKS FOR ON A FAILURE ("make the
// broader read deliberate"), and it is not a widening: the entries below are
// checked for a positive property no other construct in the tree has, and a
// stale entry is an error.
//
// WHAT THE GATE CANNOT SEE, and why the entry is here rather than in the
// analyzer: what bounds these reads is a tier arm with no author spelling
// (the account and rank arms), the organization boundary, or an annotation
// that bounds who may CALL -- none of them a filter term, so no amount of
// reading the filter recovers the argument. The gate's structural complaint
// is accurate and its behavioural conclusion -- "this construct's result set
// CHANGES for its callers" -- is false for these.
//
// A FURTHER ENTRY IS A DESIGN DECISION, not a fix. The right question for a new
// candidate is whether every caller the construct admits is one for whom the
// tier ALREADY decides the whole row set; if the answer needs a paragraph about
// what a particular caller sees, the answer is no.
//
// A reason that starts with organizationBoundaryReason rests on the mandatory
// organization boundary, and the gate checks that the concept still has one.
var tierDecidesTheRead = map[string]string{
	// The client account reads. The mandatory organization boundary decides
	// them beside the tier; creator ownership or an admin floor would exclude
	// the organization's authorized members.
	"clientAccountsBrowse": organizationBoundaryReason + " it admits accounts to their authorized members, including peer-authored records, and rejects foreign organizations, before pagination.",
	"clientAccountsAll":    organizationBoundaryReason + " it admits current account members and global cluster operators; creator ownership and an admin floor would exclude authorized organization members.",
	"clientAccountById":    "As clientAccountsAll -- the same account binding and actor context, narrowed to one account id.",

	// The group reads. v1:identity:group and v1:identity:groupMembership carry
	// an ownerUserId that is ALWAYS EMPTY -- they are the deployment's rows,
	// not a principal's -- so the tier's owner arm matches nobody at all, and
	// its other arms decide every row: an admin reads it through
	// unowned="admin", the members of the group's organization through the
	// account grant, and the system actor that manages groups through
	// clusterOwner.
	//
	// WHAT A CONJUNCT WOULD COST. `own || clusterOwner` is false for every
	// member these reads serve, because nobody owns the rows -- so adding one
	// would empty them for every caller but a cluster owner.
	//
	// The test that fails if this reasoning is wrong is
	// TestGroupQueriesAnswerForSystemActorAndOrganizationMembers: it drives the
	// five unpaged reads against a real database and asserts BOTH halves --
	// rows for the system actor and for the organization's member (or the
	// admin floor's refusal, for groupsForUser), none for an outsider.
	"groupsBrowse":     organizationBoundaryReason + " it admits an organization's groups to its members, including peer-authored records, and rejects foreign organizations, before pagination.",
	"groupsAll":        "ownerUserId is always empty on this concept, so the tier's owner arm matches nobody, and its other arms -- unowned=\"admin\", clusterOwner and the account grant -- decide every row. A conjunct would be false for every row the read serves.",
	"groupById":        "As groupsAll -- the same tier and the same always-empty owner, narrowed to one group.",
	"groupsForAccount": "As groupsAll, narrowed to one account's groups.",
	"membersOfGroup":   "As groupsAll, over v1:identity:groupMembership -- whose ownerUserId is empty for the sharper reason that the natural owner field would be `userId`, and an owned row admits its owner's inserts.",
	"groupsForUser":    "As membersOfGroup, behind @requiresRank(\"admin\"): naming an arbitrary person's memberships is an administrative read.",
}

// organizationBoundaryReason starts the reason of an entry that rests on the
// mandatory organization boundary.
const organizationBoundaryReason = "Organization boundary:"

func TestRowAuthzEnforcementLandGate(t *testing.T) {
	registry := loadedTreeRegistry(t)
	measured, undeclared, queries := measureDeclaredReads(registry)

	counts := map[implicationVerdict]int{}
	for _, r := range measured {
		counts[r.verdict]++
	}

	var b strings.Builder
	fmt.Fprintf(&b, "\n=== rowAuthz enforcement, re-derived at this tree ===\n\n")
	fmt.Fprintf(&b, "query constructs in the tree      %d\n", queries)
	fmt.Fprintf(&b, "  measured (concept declares)     %d\n", len(measured))
	fmt.Fprintf(&b, "  not measurable (undeclared)     %d\n\n", undeclared)
	fmt.Fprintf(&b, "verdicts over the measured set:\n")
	for _, v := range []implicationVerdict{verdictImplied, verdictWouldNarrow, verdictUndecidable} {
		fmt.Fprintf(&b, "  %-16s %d\n", v, counts[v])
	}
	t.Log(b.String())

	if len(measured) == 0 {
		t.Fatal("measured nothing -- either the tree failed to load or the declarations are gone, " +
			"and a gate that measures nothing passes forever")
	}

	adjudicated := map[string]bool{}
	for _, r := range measured {
		if r.verdict == verdictImplied {
			continue
		}
		if reason, ok := tierDecidesTheRead[r.construct]; ok {
			if strings.HasPrefix(reason, organizationBoundaryReason) && !HasOrganizationBoundary(r.concept) {
				t.Errorf("%s lost its mandatory organization boundary", r.construct)
			}
			adjudicated[r.construct] = true
			continue
		}
		// A RANK-DECLARING TIER IS NOT DECIDABLE BY INSPECTION, and this is
		// the same shape the composite arm in analyzeImplication records one level
		// down: without an arm for it, the tier could be DECLARED and then no
		// construct over it could be AUTHORED.
		//
		// The injected predicate for `rankVisible` is
		// `owner || clusterOwner || <rank membership>`, and the rank arm has
		// NO AUTHOR SPELLING -- it is a symbolic node resolved per request
		// against the principal table, deliberately, because a resolved list
		// of user ids in a cached plan would be one caller's answer served to
		// the next. So "does this filter imply the injected term" is a
		// question with no static answer, and this file's doctrine is to
		// report undecidable rather than a confident wrong one.
		//
		// THE EXEMPTION IS NOT A HOLE, because it is replaced by a stricter
		// positive requirement: the construct must still carry a top-level
		// CALLER-SCOPE conjunct. What the gate stops being able to check is
		// whether injection changes the result set -- which for these tiers
		// it certainly does, that being the entire feature. What it keeps
		// checking is that the read is scoped to the caller at all, which is
		// the property that actually protects rows.
		if r.rankTier && r.verdict == verdictUndecidable {
			if !r.callerScoped {
				t.Errorf("%s over %s declares a rank tier and its filter carries no top-level "+
					"caller-scope conjunct.\n"+
					"A rank tier's injected term cannot be decided by "+
					"inspection, so this gate checks the property it still can: the read must be "+
					"scoped to the caller. Add the tier's own composite term as a conjunct.",
					r.construct, r.concept)
			}
			continue
		}
		t.Errorf("%s over %s (tier %s) is %s under enforcement: %s\n"+
			"Enforcement ANDs %q into every read of this concept, so this construct's result "+
			"set CHANGES for its callers.\n"+
			"Adjudicate the entry -- add the conjunct if the read should be scoped, or make the "+
			"broader read deliberate (a different tier on the concept, or a construct that does "+
			"not bind it). Do NOT widen this gate: it is the only thing standing between a new "+
			"query and a silent result-set change.",
			r.construct, r.concept, r.tier, r.verdict, r.reason, r.predicate)
	}

	// A STALE ADJUDICATION IS WORSE THAN A MISSING ONE: it reports that a
	// broader read was considered and accepted, for a construct that is now
	// scoped, renamed or deleted -- so the next reader trusts a line that
	// measures nothing.
	for construct, reason := range tierDecidesTheRead {
		if !adjudicated[construct] {
			t.Errorf("tierDecidesTheRead names %q (%s), but the gate did not flag it.\n"+
				"Either the construct now carries a caller-scope conjunct -- in which case remove "+
				"the entry -- or it does not exist under that name.", construct, reason)
		}
	}
}

// A query over a declared concept with the ownership conjunct removed
// narrows under enforcement, and the gate above catches it.
//
// Both halves matter. Without the first, enforcement could be a no-op
// and the gate would still be green. Without the second, the gate could
// be blind and enforcement would change result sets with nothing
// watching.
func TestGateCatchesAStrippedOwnershipConjunct(t *testing.T) {
	withDeclaredTierConcepts(t)
	registry := loadedTreeRegistry(t)
	decl := declFor(t, declaredOwnedConcept)

	// Pick a REAL construct over the declared concept and take the
	// ownership conjunct back out of a copy of its filter. The first
	// candidate whose remainder is renderable back to source wins --
	// re-parsing the remainder is what keeps this test honest, since a
	// hand-assembled AST could carry a shape the parser would never
	// produce.
	var (
		victim   *Function
		stripped ExpressionNode
	)
	candidates := registry.List()
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Name < candidates[j].Name })
	for _, fn := range candidates {
		if fn == nil || fn.FunctionKind != "query" || fn.BoundConcept != declaredOwnedConcept {
			continue
		}
		if verdict, _ := analyzeImplication(fn.Expr, decl); verdict != verdictImplied {
			continue
		}
		remainder := stripOwnerConjunct(unwrapToFilter(fn.Expr), decl.Owner)
		if remainder == nil || !renderableFilter(remainder) {
			continue
		}
		victim, stripped = fn, remainder
		break
	}
	if victim == nil {
		t.Fatalf("no construct over %s carries a strippable ownership conjunct with a renderable "+
			"remainder", declaredOwnedConcept)
	}

	// HALF ONE: the gate catches it.
	verdict, reason := analyzeImplication(stripped, decl)
	if verdict == verdictImplied {
		t.Fatalf("%s still reads as already-implied after its ownership conjunct was removed "+
			"(%s) -- the land-time gate would not catch the very change it exists to catch",
			victim.Name, canonicalExpression(stripped))
	}
	t.Logf("stripped %s: %s (%s)", victim.Name, verdict, reason)

	// HALF TWO: enforcement puts it back, so the read is narrowed again.
	e := probeEngine(t, declaredOwnedConcept, map[string]string{
		"probeStripped": strippedFilterSource(t, stripped),
	})
	plan, err := e.parseWithFunctions("probeStripped()", e.functions)
	if err != nil {
		t.Fatalf("parse the stripped construct: %v", err)
	}
	if !plan.RowAuthzInjected {
		t.Fatal("the stripped construct was not enforced")
	}
	if got, _ := analyzeImplication(plan.Root, decl); got != verdictImplied {
		t.Fatalf("the stripped construct's PLAN is still %q after enforcement: %s",
			got, canonicalExpression(plan.Root))
	}
}

// stripOwnerConjunct removes every top-level `<owner> == actor.userId`
// conjunct from an expression, which is what a newly-authored query
// that forgot the term looks like.
func stripOwnerConjunct(expr ExpressionNode, ownerField string) ExpressionNode {
	logical, ok := expr.(*LogicalExpression)
	if !ok {
		if isOwnerScopeLeaf(expr, ownerField) {
			return nil
		}
		return expr
	}
	if logical.Op != LogicalAnd {
		return expr
	}
	left := stripOwnerConjunct(logical.Left, ownerField)
	right := stripOwnerConjunct(logical.Right, ownerField)
	switch {
	case left == nil && right == nil:
		return nil
	case left == nil:
		return right
	case right == nil:
		return left
	default:
		return &LogicalExpression{Op: LogicalAnd, Left: left, Right: right}
	}
}

// strippedFilterSource renders a stripped filter back to source so the
// probe engine can re-parse it through the real pipeline rather than
// having a hand-assembled AST smuggled past the parser.
func strippedFilterSource(t *testing.T, expr ExpressionNode) string {
	t.Helper()
	switch node := expr.(type) {
	case *ComparisonExpression:
		return comparisonSource(t, node)
	case *LogicalExpression:
		op := " && "
		if node.Op == LogicalOr {
			op = " || "
		}
		return "(" + strippedFilterSource(t, node.Left) + op + strippedFilterSource(t, node.Right) + ")"
	default:
		t.Fatalf("cannot render %T back to source; pick a simpler victim construct", expr)
		return ""
	}
}

func comparisonSource(t *testing.T, cmp *ComparisonExpression) string {
	t.Helper()
	field := cmp.Field.Raw
	if field == "" {
		field = strings.Join(cmp.Field.Parts, ".")
	}
	switch v := cmp.Value.(type) {
	case string:
		return fmt.Sprintf("%s%s%q", field, cmp.Operator, v)
	case bool:
		return fmt.Sprintf("%s%s%t", field, cmp.Operator, v)
	default:
		t.Fatalf("cannot render comparison value %T back to source", v)
		return ""
	}
}

// renderableFilter reports whether an expression is made only of the
// shapes strippedFilterSource can put back into source: AND/OR chains
// over comparisons against string or bool literals. Anything else (an
// arg reference, a `when(...)` guard, a spec reference) means picking a
// different victim rather than smuggling a hand-built AST past the
// parser.
func renderableFilter(expr ExpressionNode) bool {
	switch node := expr.(type) {
	case *ComparisonExpression:
		switch node.Value.(type) {
		case string, bool:
			return true
		default:
			return false
		}
	case *LogicalExpression:
		return renderableFilter(node.Left) && renderableFilter(node.Right)
	default:
		return false
	}
}

// The gate must be resolvable from the declared binding, not from
// filter text -- otherwise it goes quiet on exactly the spellings a
// filter-text gate misses.
func TestLandGateResolvesConceptsFromTheDeclaredBinding(t *testing.T) {
	registry := loadedTreeRegistry(t)
	measured, _, _ := measureDeclaredReads(registry)

	byFilterText := 0
	for _, r := range measured {
		fn, err := registry.Get(r.construct)
		if err != nil || fn == nil {
			continue
		}
		if extractConceptFromExpression(fn.Expr) == r.concept {
			byFilterText++
		}
	}
	if len(measured) == 0 {
		t.Fatal("nothing measured")
	}
	t.Logf("%d of %d measured constructs would ALSO have been found by filter text; the "+
		"remainder are found only because the gate reads the declared binding",
		byFilterText, len(measured))

	// The declaration is the source of truth: every measured construct
	// must have a bound concept that declares a tier, whatever its
	// filter says.
	for _, r := range measured {
		fn, err := registry.Get(r.construct)
		if err != nil || fn == nil {
			t.Fatalf("construct %s vanished from the registry", r.construct)
		}
		if strings.TrimSpace(fn.BoundConcept) != r.concept {
			t.Fatalf("%s was measured against %s but declares %s",
				r.construct, r.concept, fn.BoundConcept)
		}
	}
}

// The tier the gate reports is the tier the concept declares -- no
// hypothesising, no inference. Guards against a future edit teaching
// the gate to guess a tier for an undeclared concept, which would make
// its verdicts unactionable.
func TestLandGateReportsOnlyDeclaredTiers(t *testing.T) {
	registry := loadedTreeRegistry(t)
	measured, _, _ := measureDeclaredReads(registry)
	for _, r := range measured {
		c, err := memoryNodes.Get(r.concept)
		if err != nil || c == nil || c.RowAuthz == nil {
			t.Fatalf("%s was measured against %s, which declares nothing", r.construct, r.concept)
		}
		if string(c.RowAuthz.Tier) != r.tier {
			t.Fatalf("%s: measured tier %q, declared tier %q", r.construct, r.tier, c.RowAuthz.Tier)
		}
		if c.RowAuthz.Tier == langparser.RowAuthzPublic && r.predicate != "" {
			t.Fatalf("%s declares public but the gate reports the predicate %q", r.concept, r.predicate)
		}
	}
}

// filterIsCallerScoped reports whether a filter carries a TOP-LEVEL conjunct
// that scopes the read to the caller.
//
// It is deliberately weaker than analyzeImplication's implication check and answers
// a different question: not "does injecting change the result set" but "is
// this read scoped to whoever is asking at all". That is the property a rank
// tier still lets this gate verify, and it is the one that protects rows.
//
// A conjunct qualifies when it is an owner-scope leaf, a cluster-owner leaf, a
// recognised actor gate, or a DISJUNCTION whose every arm is one of those --
// which is the shape the composite tier's own predicate takes, and therefore
// the shape every construct over such a concept is already written in.
func filterIsCallerScoped(expr ExpressionNode, decl *langparser.RowAuthzDecl) bool {
	conjuncts, ok := topLevelConjunctsOf(unwrapToFilter(expr))
	if !ok {
		return false
	}
	for _, c := range conjuncts {
		if callerScopeNode(c, decl) {
			return true
		}
	}
	return false
}

func callerScopeNode(node ExpressionNode, decl *langparser.RowAuthzDecl) bool {
	switch n := node.(type) {
	case *LogicalExpression:
		if n.Op != LogicalOr {
			// A conjunction inside a conjunct: either half scoping the read
			// scopes it, the same way a top-level conjunct does.
			return callerScopeNode(n.Left, decl) || callerScopeNode(n.Right, decl)
		}
		// A DISJUNCTION scopes the read only when EVERY arm does -- one
		// unscoped arm returns rows the others would have excluded, which is
		// a fail-open.
		return callerScopeNode(n.Left, decl) && callerScopeNode(n.Right, decl)
	case *SpecReferenceExpression:
		// An actor gate, recognised by the SAME regex dslgate uses, so this
		// gate and the composition rule cannot disagree about what counts as
		// one. A gate neither knows is not a gate to either.
		return dslgate.AdminGateRe.MatchString(" " + n.Name + " ")
	default:
		return isOwnerScopeLeaf(node, decl.Owner) || isClusterOwnerLeaf(node)
	}
}
