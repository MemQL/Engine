package memql

import (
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
