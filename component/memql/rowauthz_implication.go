package memql

// The implication analyzer: given an author's filter and a declared tier, does
// the filter already guarantee the tier's predicate? It is pure -- expression and
// tier in, verdict out -- and answers `undecidable` where implication cannot be
// decided by inspection, rather than guessing in either direction.
//
// The load asks it about a query whose gate opens nothing
// (gatedElsewhereProblems) and about one whose gate opens rows of accounts
// (shownAcrossAccounts), and the row-authorization tests measure enforcement
// with it.

import (
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// implicationVerdict is what the analyzer concludes about one access.
type implicationVerdict string

const (
	// verdictImplied -- the author's filter already guarantees the
	// injected predicate, so enforcement would not change this result
	// set. Also the verdict for the `public` tier, which injects
	// nothing.
	verdictImplied implicationVerdict = "already-implied"
	// verdictWouldNarrow -- the injected predicate is not implied, so
	// enforcement removes rows the author's filter alone would return.
	verdictWouldNarrow implicationVerdict = "would-narrow"
	// verdictUndecidable -- implication cannot be decided statically.
	// Counted separately and never folded into either of the others:
	// these are the accesses enforcement would change blindly.
	verdictUndecidable implicationVerdict = "undecidable"
)

// theFloorAdmitsEveryCaller reports whether the concept shows all its rows to
// everybody who may call the query: the rank the query asks for is no lower than
// the one its tier admits to every row (rankFloor), so the injected term takes
// nothing from anybody.
//
// FROM AN ADMINISTRATOR'S RANK UP. Below it a query takes the call of a role that
// belongs to one organization (refuseBelowRequiredRank), and no floor admits such
// a role (readFloorAdmits), so its holder would be shown nothing.
//
// ABOUT CLIENTS. The server's own call passes the rank whoever it acts for, and
// it is shown what the tier shows that one. Which identity such work reads with
// is held by the tests of the work, by its effect.
func theFloorAdmitsEveryCaller(fn *Function, decl *langparser.RowAuthzDecl) bool {
	asks, floor := strings.TrimSpace(fn.RequiresRank), strings.TrimSpace(decl.RankFloor)
	rank := auth.RankByRole(auth.Role(asks))
	return asks != "" && floor != "" && rank >= auth.RankByRole(auth.RoleAdmin) && rank >= auth.RankByRole(auth.Role(floor))
}

// analyzeImplication decides what enforcing decl would do to an access whose
// author-written filter is expr.
//
// expr must be the expression BEFORE resolveActorReferences runs. That
// function substitutes `actor.userId` with the caller's concrete id, so
// analysing the resolved form would see `ownerUserId=="u_123"` where the
// author wrote `ownerUserId==actor.userId` and report `would-narrow` for
// every construct that already carries the term -- inverting the whole
// measurement.
//
// A nil expr means the access has no filter at all (graph expansion,
// an unfiltered read), which cannot imply a narrowing predicate.
func analyzeImplication(expr ExpressionNode, decl *langparser.RowAuthzDecl) (implicationVerdict, string) {
	if decl == nil {
		return verdictImplied, ""
	}
	// A loaded query's Expr is the whole read pipeline --
	// shape(paginate(sort(<filter>))) -- not the filter. Analysing the
	// wrapper would find no conjuncts and report would-narrow for
	// everything, including constructs that hand-write the term.
	expr = unwrapToFilter(expr)

	switch decl.Tier {
	case langparser.RowAuthzPublic:
		// Declared globally readable: no predicate, so nothing can
		// change. This is the one tier where already-implied is a
		// statement about the tier rather than about the filter.
		return verdictImplied, ""

	case langparser.RowAuthzGatedQueries:
		// Nobody is answered for who they are, so no filter implies the tier.
		// A query that states who may call it is not measured against it
		// (measureDeclaredReads).
		return verdictWouldNarrow, "the tier answers nobody, and the query does not state who may call it"

	case langparser.RowAuthzGranted:
		// The predicate is a relationship spec whose implication by an
		// arbitrary filter is not decidable by inspection -- it needs
		// join semantics this analyzer does not have. The one case
		// that IS decidable is the filter naming the same spec as a
		// top-level conjunct.
		conjuncts, ok := topLevelConjunctsOf(expr)
		if !ok {
			return verdictUndecidable, "filter is a top-level disjunction, so no term is guaranteed"
		}
		for _, c := range conjuncts {
			if ref, isSpec := c.(*SpecReferenceExpression); isSpec && ref.Name == decl.Spec {
				return verdictImplied, ""
			}
		}
		return verdictUndecidable, fmt.Sprintf(
			"granted tier: implication of spec %q by this filter needs relationship semantics that do not exist yet", decl.Spec)

	case langparser.RowAuthzOwned, langparser.RowAuthzClusterOwner:
		// Both are decidable: the predicate is a single leaf, and a
		// filter implies it exactly when that leaf is a TOP-LEVEL
		// CONJUNCT. A term under a top-level `||` guarantees nothing --
		// the other arm still returns rows the term would exclude
		conjuncts, ok := topLevelConjunctsOf(expr)
		if !ok {
			// A top-level disjunction. `(owner && a) || (owner && b)`
			// DOES imply the predicate even though no single top-level
			// conjunct exists, so reporting would-narrow here would be a
			// confident wrong answer -- and an overstated verdict misleads
			// as badly as an understated one. Every disjunct implying it
			// is implied; anything else is undecidable, not narrowed.
			if allDisjunctsImply(expr, decl) {
				return verdictImplied, ""
			}
			return verdictUndecidable, "filter is a top-level disjunction and not every arm guarantees the tier's term"
		}
		for _, c := range conjuncts {
			switch {
			case decl.Tier == langparser.RowAuthzOwned && isOwnerScopeLeaf(c, decl.Owner):
				return verdictImplied, ""
			case decl.Tier == langparser.RowAuthzOwned && decl.ClusterOwnerBypass && isClusterOwnerLeaf(c):
				// THE COMPOSITE ARM. The injected predicate is a DISJUNCTION,
				// `owner || admin`, so a conjunctive filter implies it when
				// any top-level conjunct implies EITHER arm -- `A` implies
				// `A || B` and so does `B`. Ordinary propositional logic,
				// but it has to be written down, because the two tiers
				// above are each a single leaf and the loop was shaped
				// around that.
				//
				// Without this arm the composite could be DECLARED and then
				// no operator roll-up over it could be AUTHORED: the
				// land-time gate hard-fails anything not already-implied,
				// and a roll-up cannot carry the owner conjunct -- ANDing it
				// would narrow the cluster owner to their OWN rows, which is
				// the confidently-wrong answer this tier exists to prevent.
				// The tier would have parsed, injected and admitted
				// correctly while being unusable for its only job.
				//
				// Guarded on ClusterOwnerBypass, so a PLAIN owned tier still
				// refuses a cluster-owner conjunct. That tier has no
				// cluster-owner escape (rowauthz_enforce.go), and an
				// analyzer that credited one would report no narrowing where
				// the engine performs one.
				return verdictImplied, ""
			// THE COMPOSITE TIER'S OWN PREDICATE. The injected term is a
			// DISJUNCTION, so the arm above -- which matches a single
			// comparison leaf -- cannot see a filter that spells it out,
			// and without this arm the author who wrote exactly what
			// InjectedPredicate renders would be told their read changes.
			//
			// That is the defect the note on isOwnerScopeLeaf's self-owned
			// arm names, one tier over: a renderer and a matcher
			// disagreeing about the very predicate they both exist to
			// describe. Recognising the term is not widening the gate --
			// `A && (owner || admin)` implies `(owner || admin)` outright,
			// and the arm is gated on ClusterOwnerBypass so a PLAIN owned
			// tier still refuses the same shape, which for it really would
			// be fail-open.
			case decl.Tier == langparser.RowAuthzOwned && decl.ClusterOwnerBypass && isCompositeScopeConjunct(c, decl.Owner):
				return verdictImplied, ""
			case decl.Tier == langparser.RowAuthzClusterOwner && isClusterOwnerLeaf(c):
				return verdictImplied, ""
			}
		}
		// Before concluding would-narrow, check whether anything in the
		// filter is opaque to this analyzer. A spec reference that could
		// not be expanded might itself carry the term.
		if opaque := firstOpaqueConjunct(conjuncts); opaque != "" {
			return verdictUndecidable, fmt.Sprintf(
				"filter contains %s, which this analyzer cannot expand, so implication is not decidable", opaque)
		}
		if expr == nil {
			return verdictWouldNarrow, "access has no filter, so it reads every row of the concept"
		}
		return verdictWouldNarrow, fmt.Sprintf(
			"no top-level conjunct guarantees %q", InjectedPredicate(decl))

	default:
		return verdictUndecidable, fmt.Sprintf("unknown tier %q", decl.Tier)
	}
}

// allDisjunctsImply reports whether EVERY arm of a top-level
// disjunction guarantees the tier's predicate. When they all do, the
// disjunction as a whole does too, even though no single top-level
// conjunct carries it.
func allDisjunctsImply(expr ExpressionNode, decl *langparser.RowAuthzDecl) bool {
	logical, ok := expr.(*LogicalExpression)
	if !ok || logical.Op != LogicalOr {
		return false
	}
	for _, arm := range []ExpressionNode{logical.Left, logical.Right} {
		if inner, isOr := arm.(*LogicalExpression); isOr && inner.Op == LogicalOr {
			if !allDisjunctsImply(arm, decl) {
				return false
			}
			continue
		}
		verdict, _ := analyzeImplication(arm, decl)
		if verdict != verdictImplied {
			return false
		}
	}
	return true
}

// unwrapToFilter peels the read-pipeline wrappers off an expression to
// reach the filter underneath.
//
// A loaded query construct's `Expr` is the full pipeline the struct
// form compiles to -- `shape(paginate(sort(<filter>), 50), "xFull")` --
// and each of those wrappers is a single-target node. Peeling is sound
// for THIS analysis -- not because the wrappers cannot affect the
// result (paginate windows it and asOf pins it in time, both of which
// do), but because none of them can SUPPLY the tier's term. Peeling can
// therefore never manufacture an `already-implied`, which is the only
// direction that would matter. Not peeling means the analyzer never
// sees a filter at all.
func unwrapToFilter(expr ExpressionNode) ExpressionNode {
	for {
		switch n := expr.(type) {
		case *ShapeExpression:
			expr = n.Target
		case *PaginateExpression:
			expr = n.Target
		case *RefineExpression:
			// A refine only NARROWS the page the filter selected, in
			// process; which rows the query can reach is the filter's
			// answer, so the filter is what is classified.
			expr = n.Target
		case *SortExpression:
			expr = n.Target
		case *SelectExpression:
			expr = n.Target
		case *TimestampExpression:
			expr = n.Target
		case *DepthExpression:
			expr = n.Target
		case *CountExpression:
			// A `count` query's loaded Expr carries this wrapper, and the
			// runtime does not: applyDirectiveWrappers peels it onto
			// plan.Count BEFORE enforcement injects the tier's term into
			// plan.Root, so a count over a declared concept IS gated. Left
			// wrapped, the analyzer would report `undecidable` for a
			// construct enforcement handles perfectly well -- a gate failing
			// on its own blindness rather than on the filter. Peeling it
			// keeps the analyzer looking at the same expression the injector
			// does, which is the property this whole file depends on.
			expr = n.Target
		default:
			return expr
		}
	}
}

// topLevelConjunctsOf flattens an expression's top-level AND chain.
//
// The second return is false when the expression is a top-level
// disjunction: nothing in an OR is guaranteed, so there are no
// conjuncts to reason about rather than an empty list of them. A nil
// expression yields an empty conjunct set (there is no filter), which
// is a decidable state and not a disjunction.
func topLevelConjunctsOf(expr ExpressionNode) ([]ExpressionNode, bool) {
	if expr == nil {
		return nil, true
	}
	logical, isLogical := expr.(*LogicalExpression)
	if !isLogical {
		return []ExpressionNode{expr}, true
	}
	if logical.Op == LogicalOr {
		return nil, false
	}
	left, leftOK := topLevelConjunctsOf(logical.Left)
	if !leftOK {
		// A disjunction nested under an AND is fine -- it is simply one
		// conjunct that happens to be an OR, and it guarantees nothing
		// on its own. Keep it as an opaque conjunct rather than
		// discarding the whole chain.
		left = []ExpressionNode{logical.Left}
	}
	right, rightOK := topLevelConjunctsOf(logical.Right)
	if !rightOK {
		right = []ExpressionNode{logical.Right}
	}
	return append(left, right...), true
}

// isOwnerScopeLeaf reports whether a conjunct is `<field> == actor.userId`
// for the named field.
//
// The value side must be an unresolved *ActorReference; see analyzeImplication
// on why the analyzer runs before resolution.
func isOwnerScopeLeaf(node ExpressionNode, ownerField string) bool {
	cmp, ok := node.(*ComparisonExpression)
	if !ok || cmp.Operator != OpEq {
		return false
	}
	ref, isActor := cmp.Value.(*ActorReference)
	if !isActor || !strings.EqualFold(strings.TrimSpace(ref.Path), "userId") {
		return false
	}
	// SELF-OWNED: the predicate names the ROW'S OWN identity, so
	// the matching leaf is the `row.id` intrinsic, not a payload property.
	// Without this arm the renderer and the matcher disagree about the very
	// predicate they both exist to describe -- InjectedPredicate emits
	// `row.id==actor.userId`, topLevelPayloadField returns "" for
	// `["row","id"]`, and a filter spelling that predicate VERBATIM would be
	// reported would-narrow: an overstatement, which misleads exactly as
	// badly as an understatement.
	//
	// isRowIntrinsicName is deliberately NOT reused: it admits ANY `row.`
	// field, including `row.createdBy` -- the near-miss validateRowAuthz
	// refuses, because createdBy means "who WROTE the
	// row", not "whose row it is". A matcher looser than the validator would
	// credit a scope the tier can never have declared.
	// Compared with == and not EqualFold, to match validateRowAuthz exactly.
	// EqualFold here would take this arm for a tier that named a field called
	// "ID" -- which the comment below says a matcher must never do. Four sites
	// compare this literal; they agree or they drift.
	if strings.TrimSpace(ownerField) == langparser.RowAuthzSelfOwnedField {
		return isRowIdName(cmp.Field)
	}
	field := topLevelPayloadField(cmp.Field)
	if field == "" {
		return false
	}
	return strings.EqualFold(field, strings.TrimSpace(ownerField))
}

// isCompositeScopeConjunct reports whether a conjunct IS the composite tier's
// injected predicate: `<ownerField> == actor.userId || actor.isClusterOwner`.
//
// Order-independent, matching the declaration itself, which takes its two
// arguments in either order. Nothing else counts: an admin gate ORed with any
// term that is not the owner comparison is a fail-open shape
// (`ref==args.ref || actor.isClusterOwner==true` -- a false gate zeroes
// nothing there), and dslgate's CallerScopeLeaf draws the same line for the
// same reason.
//
// Only ever consulted for a declaration carrying ClusterOwnerBypass. For a
// PLAIN owned tier this shape does not imply the tier at all -- the admin arm
// returns rows the owner term excludes -- so admitting it there would be
// exactly the widening this file's gate exists to prevent.
func isCompositeScopeConjunct(node ExpressionNode, ownerField string) bool {
	logical, ok := node.(*LogicalExpression)
	if !ok || logical.Op != LogicalOr {
		return false
	}
	if isOwnerScopeLeaf(logical.Left, ownerField) && isClusterOwnerLeaf(logical.Right) {
		return true
	}
	return isClusterOwnerLeaf(logical.Left) && isOwnerScopeLeaf(logical.Right, ownerField)
}

// firstOpaqueConjunct names the first conjunct whose contribution this
// analyzer cannot determine, or "" when every conjunct is transparent.
//
// This is what keeps `would-narrow` honest. A spec reference could
// itself contain the tier's term, so concluding "not implied" without
// expanding it would report a change that enforcement might not make.
// The default arm is the load-bearing one, and it is an ALLOW-LIST by
// construction: anything this analyzer does not positively understand
// is opaque. A blocklist-shaped version would let an unrecognised
// wrapper fall through to a wrong verdict delivered with total
// confidence. Failing to `undecidable` on an unrecognised node turns
// that class of bug into a visible "I could not tell" instead of a
// silent overstatement.
func firstOpaqueConjunct(conjuncts []ExpressionNode) string {
	for _, c := range conjuncts {
		switch n := c.(type) {
		case *ComparisonExpression:
			// The only node whose contribution is fully determined by
			// inspection, and the only one the leaf matchers understand.
			continue
		case *SpecReferenceExpression:
			return fmt.Sprintf("spec %q", n.Name)
		case *RelationshipExpression:
			return "a relationship traversal"
		case *BuiltinFunctionExpression:
			return fmt.Sprintf("builtin %q", n.Name)
		case *LogicalExpression:
			if n.Op == LogicalOr {
				return "a disjunction"
			}
			return "a nested conjunction the flattener did not reach"
		// The edition-2026 nodes. None of them is a leaf the
		// matchers above can read -- a negation excludes rather than scopes,
		// a collection predicate tests an array, and a plan constant has no
		// value until a call evaluates it -- so they are opaque, and they
		// are named so the undecidable verdict says what it could not see.
		case *NotExpression:
			return "a negation"
		case *ArrayPredicateExpression:
			return fmt.Sprintf("the collection predicate %s", canonicalExpression(n))
		case *PlanConstExpression:
			// The cluster-owner gate lowers to one, and it is as transparent
			// as a comparison: its value is the caller's flag, not something
			// expansion could make scope the read.
			if isClusterOwnerGateAST(n.Expr) {
				continue
			}
			return "an unevaluated plan constant"
		default:
			return fmt.Sprintf("a %T the analyzer does not understand", c)
		}
	}
	return ""
}

// topLevelPayloadField returns the TOP-LEVEL payload property a field
// reference names, or "" when the reference is a nested path.
//
// The nested case is why this is not simply "the last Part". A tier's
// predicate compares the concept's own top-level column, so
// `input.ownerUserId == actor.userId` does NOT imply
// `ownerUserId == actor.userId` -- it constrains a key inside a nested
// object that happens to share the name. Taking the last Part would
// accept it and report `already-implied`, an under-report: the dangerous
// direction for an oracle the land-time gate trusts. Filters do read
// nested paths such as `input.<field>`.
//
// `payload.` is accepted as an explicit prefix for the top-level
// payload object, which is the one dotted spelling that does name a
// top-level property.
func topLevelPayloadField(f FieldReference) string {
	switch len(f.Parts) {
	case 0:
		return strings.TrimSpace(f.Raw)
	case 1:
		return strings.TrimSpace(f.Parts[0])
	case 2:
		if strings.EqualFold(strings.TrimSpace(f.Parts[0]), "payload") {
			return strings.TrimSpace(f.Parts[1])
		}
		return ""
	default:
		return ""
	}
}
