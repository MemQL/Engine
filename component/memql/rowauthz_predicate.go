package memql

// The predicate a concept's row-authorization tier injects into its reads,
// and the helpers that recognise the parts of that predicate in a filter.

import (
	"strconv"
	"strings"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// rowAuthzClusterOwnerTerm is the admin gate, spelled once. The standalone
// `clusterOwner` tier renders it alone and the composite tier ORs it onto the
// owner comparison; two spellings of one gate is how a renderer and a matcher
// come to disagree about the thing they both describe.
const rowAuthzClusterOwnerTerm = "actor.isClusterOwner==true"

// InjectedPredicate renders the term a tier ANDs into every access of the
// concept, in the spelling an author would have written by hand.
//
// rowAuthzPredicateExpr parses this output and injects the result, so a wrong
// spelling here is a wrong authorization outcome rather than a wrong log line.
// That is why the self-owned arm below takes care over `row.id` versus a bare
// `id`.
func InjectedPredicate(decl *langparser.RowAuthzDecl) string {
	if decl == nil {
		return ""
	}
	switch decl.Tier {
	case langparser.RowAuthzOwned:
		// The SELF-OWNED form names the row's own identity, not a payload
		// field, so it renders `row.id` rather than a bare `id`.
		// A filter spells payload properties bare and row intrinsics under the
		// `row.` namespace; authored filters may not use a bare intrinsic.
		// Concatenating the owner blindly would emit `id==actor.userId`, which
		// reads as a payload property named `id` and compiles to an entirely
		// different SQL path -- a silently wrong predicate, which is the one
		// outcome this renderer must never produce.
		ownerTerm := decl.Owner + "==actor.userId"
		if decl.Owner == langparser.RowAuthzSelfOwnedField {
			ownerTerm = "row.id==actor.userId"
		}
		if decl.ClusterOwnerBypass {
			// The COMPOSITE tier: "the owner, OR a cluster
			// owner". Both arms are parenthesised rather than relying on
			// `&&` binding tighter than `||`, because this string is ANDed
			// into a plan root -- `a || b` ANDed with an author's filter
			// must narrow to `(filter) && (a || b)`, and an unparenthesised
			// rendering is one precedence surprise away from
			// `(filter && a) || b`, which is WIDER than the filter alone.
			return "(" + ownerTerm + ")||(" + rowAuthzClusterOwnerTerm + ")"
		}
		return ownerTerm
	case langparser.RowAuthzClusterOwner:
		return rowAuthzClusterOwnerTerm
	case langparser.RowAuthzPublic:
		return "" // public injects nothing, explicitly
	case langparser.RowAuthzGatedQueries:
		return "" // nobody satisfies it, and no author writes that (rowAuthzPredicateExpr)
	case langparser.RowAuthzGranted:
		return decl.Spec
	default:
		return ""
	}
}

// isRowIdName reports whether a field reference names the row id intrinsic --
// `row.id`, or the bare `id` spelling, which authored filters may not use but
// the runtime resolves to the id column.
//
// Deliberately narrower than isRowIntrinsicName: `id` only, never another
// intrinsic.
func isRowIdName(f FieldReference) bool {
	if len(f.Parts) == 2 &&
		strings.EqualFold(strings.TrimSpace(f.Parts[0]), "row") &&
		strings.EqualFold(strings.TrimSpace(f.Parts[1]), "id") {
		return true
	}
	if len(f.Parts) == 1 {
		return strings.EqualFold(strings.TrimSpace(f.Parts[0]), "id")
	}
	return len(f.Parts) == 0 && strings.EqualFold(strings.TrimSpace(f.Raw), "id")
}

// isClusterOwnerLeaf reports whether a conjunct is the cluster-owner gate,
// written either as `actor.isClusterOwner` or `actor.isClusterOwner==true`.
//
// An edition-2026 filter lowers the gate -- a comparison that reads no row
// field -- to a plan constant carrying its expression (Lower's planConstPred),
// which argument expansion evaluates per call; the internal query form, which
// parses the injected predicate, reads it as a comparison on the actor path.
// Both are the gate, and a matcher that knew only one would report every read
// written in the other spelling undecidable.
func isClusterOwnerLeaf(node ExpressionNode) bool {
	if pc, ok := node.(*PlanConstExpression); ok {
		return pc != nil && isClusterOwnerGateAST(pc.Expr)
	}
	cmp, ok := node.(*ComparisonExpression)
	if !ok {
		return false
	}
	if len(cmp.Field.Parts) < 2 ||
		!strings.EqualFold(strings.TrimSpace(cmp.Field.Parts[0]), "actor") ||
		!strings.EqualFold(strings.TrimSpace(cmp.Field.Parts[len(cmp.Field.Parts)-1]), "isClusterOwner") {
		return false
	}
	switch cmp.Operator {
	case OpEq:
		return isTrueLiteral(cmp.Value)
	case OpNe:
		// `actor.isClusterOwner != false` is the same gate spelled
		// inside out, and accepted as one: detectors must not disagree
		// about what a cluster-owner gate looks like.
		return isFalseLiteral(cmp.Value)
	default:
		return false
	}
}

// isClusterOwnerGateAST reads the edition-2026 spelling of the cluster-owner
// gate: `actor.isClusterOwner` alone, compared `== true` from either side, or
// `!= false` -- the same forms the comparison arm above accepts.
func isClusterOwnerGateAST(n ast.ExpressionNode) bool {
	switch e := ast.Unparen(n).(type) {
	case *ast.MemberExpr:
		return isActorClusterOwnerMember(e)
	case *ast.BinaryExpr:
		if e == nil {
			return false
		}
		other := e.Right
		if !isActorClusterOwnerMember(e.Left) {
			if !isActorClusterOwnerMember(e.Right) {
				return false
			}
			other = e.Left
		}
		lit, ok := ast.Unparen(other).(*ast.LiteralExpr)
		if !ok || lit == nil {
			return false
		}
		b, isBool := lit.Value.(bool)
		switch e.Op {
		case "==":
			return isBool && b
		case "!=":
			return isBool && !b
		}
	}
	return false
}

// isActorClusterOwnerMember reports whether n is the member
// `actor.isClusterOwner`.
func isActorClusterOwnerMember(n ast.ExpressionNode) bool {
	m, ok := ast.Unparen(n).(*ast.MemberExpr)
	if !ok || m == nil || m.Field != "isClusterOwner" {
		return false
	}
	root, ok := ast.Unparen(m.Object).(*ast.IdentExpr)
	return ok && root != nil && root.Name == "actor"
}

func isFalseLiteral(v any) bool {
	switch t := v.(type) {
	case bool:
		return !t
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(t))
		return err == nil && !parsed
	default:
		return false
	}
}

func isTrueLiteral(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(t))
		return err == nil && parsed
	default:
		return false
	}
}

// rowAuthzDeclFor looks up a concept's declared tier, or nil when the
// concept is unknown or undeclared: an undeclared concept has no
// predicate to compute.
func rowAuthzDeclFor(conceptName string) *langparser.RowAuthzDecl {
	name := strings.TrimSpace(conceptName)
	if name == "" {
		return nil
	}
	c, err := memorynodes.Get(name)
	if err != nil || c == nil {
		return nil
	}
	return c.RowAuthz
}
