package memql

// THE READ FLOOR of the cluster-owner tier and the owner tier (reads only).
//
// ===========================================================================
// WHAT IT IS FOR
// ===========================================================================
// A concept whose rows have no owner field at all -- there is nobody whose row
// this is -- fits only the `clusterOwner` tier, and declaring it says two
// things at once: only the deployment WRITES these rows, and only the cluster
// owner READS them. A read floor keeps the first and widens the second to
// every role that clears the floor.
//
// ===========================================================================
// IT RELAXES THE READ AND LEAVES THE WRITE EXACTLY WHERE IT IS
// ===========================================================================
// That asymmetry is the whole argument, and it is why this is an argument of
// the CLUSTER-OWNER tier rather than of `public`. On the public tier a floor
// would have to carry the write question too, because public guards no write
// at all -- so relaxing the read would relax the write in the same stroke.
// Here the tier keeps `actor.isClusterOwner==true` as its write rule,
// untouched, and only the read widens.
//
// ===========================================================================
// OR-ED, NOT SUBSTITUTED
// ===========================================================================
// The same rule orRankScope follows: the tier's own term stays, so a cluster
// owner whose rank cannot be resolved keeps reading their own administrative
// rows. Replacing the term would make an owner's access depend on a second
// lookup succeeding.
//
// ===========================================================================
// THE CACHE IS SAFE BY CONSTRUCTION HERE, AND IT IS WORTH SAYING WHY
// ===========================================================================
// A declared tier injects a predicate, which sets `plan.RowAuthzInjected`, and
// planCacheSignature folds the resolved actor into the key on that flag alone,
// rather than relying on the injected node landing somewhere
// planReferencesActor happens to walk. So an admin's result and an ordinary
// user's cannot share an entry.
// That is NOT true of the public tier, which injects nothing; a read floor
// there would need its own plan-level refusal ahead of the cache lookup.

// ===========================================================================
// AND THE OWNED TIER'S
// ===========================================================================
// A row of an owned, cluster-owner-bypassed, account-tied concept that is tied
// to no account is one the account arm never reaches. Same floor, same rule
// (readFloorAdmits), same asymmetry: the owned arm of rowAuthzAdmitsMode
// consults it for reads only. The cache note above holds unchanged, since an
// owned tier injects a predicate too.

import (
	"context"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// ReadFloorExpression is the injected placeholder for a cluster-owner or owner tier's
// read floor.
//
// SYMBOLIC on purpose, exactly as RankScopeExpression is. The floor is a
// property of the ACTOR rather than of the row, so it lowers to a constant --
// and a resolved constant baked into a cached plan is one caller's answer
// serving every other. The node names the RULE; the rank is resolved at
// execution, per request.
type ReadFloorExpression struct {
	// Floor is the role slug the concept declared.
	Floor string
}

func (*ReadFloorExpression) isExpressionNode() {}

// readFloorDeclared reports whether decl carries a read floor on a tier that
// takes one: the cluster-owner tier or the owned tier.
func readFloorDeclared(decl *langparser.RowAuthzDecl) bool {
	return decl != nil && strings.TrimSpace(decl.RankFloor) != "" &&
		(decl.Tier == langparser.RowAuthzClusterOwner || decl.Tier == langparser.RowAuthzOwned)
}

// orReadFloor ORs the read floor onto a rendered tier predicate.
func orReadFloor(base ExpressionNode, decl *langparser.RowAuthzDecl) ExpressionNode {
	if !readFloorDeclared(decl) {
		return base
	}
	node := &ReadFloorExpression{Floor: strings.TrimSpace(decl.RankFloor)}
	if base == nil {
		return node
	}
	return &LogicalExpression{Op: LogicalOr, Left: base, Right: node}
}

// lowerReadFloor resolves one read-floor node against this request's actor.
//
// It answers a CONSTANT, which is correct here and would not be for the rank
// modifiers: those compare a row's owner, so they lower to an `in` list the SQL
// compiler pushes down. A floor compares nothing on the row, so there is
// nothing to push -- every row either passes or none does, and folding to a
// constant says exactly that without inventing a column to compare against.
func (e *MemQLEngine) lowerReadFloor(ctx context.Context, n *ReadFloorExpression) ExpressionNode {
	return &constantBoolExpression{value: e.readFloorAdmits(ctx, n.Floor)}
}

// readFloorAdmits is THE rule, shared by the lowering and the row gate so the
// pushed-down half and the per-row half cannot disagree about one row.
//
// FAILS CLOSED on an unresolvable slug, via rankFloorAdmits -- the natural
// spelling (`actorRank >= rankOf(slug)`) reads correctly and fails OPEN, since
// rankOf answers 0 for a slug it does not know and every rank clears 0. The
// load-time check (validateRowAuthzUnownedSlugs) is what stops such a
// declaration reaching a booted engine; this is the runtime backstop, and the
// two are deliberately not one.
func (e *MemQLEngine) readFloorAdmits(ctx context.Context, floor string) bool {
	floor = strings.TrimSpace(floor)
	if floor == "" {
		return false
	}
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil {
		return rankFloorAdmits(e.rankLadder(ctx), floor, 0)
	}
	if auth.RoleAccountScope(ac.Role) != "" {
		return false
	}
	ladder := e.rankLadder(ctx).askedBy(ac)
	return rankFloorAdmits(ladder, floor, ladder.callerRank(ac))
}

// readFloorAdmitsRow is the ROW-GATE half: the answer for one row already in
// hand -- every row of a read on its way out, graph expansion, a builtin's
// results, and the subscription fan-out.
//
// THE SUBSCRIPTION HALF IS NOT INCIDENTAL. Row admission gates a subscribed
// stream through this same function, so without it a screen subscribed to
// these rows would be correct on load and frozen after.
//
// IT READS THE ENGINE OFF THE RANK MEMO AND NEVER RESOLVES THE SCOPE. The row
// gate is a package function with no engine of its own; the memo already
// carries one, "so a consumer that has no engine of its own ... can still reach
// the SAME resolution". Taking the engine without touching `once` is the point:
// resolving the scope scans the principal table, and a floor compares the
// caller's own rank against a slug -- it has no use for who else exists.
//
// A context no entry point stamped therefore DENIES. That is the correct
// direction for a term that is OR-ed onto a gate: declining leaves exactly the
// tier's own term, as if no floor were declared.
func readFloorAdmitsRow(ctx context.Context, decl *langparser.RowAuthzDecl) bool {
	if !readFloorDeclared(decl) {
		return false
	}
	memo, _ := ctx.Value(rankScopeMemoKey{}).(*rankScopeMemo)
	if memo == nil || memo.engine == nil {
		return false
	}
	return memo.engine.readFloorAdmits(ctx, decl.RankFloor)
}
