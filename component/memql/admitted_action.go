package memql

import (
	"context"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The mark of an action, where places decide. A construct that states a right
// (@requiresCapability) and lets its caller through runs with the mark of that right
// (auth.ContextWithAdmittedAction): while it runs, whoever called it writes data, in the
// app whose permission opens the right.

// insideAction is ctx for a construct that asked for this right and let its caller
// through, and what ends the action again. The caller of the gate defers it, so that nothing
// that outlives the call writes with it.
//
// A gate replaces the mark that was there, and one that lends nothing, as a right to read,
// leaves none. A construct that states no right leaves the mark as it is, and so does a call
// of the server's own, which was not asked. What stands beside the construct in a text, or
// takes it as an argument, is outside.
func insideAction(ctx context.Context, right CapabilityRequirement) (context.Context, func()) {
	ac, _ := auth.AccessFromContext(ctx)
	if !auth.PlacesDecide() || ac == nil || !right.declared() || auth.OriginFromContext(ctx).IsInternal() {
		return ctx, func() {}
	}
	marked := auth.ContextWithAdmittedAction(ctx, ac.UserId, right.Verb, right.Resource)
	return marked, func() { auth.EndAdmittedAction(marked) }
}

// outsideActions is ctx for a plan whose gates let the caller through. A plan that asked
// for a right runs in no action, as a gated query lends nothing: a gated builtin in it sets
// the mark of its own right when it runs (insideAction). A plan that asked for none keeps the
// mark, and so does a call of the server's own.
func outsideActions(ctx context.Context, plan *QueryPlan) context.Context {
	if !auth.PlacesDecide() || len(plan.RequiredCapabilities) == 0 || auth.OriginFromContext(ctx).IsInternal() {
		return ctx
	}
	return auth.ContextWithAdmittedAction(ctx, "", "", "")
}

// goesByPlace reports whether a place decides about whoever this context acts for. Like the
// questions below it asks for the setting first: a subject reads the memberships of whoever
// goes by none.
func goesByPlace(ctx context.Context) bool {
	if !auth.PlacesDecide() {
		return false
	}
	subject, ok := auth.SubjectFromContext(ctx)
	return ok && subject.GoesByPlace()
}

// writesInApp reports whether whoever this context acts for may write the rows of an app
// ("app:letters"). In an action they write those of the action's app, and those of an app
// in whose name one of its permissions opens a right. The Owner and what the server
// does in a person's name need no action, and nobody else writes without one.
func writesInApp(ctx context.Context, resource string) bool {
	if !auth.PlacesDecide() {
		_, somebody := auth.AccessFromContext(ctx)
		return somebody
	}
	subject, ok := auth.SubjectFromContext(ctx)
	if !ok {
		return false
	}
	if !subject.GoesByPlace() || auth.WritesOutsideActions(ctx, subject) {
		return true
	}
	app, ok := auth.AdmittedAction(ctx, subject.UserId)
	return ok && resource != "" && (resource == "app:"+app || auth.OpensInAppOf(app, resource))
}

// changesOthersRows reports whether whoever this context acts for may change a row that is
// not their own, as far as their right to write goes. Where a place decides that takes
// an action, and otherwise the rule of the row is all there is.
func changesOthersRows(ctx context.Context) bool {
	if !auth.PlacesDecide() {
		return true
	}
	subject, ok := auth.SubjectFromContext(ctx)
	return !ok || !subject.GoesByPlace() || auth.CapableFor(ctx, subject, auth.VerbUpdate, auth.ResourceData)
}

// WriteAdmitted reports whether a call that writes is let in, before it is known whether
// it may do what it is about to. It is asked of a client's text, on the context that
// the text runs with.
//
// Whoever may create data is let in with everything. Where a place decides that is the
// Owner. Anybody else is let in with one call of a construct that asks its own question: it
// states a right or a rank, or it is a mutation over a kind whose rows are somebody's own
// and no app's, where the rule of the row decides. A literal, a mutation that states
// nothing over any other kind and a text that cannot be read are not admitted. Of a text
// that only reads this says nothing (DataVerbFor).
func (e *MemQLEngine) WriteAdmitted(ctx context.Context, query string) bool {
	if e.GlobalDataCapable(ctx, auth.VerbCreate) {
		return true
	}
	if e == nil || !goesByPlace(ctx) {
		return false
	}
	plan, err := e.parseWithFunctionsAmbient(query, e.functions, auth.OriginFromContext(ctx), buildAmbientEnvelope(ctx, e))
	if err != nil || plan == nil || len(plan.Mutations) > 0 {
		return false
	}
	var fn *Function
	switch {
	case plan.MutationCall != nil:
		fn, _ = e.functions.Lookup(plan.MutationCall.Name)
	case plan.LogicCall != nil:
		fn, _ = e.functions.Lookup(plan.LogicCall.Name)
	default:
		call, ok := plan.Root.(*BuiltinFunctionExpression)
		if !ok || call == nil {
			return false
		}
		fn, _, _ = e.resolveBuiltinConstruct(call)
	}
	return fn != nil && asksItsOwnQuestion(fn)
}

// asksItsOwnQuestion reports whether a construct that writes says who may call it, or
// leaves that to the rule of a row that is somebody's own.
func asksItsOwnQuestion(fn *Function) bool {
	return fn.RequiresCapability.complete() || asksForARank(fn) || writesOwnRows(fn)
}

// writesOwnRows reports whether a mutation is over a kind whose rows have an owner and are
// no app's. The rule of a row that is its own owner says nothing of a new one
// (judgesANewRow), so there only a change counts. Who asks for the deletion of their own
// account is let in by the door's own list, in their own session alone.
func writesOwnRows(fn *Function) bool {
	if fn.MutationTemplate == nil || aboutOwnDeletion(fn) {
		return false
	}
	kind := fn.MutationTemplate.Concept
	rule := rowAuthzDeclFor(kind)
	return rule != nil && rule.Tier == langparser.RowAuthzOwned && strings.TrimSpace(rule.Owner) != "" && !organizationOwnedConcept(kind) &&
		(judgesANewRow(rule) || fn.MutationTemplate.Kind == "update")
}
