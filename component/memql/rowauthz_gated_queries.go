package memql

// GATED QUERIES: `@rowAuthz(owner="<field>", gatedQueries)`, and
// `@rowAuthz(gatedQueries)` for a kind nobody is answered for who they are.
//
// A query that states who may call it -- @serverOnly, @requiresCapability,
// @requiresRank -- is decided before it reads: whoever may not call it gets a
// refusal, not a shorter answer. A rank that everybody has states nothing. A
// kind that declares gatedQueries leaves the rows to that decision, and the
// query returns what it selects. It is how the server reads a row before there
// is an actor to compare its owner with, and how an administrator reads about
// somebody else.
//
// EVERY OTHER READ is held to the rest of the tier by the mechanisms of
// rowauthz_enforce.go: a raw query string, a query that states nothing, a
// relationship, a subscription, a builtin's rows. A read under the server's
// own origin is one of them. The gate is something a query says of itself,
// where whoever reads the tree sees it, and nothing a call can bring along.
//
// THE QUERIES OF THE KIND'S OWN TREE. Who reads the rows is said where the kind is:
// the engine's by the engine's queries, an app's by that app's, a mounted folder's by
// that folder's (dsl.SameTree). Whoever writes a query elsewhere has not decided who
// reads the kind, so its gate decides who may call it and no more, and it reads like a
// query that states nothing. A program that has one is refused at load, unless the
// query keeps to rows its callers read anyway (gatedElsewhereProblems). A folder
// mounted from MEMQL_DSL_PATH was not built with the node it meets, so there the node
// starts and says once which ones they are.
//
// FOUR THINGS KEEP THE GATE TO WHAT IT DECIDED:
//
//   - the plan is one query, called by itself. Two queries joined by an
//     operator have no one gate, as they have no one bound concept;
//   - no refine, no sort and no projection of the caller's own is around it.
//     Each reads the whole row, so it would tell the caller of a field the
//     query's shape leaves out;
//   - no time of a client's own is around it. The gate says who may ask what
//     stands now, and at another time a row held something else, or was for
//     somebody else. `latest` is what stands now. A query that takes a time by
//     its own declaration states who may ask for one, and the server may ask
//     for any;
//   - it covers the rows the query selects. A row they lead to is held to its
//     own kind's rule, whoever called (expandGraph).

import (
	"context"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// RuleGatedElsewhere: a query states who may call it over a kind of another tree,
// which leaves its rows to the gated queries of its own.
const RuleGatedElsewhere = "gated_query_elsewhere"

// planIsGated reports whether the plan is read by its query's gate: it is one call of
// a gated query, and the query's gate is the kind's to go by.
func planIsGated(plan *QueryPlan, functions *FunctionRegistry, origin auth.CallOrigin) bool {
	if !rowAuthzDeclFor(plan.BoundConcept).AdmitsGatedQueries() {
		return false
	}
	kind, err := memorynodes.Get(strings.TrimSpace(plan.BoundConcept))
	return err == nil && decidedByItsGate(gatedQueryCall(plan, functions, origin), kind)
}

// gatedQueryCall is the query the plan is one call of, where it states who may call
// it, or nil. It is asked before the call is expanded, for the reason BoundConcept is,
// and after the caller's own directives were peeled onto the plan, so the sort and the
// time that stand there are the caller's and not the query's.
func gatedQueryCall(plan *QueryPlan, functions *FunctionRegistry, origin auth.CallOrigin) *Function {
	call, ok := plan.Root.(*FunctionCallExpression)
	if !ok || call == nil || functions == nil || plan.Refine != nil || len(plan.Sort) > 0 ||
		plan.PayloadSelect || plan.ShapeTemplate != nil || plan.ShapeTemplateName != "" ||
		plan.Timestamp != nil && !origin.IsInternal() {
		return nil
	}
	if fn, err := functions.Get(call.Name); err == nil && statesWhoMayCall(fn) {
		return fn
	}
	return nil
}

// decidedByItsGate reports whether a query's own statement of who may call it decides
// which rows of a kind it reads: it has one, the kind leaves its rows to such queries,
// and both are of one tree.
func decidedByItsGate(fn *Function, kind *memorynodes.Concept) bool {
	return kind != nil && kind.RowAuthz.AdmitsGatedQueries() && statesWhoMayCall(fn) &&
		memqldsl.SameTree(undecorateOrigin(fn.Origin), kind.DeclaredIn)
}

// gatedElsewhereProblems is the gated queries over a kind of another tree that would
// read rows only a gate opens. One whose filter keeps to the rows its caller reads by
// the tier, or whose every caller reads them all by it, needs no gate for its rows.
func gatedElsewhereProblems(all []*memorynodes.Concept, fns *FunctionRegistry) []constructProblem {
	gated := map[string]*memorynodes.Concept{}
	for _, c := range all {
		if c != nil && c.RowAuthz.AdmitsGatedQueries() {
			gated[c.Name] = c
		}
	}
	if len(gated) == 0 || fns == nil {
		return nil
	}
	var out []constructProblem
	fns.Range(func(key string, fn *Function) bool {
		if fn == nil || !isQueryKind(fn) || !statesWhoMayCall(fn) {
			return true
		}
		kind := gated[strings.TrimSpace(fn.BoundConcept)]
		if kind == nil || decidedByItsGate(fn, kind) || theFloorAdmitsEveryCaller(fn, kind.RowAuthz) {
			return true
		}
		if verdict, _ := analyzeImplication(fn.Expr, kind.RowAuthz); verdict == verdictImplied {
			return true
		}
		or := ""
		if owner := kind.RowAuthz.Owner; owner != "" {
			or = fmt.Sprintf(", keep it to its caller's own rows (`row.%s == actor.userId`)", owner)
		}
		out = append(out, constructProblem{concept: kind.Name, construct: key, file: undecorateOrigin(fn.Origin), err: &gateLoadRefusal{
			code: RuleGatedElsewhere,
			message: fmt.Sprintf("query %q says who may call it, and reads %q, which leaves its rows to the queries of its own tree that do (@rowAuthz(gatedQueries)). "+
				"Declare the query beside it, where %s is%s, or call a query that is there", key, kind.Name, kind.DeclaredIn, or),
		}})
		return true
	})
	return out
}

// statesWhoMayCall reports whether a construct carries one of the annotations
// that decide a call before it runs.
func statesWhoMayCall(fn *Function) bool {
	return fn != nil && (fn.ServerOnly || fn.RequiresCapability.declared() || asksForARank(fn))
}

// contextWithGatedRead records that the executing read is a gated query's,
// over a kind that leaves its rows to the gate. It replaces the binding
// contextWithRowAuthzBinding stamps, at the same seam.
func contextWithGatedRead(ctx context.Context, conceptName string) context.Context {
	return context.WithValue(ctx, rowAuthzBindingKey{}, rowAuthzBinding{Concept: strings.TrimSpace(conceptName), Gated: true})
}

// contextWithoutGatedRead takes the gate away again and leaves the binding,
// for what a gated read leads to.
func contextWithoutGatedRead(ctx context.Context) context.Context {
	binding, _ := ctx.Value(rowAuthzBindingKey{}).(rowAuthzBinding)
	if !binding.Gated {
		return ctx
	}
	return contextWithRowAuthzBinding(ctx, binding.Concept)
}

// rowAuthzReadIsGated reports whether the executing read is a gated query's
// over this very kind.
func rowAuthzReadIsGated(ctx context.Context, conceptName string) bool {
	binding, _ := ctx.Value(rowAuthzBindingKey{}).(rowAuthzBinding)
	return binding.Gated && binding.Concept != "" && binding.Concept == strings.TrimSpace(conceptName)
}
