package memql

// lone_mutation.go -- whether a request is one call of a mutation of the Engine's own, and
// nothing else.
//
// Whoever is signed in as themselves and may read the cluster's data may ask for their own
// account to be deleted, and call that off. So the gate on the stream lets these two calls
// through for somebody who may write nothing (component/grpc/data_capability_gate.go). It has
// to know that a request is such a call: not that it begins with one, nor that one is
// somewhere in it. That is why a request is read here as the engine reads it to run it, and
// why what comes out is judged and never the text.

import (
	"context"
	"reflect"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// The mutations with which a person asks for their own account to be deleted and calls that
// off. They take no argument and act on nobody but whoever calls them.
const (
	MutationScheduleMyAccountDeletion = "identity.scheduleMyAccountDeletion"
	MutationCancelMyScheduledDeletion = "identity.cancelMyScheduledDeletion"
)

// aboutOwnDeletion reports whether fn is one of the two.
func aboutOwnDeletion(fn *Function) bool {
	switch QualifyConstruct(ConstructNamespaceForOrigin(fn.Origin), fn.Name) {
	case MutationScheduleMyAccountDeletion, MutationCancelMyScheduledDeletion:
		return enginesOwn(fn)
	}
	return false
}

// enginesOwn reports whether the Engine's own tree declares fn. It goes by the layer that
// the function's file is in. Its name says nothing about that: an app or a mounted folder
// may have a mutation of the same name, and one of a folder's directories may be called
// like a domain of the Engine's.
func enginesOwn(fn *Function) bool {
	return memqldsl.SourceOf(memqldsl.Tree(), undecorateOrigin(fn.Origin)) == memqldsl.SourceEngine
}

// LoneMutation is the name, with its domain, of the mutation that query is one call of: a
// mutation of the Engine's own, called without an argument, with nothing beside the call.
// It is empty for every other query, and for one that cannot be read.
//
// What the engine does with a query follows from the plan it reads out of it. So a query is
// such a call where its plan is the very one that the call by itself has. A second
// expression, a count, a page, a date and an argument all stand in the plan. A comment, a
// space, a bracket around the call and the word in front of it leave no trace there.
//
// Only the query is read here. What a message has beside it is not stored, but for one thing:
// a node may state the origin of a row. For everybody else the engine stores the one that it
// knows (contextWithEnvelopeProvenance in component/grpc).
//
// The query is read as executeWith reads it, so pass the context that it is going to run
// on. The functions are those that the node started with, and a name means the same here as
// it does when the query is run.
func (e *MemQLEngine) LoneMutation(ctx context.Context, query string) string {
	if e == nil {
		return ""
	}
	planOf := func(text string) *QueryPlan {
		plan, err := e.parseWithFunctionsAmbient(text, e.functions, auth.OriginFromContext(ctx), buildAmbientEnvelope(ctx, e))
		if err != nil {
			return nil
		}
		return plan
	}
	plan := planOf(query)
	if plan == nil || plan.MutationCall == nil || !reflect.DeepEqual(plan, planOf(plan.MutationCall.Name+"()")) {
		return ""
	}
	fn, err := e.functions.Get(plan.MutationCall.Name)
	if err != nil || !enginesOwn(fn) {
		return ""
	}
	return QualifyConstruct(ConstructNamespaceForOrigin(fn.Origin), fn.Name)
}

// OwnThings are the calls that somebody without a place in the organization may still make:
// who they are, which accounts they are in, and the deletion of their account. Each answers about whoever calls it and takes no argument.
var OwnThings = []string{
	"identity.currentUser",
	"accounts.myAccounts",
	MutationScheduleMyAccountDeletion,
	MutationCancelMyScheduledDeletion,
}

// AboutOwnThings reports whether query is one of these calls, with nothing beside it. It is
// read as LoneMutation reads one, but that the word in front of a builtin leaves a trace.
func (e *MemQLEngine) AboutOwnThings(ctx context.Context, query string) bool {
	if e == nil {
		return false
	}
	planOf := func(text string) *QueryPlan {
		plan, _ := e.parseWithFunctionsAmbient(text, e.functions, auth.OriginFromContext(ctx), buildAmbientEnvelope(ctx, e))
		return plan
	}
	plan := planOf(query)
	return plan != nil && slices.ContainsFunc(OwnThings, func(name string) bool {
		_, call, _ := strings.Cut(name, ".")
		fn, known := e.functions.Lookup(call)
		return known && enginesOwn(fn) && QualifyConstruct(ConstructNamespaceForOrigin(fn.Origin), fn.Name) == name &&
			(reflect.DeepEqual(plan, planOf(call+"()")) || reflect.DeepEqual(plan, planOf("builtin "+call+"()")))
	})
}
