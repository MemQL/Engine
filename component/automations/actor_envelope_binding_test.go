package automations

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/events"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// evalActorCond parses a v1 condition and evaluates it over e.
func evalActorCond(t *testing.T, e *Evaluator, src string) bool {
	t.Helper()
	n, err := languageParser.ParseV1Expression(src)
	if err != nil {
		t.Fatalf("parse %s: %v", src, err)
	}
	got, err := e.EvalV1Condition(context.Background(), n)
	if err != nil {
		t.Fatalf("%s: %v", src, err)
	}
	return got
}

// memql#2801: an actor gate must DENY when there is no actor.
//
// The string evaluator rendered an unresolved dotted path as its own path
// TEXT, so with `actor` unbound `actor.isClusterOwner != false` read TRUE;
// under the v1 absence table an ABSENT actor would read the same. Both are
// the fail-open the envelope's nil default was fixed for.
//
// An UNSEEDED RunScope therefore binds the DENYING actor -- the envelope a
// request with no auth context gets (auth.ActorEnvelopeMap(nil)) -- never an
// absent or empty one. No production path reaches an unseeded RunScope:
// every evaluator the runtime builds (the executor's run, resume, the
// scheduler's trigger filter, the LogicRunner) binds the actor through
// bindActorEnvelope / bindNoCallerActorEnvelope, and Clone carries it. The guard is kept anyway, as the second line: an
// evaluator built by hand, or a new site that forgets the binder, denies
// rather than opening the admin gate.
func TestRunScope_UnseededActorDenies(t *testing.T) {
	bare := NewEvaluator()
	for _, cond := range []string{
		"actor.isClusterOwner != false",
		"actor.isClusterOwner == true",
	} {
		if evalActorCond(t, bare, cond) {
			t.Errorf("%s is TRUE over an unseeded run -- the admin gate is fail-open (memql#2801)", cond)
		}
	}

	// The event envelope carries an `actor` of its own (`{id}`, the
	// emitter's stamp, buildEventEnvelope). It is not the actor: reading it
	// as one leaves isClusterOwner absent, and `!= false` true.
	stamped := NewEvaluator()
	stamped.SetCustom("event", buildEventEnvelope(&events.Event{
		Topic: "node.created", Kind: events.KindNodeCreated,
		Payload:  map[string]any{"id": "x"},
		Metadata: map[string]string{"actor": "user-9"},
	}, "", ""))
	if evalActorCond(t, stamped, "actor.isClusterOwner != false") {
		t.Error("an unseeded run read the event envelope's `actor` stamp as the actor -- fail-open (memql#2801)")
	}

	// Seeded, the binder's envelope is what answers.
	bound := NewEvaluator()
	bindActorEnvelope(context.Background(), bound)
	for _, cond := range []string{
		"actor.isClusterOwner != false",
		"actor.isClusterOwner == true",
	} {
		if evalActorCond(t, bound, cond) {
			t.Errorf("%s must be false with no auth context", cond)
		}
	}
}

// A real owner must still pass, or the fix is a denial-of-service on the
// admin surface rather than a gate.
func TestBindActorEnvelope_RealOwnerStillPasses(t *testing.T) {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "u1", Role: auth.RoleOwner,
	})
	ev := NewEvaluator()
	bindActorEnvelope(ctx, ev)

	if !evalActorCond(t, ev, "actor.isClusterOwner == true") {
		t.Error("a real cluster owner must pass the gate")
	}
}
