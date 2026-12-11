package automations

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
)

// Executor orchestrates automation execution.
type Executor struct {
	logger       *slog.Logger
	stepRegistry StepExecutorRegistry

	// borrowedRun preserves the native owner's context in ExecuteInScope.
	borrowedRun bool
}

// StepExecutorRegistry provides step executors.
type StepExecutorRegistry interface {
	Execute(ctx context.Context, step *Step, stepCtx *StepContext) (*StepResult, error)
}

// AutomationTrigger allows steps to invoke other automations.
type AutomationTrigger interface {
	// TriggerAutomation starts an automation by name.
	// Returns the execution result and any error.
	TriggerAutomation(ctx context.Context, name string) (*AutomationExecution, error)

	// TriggerAutomationWithArgs starts an automation by name and
	// passes the supplied args as the sub-automation's input
	// envelope. The args appear under `event.X` from the
	// sub-automation's perspective, the same way an event-triggered
	// invocation would see the event payload. Used by the
	// automation-within-automation step kind for procedural
	// composition.
	TriggerAutomationWithArgs(ctx context.Context, name string, args map[string]any) (*AutomationExecution, error)
}

// StepContext holds the context for step execution.
type StepContext struct {
	Logger            *slog.Logger
	Engine            *memql.MemQLEngine
	EventBus          *events.Bus
	Evaluator         *Evaluator
	Execution         *AutomationExecution
	AutomationTrigger AutomationTrigger
	TriggeringEvent   *events.Event // The event that triggered this automation (if any)
}

// ExecutorOptions configures the automation executor.
type ExecutorOptions struct {
	Logger            *slog.Logger
	Engine            *memql.MemQLEngine
	StepRegistry      StepExecutorRegistry
	AutomationTrigger AutomationTrigger
}

// buildEventEnvelope produces the object that gets seeded into the
// evaluator under the `event` global (and as ctx.input) for an
// automation run.
//
// For an EVENT-triggered run it carries the real triggering event's
// topic / kind / payload. For a SCHEDULE-, manual-, or startup-
// triggered run (triggeringEvent == nil) it returns a SYNTHETIC
// object envelope rather than leaving `event` unset.
//
// Why synthetic-but-non-nil matters (issue #418): scheduled
// automations whose step passes the conventional
// `logic xxx { event: event }` argument (e.g. magicLinkExpirySweep)
// compile that argument to the runtime reference "event". If `event`
// is unseeded the reference fails to resolve, the function-arg
// renderer emits the unresolved literal token `event=event`, the
// engine coerces it to a STRING, and the receiving logic function's
// `event: object` validation trips with
// `argument "event": expected object, got string` on every cron tick.
// Returning an object here keeps BOTH trigger paths' `event` argument
// an object, so one dispatch-level fix covers every scheduled
// automation uniformly. The trigger source rides on the payload
// (`triggeredBy`) so logic bodies can branch on it if needed.
func buildEventEnvelope(triggeringEvent *events.Event, triggeredBy, trigger string) map[string]any {
	if triggeringEvent != nil {
		envelope := map[string]any{
			"topic":   triggeringEvent.Topic,
			"kind":    triggeringEvent.Kind.String(),
			"payload": triggeringEvent.Payload,
		}
		// G4 (memql#2366 / ADR Decision 4): expose the acting identity and
		// the event's occurrence time on the envelope. `event.actor` is only
		// present when the emitter stamped Metadata["actor"] -- an absent
		// actor stays ABSENT (no empty map), so exists(event.actor) checks
		// stay honest. `event.timestamp` (RFC3339, including fractional seconds) is distinct from the
		// reserved `now` captured at eval start.
		if actorId := triggeringEvent.Metadata["actor"]; actorId != "" {
			envelope["actor"] = map[string]any{"id": actorId}
		}
		if !triggeringEvent.Timestamp.IsZero() {
			envelope["timestamp"] = triggeringEvent.Timestamp.UTC().Format(time.RFC3339Nano)
		}
		return envelope
	}
	return map[string]any{
		"topic":   trigger,
		"kind":    triggeredBy,
		"payload": map[string]any{"triggeredBy": triggeredBy},
	}
}

// originForSource applies the #2800 trust rule: an automation body reaches the
// engine with INTERNAL origin only when its source came from the registered
// tree. Caller-submitted source (an inline automation) stays
// at client origin, so it cannot launder itself into reaching a @serverOnly
// construct.
//
// This is a named function rather than an inline `if` because the inline form
// was DELETABLE WITH A GREEN SUITE: no end-to-end test entered the untrusted
// branch. The Executor holds a
// concrete *memql.MemQLEngine rather than an interface, so there is no seam to
// inject a capturing engine through -- extracting the decision is what makes it
// assertable at all. See TestOriginForSource.
// The untrusted branch stamps CLIENT explicitly rather than passing ctx
// through. Passing through looks equivalent -- OriginClient is the zero value
// -- but it is not: it INHERITS whatever the parent context carried. An
// untrusted body executed on a context descended from server-side Go (a nested
// automation dispatched from an already-internal step) would then reach a @serverOnly construct on trust it was
// explicitly denied. That is the same laundering ContextWithClientOrigin
// exists to stop at the wire, and it was live here until a test asserted the
// inherited case.
func originForSource(ctx context.Context, trusted bool) context.Context {
	if trusted {
		return auth.ContextWithInternalOrigin(ctx)
	}
	return auth.ContextWithClientOrigin(ctx)
}

// executeStep runs a single step using the registry.
func (e *Executor) executeStep(ctx context.Context, step *Step, stepCtx *StepContext) (*StepResult, error) {
	if e.stepRegistry == nil {
		return nil, fmt.Errorf("step registry not configured")
	}

	// Execute the step.
	//
	// #2800: a step whose automation came from the REGISTERED DSL TREE may
	// reach @serverOnly constructs; one whose body was supplied by a caller
	// may not. The first half matters for a construct that reads rows of a
	// user other than the actor: it cannot be scoped to actor.userId, so it
	// is barred from the wire instead.
	//
	// THE CONDITION IS THE SECURITY PROPERTY. Do not simplify it to an
	// unconditional stamp; two earlier attempts were wrong in opposite
	// directions and the reasoning for each looked sound at the time:
	//
	//   1. Stamped the automation's input evaluation only. No step went
	//      through that path -- every step type dispatches via
	//      stepRegistry.Execute -- so a @serverOnly read was refused as a
	//      client call and silently did nothing. Closed-looking but open.
	//
	//   2. Stamped HERE unconditionally, justified by "executeStep is
	//      reachable only from automation execution". That is TRUE and is
	//      NOT a security argument: automation execution includes
	//      automations whose body the caller supplied, and such a body could
	//      wrap a @serverOnly read in a step and have it execute with
	//      internal origin.
	//
	// Trust therefore rides on the automation's SOURCE (Automation.Trusted,
	// granted only by the unified tree loader), not on which function does
	// the dispatching.
	//
	// It also must not go any deeper. LogicRunner is shared with the
	// client-callable `logic foo(...)` path, so stamping there would let a
	// caller launder client origin by wrapping a @serverOnly read in a logic.
	//
	// Routed through originForSource so the untrusted branch stamps CLIENT
	// rather than inheriting whatever the parent carried -- see that
	// function's comment.
	trusted := stepCtx != nil && stepCtx.Execution != nil && stepCtx.Execution.SourceTrusted
	stepExecCtx := originForSource(ctx, trusted)
	result, err := e.stepRegistry.Execute(stepExecCtx, step, stepCtx)

	return result, err
}
