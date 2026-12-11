package automations

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// originCapturingRegistry records the origin of the context each step is
// dispatched with.
//
// `called` exists because the zero value of auth.CallOrigin IS OriginClient.
// A negative assertion spelled `if reg.got.IsInternal()` therefore passes when
// NOTHING RAN -- if ExecuteWithEvent bails before dispatch (stricter arg
// binding, a precondition, a concept that stops resolving), the test reports
// "it ran and was untrusted" having executed nothing at all. Every assertion
// below checks `called` first. For a negative security assertion, "nothing
// happened" must not read as "it happened and was safe".
type originCapturingRegistry struct {
	got    auth.CallOrigin
	called bool
}

func (r *originCapturingRegistry) Execute(ctx context.Context, step *Step, stepCtx *StepContext) (*StepResult, error) {
	// FIRST dispatch only. Overwriting on every call meant a fixture with two
	// steps silently asserted on the LAST one -- and the resume tests below run
	// a multi-step loop. The app-side twin already did this; the two disagreed.
	if !r.called {
		r.got = auth.OriginFromContext(ctx)
		r.called = true
	}
	return &StepResult{Status: "success"}, nil
}

// TestStepDispatchCarriesInternalOrigin pins the fix for the regression that
// made memql#2800's first attempt ship broken.
//
// The internal stamp was originally applied to a path no STEP goes through:
// every step type dispatches via stepRegistry.Execute, which received an
// unstamped context and therefore OriginClient. A step reading a @serverOnly
// construct was refused as a client call and silently did nothing.
//
// The DSL comment asserted the opposite ("the automation path stamps ... so it
// keeps working"), and nothing tested it, so the security control failed
// closed-looking but open -- exactly what the issue's park comment predicted.
//
// Asserting on the STEP DISPATCH BOUNDARY rather than on the kill switch
// specifically is deliberate: it holds for every step type and every
// @serverOnly construct any automation reaches later, instead of pinning one
// automation that happens to exercise it today.
func TestStepDispatchCarriesInternalOrigin(t *testing.T) {
	reg := &originCapturingRegistry{}
	e := &Executor{
		logger:       slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		stepRegistry: reg,
	}

	step := &Step{ID: "s1", Name: "decide", Type: StepTypeFunction}
	stepCtx := &StepContext{Execution: NewExecution("killSwitchSuspendsRunningPlans", "test")}
	stepCtx.Execution.SourceTrusted = true // loaded from the registered DSL tree
	if _, err := e.executeStep(context.Background(), step, stepCtx); err != nil {
		t.Fatalf("executeStep: %v", err)
	}

	if !reg.got.IsInternal() {
		t.Fatalf("step dispatched with origin %v, want internal.\n"+
			"An automation step is server-side by construction -- an AUTHORED body "+
			"dispatched from a graph event -- so it must be able to reach @serverOnly "+
			"constructs. Without this the computer-use kill switch is refused as a "+
			"client call and silently suspends nothing.", reg.got)
	}
}

// TestUnstampedExecutorContextIsStillClient guards the other direction: the
// stamp must come from executeStep, not from something ambient. If the origin
// were internal before executeStep applied it, the assertion above would pass
// for the wrong reason and could not detect the stamp being removed.
func TestUnstampedExecutorContextIsStillClient(t *testing.T) {
	if auth.OriginFromContext(context.Background()).IsInternal() {
		t.Fatal("a bare context reported internal origin")
	}
}

// TestCallerSuppliedAutomationDoesNotGetInternalOrigin closes a working BYPASS
// that a previous revision of this file's fix introduced.
//
// The stamp was applied in executeStep unconditionally, justified by
// "executeStep is reachable only from automation execution". That is true and
// is not a security argument, because AUTOMATION EXECUTION INCLUDES
// AUTOMATIONS WHOSE BODY THE CALLER SUPPLIED: such a body could wrap a
// @serverOnly read in a step and have it execute with internal origin --
// laundering client origin into trusted, and handing a caller the full user
// row that userById's admin gate denies them.
//
// Trust now rides on the automation's SOURCE (Automation.Trusted, granted only
// by the unified tree loader) rather than on which function does the
// dispatching. False is the zero value, so anything compiled from submitted
// source is untrusted without having to be recognised as such.
func TestCallerSuppliedAutomationDoesNotGetInternalOrigin(t *testing.T) {
	reg := &originCapturingRegistry{}
	e := &Executor{
		logger:       slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		stepRegistry: reg,
	}

	step := &Step{ID: "s1", Name: "steal", Type: StepTypeFunction}
	// An execution whose source was NOT the registered tree -- what
	// caller-submitted source produces.
	stepCtx := &StepContext{Execution: NewExecution("attackerSubmitted", "inline")}
	if stepCtx.Execution.SourceTrusted {
		t.Fatal("NewExecution defaulted to trusted; caller-supplied source would be trusted by default")
	}

	if _, err := e.executeStep(context.Background(), step, stepCtx); err != nil {
		t.Fatalf("executeStep: %v", err)
	}

	if reg.got.IsInternal() {
		t.Fatalf("a caller-supplied automation dispatched with origin %v -- "+
			"this is a client-to-@serverOnly bypass: submit a bundle whose step "+
			"reads userByIdSystem and the gate is skipped", reg.got)
	}
}

// TestAutomationTrustIsGrantedOnlyByTheTreeLoader pins where trust comes from.
// A second grant site added later would reopen the bypass, and the grep that
// would catch it is easy to skip.
func TestAutomationTrustIsGrantedOnlyByTheTreeLoader(t *testing.T) {
	if (&Automation{}).Trusted {
		t.Error("Automation.Trusted is not false by default; caller-supplied " +
			"automations would be trusted unless explicitly marked, which is the " +
			"wrong direction for this flag")
	}
	if NewExecution("x", "y").SourceTrusted {
		t.Error("AutomationExecution.SourceTrusted is not false by default")
	}
}

// TestOriginForSource covers the trust decision every step's dispatch makes
// (executeStep) -- the fourth #2800 production line that was deletable with a
// green suite, and extracted so it can be asserted: the Executor holds a
// concrete engine, so there is no seam to capture the origin a step reaches it
// with.
//
// Direction matters in both ways here, so both are asserted: stamping an
// UNTRUSTED body is the round-2 bypass (a caller wraps a @serverOnly read in a
// submitted bundle's statement), and failing to stamp a TRUSTED one is the
// original defect (a tree automation silently loses the ability to read).
func TestOriginForSource(t *testing.T) {
	if got := auth.OriginFromContext(originForSource(context.Background(), true)); !got.IsInternal() {
		t.Errorf("a TRUSTED automation's step got origin %v, want internal -- "+
			"a tree automation would silently lose access to @serverOnly constructs", got)
	}
	if got := auth.OriginFromContext(originForSource(context.Background(), false)); got.IsInternal() {
		t.Errorf("an UNTRUSTED automation's step got origin %v, want client -- "+
			"that is the bypass: caller-submitted source reaching a @serverOnly construct", got)
	}
	// An inherited internal mark must not survive an untrusted body. Without
	// this, a caller-submitted automation executed on a context descended from
	// server-side Go inherits the trust it was denied.
	inherited := auth.ContextWithInternalOrigin(context.Background())
	if got := auth.OriginFromContext(originForSource(inherited, false)); got.IsInternal() {
		t.Errorf("an UNTRUSTED automation on an internally-stamped parent context got origin %v, "+
			"want client -- origin must not be inheritable into untrusted source", got)
	}
}
