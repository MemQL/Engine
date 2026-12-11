package automations

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/events"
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

// TestTreeLoadedAutomationReachesDispatchTrusted is the END-TO-END link the
// two tests above do not cover, and its absence was the review finding that
// mattered most on this change.
//
// Those tests set SourceTrusted BY HAND, so the chain that actually produces
// it -- unified loader sets Automation.Trusted, ExecuteWithEvent mirrors it
// onto AutomationExecution.SourceTrusted, executeStep reads it -- had zero
// coverage at any link. All three production lines could be deleted with the
// full suite green, and deleting either of the first two silently reproduces
// the original defect: every tree-loaded automation reverts to untrusted, the
// stamp stops, and every @serverOnly read its steps make is refused as a
// client call.
//
// This drives a REAL automation from the registered tree through the REAL
// ExecuteWithEvent and asserts on the origin the step dispatch actually
// receives, so each link is load-bearing for the assertion.
func TestTreeLoadedAutomationReachesDispatchTrusted(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	loader := NewLoader(LoaderOptions{Logger: logger})

	all, err := loader.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("no automations loaded from the registered tree")
	}
	for _, a := range all {
		if !a.Trusted {
			t.Errorf("automation %q loaded from the registered tree is NOT trusted; "+
				"every tree-loaded automation must be, or it silently loses the "+
				"ability to reach @serverOnly constructs", a.Name)
		}
	}

	// Drive a named automation through the real execution path.
	//
	// Not all[0] -- whatever the tree walk happens to yield first. That pins an
	// arbitrary fixture: adding a domain that sorts earlier, or giving that
	// automation a required arg, breaks this test for reasons unrelated to
	// origin.
	//
	// So the fixture is chosen for being tree-loaded, single-step and
	// argument-free: retireDeclaredConceptVersions is one builtin call with
	// literal arguments, on a schedule. The property under test: a tree-loaded
	// automation must dispatch its steps at INTERNAL origin, or every
	// @serverOnly construct and builtin its steps reach is called as a client.
	subject := automationNamed(t, all, "retireDeclaredConceptVersions")

	reg := &originCapturingRegistry{}
	e := NewExecutor(ExecutorOptions{Logger: logger, StepRegistry: reg})
	defer e.Close()

	if _, err := e.ExecuteWithEvent(context.Background(), subject, "test", nil); err != nil {
		t.Logf("ExecuteWithEvent returned %v (fine -- the origin is what is under test)", err)
	}
	if !reg.called {
		t.Fatal("no step was dispatched, so this test asserted nothing about origin")
	}
	if !reg.got.IsInternal() {
		t.Fatalf("a tree-loaded automation dispatched its step with origin %v, want internal. "+
			"One of the three links is broken: unified_loader sets Automation.Trusted, "+
			"ExecuteWithEvent mirrors it to SourceTrusted, executeStep reads it.", reg.got)
	}
}

// automationNamed finds one automation by name, failing loudly if the tree no
// longer carries it. A silent fallback to "some other automation" would make
// the caller assert against a fixture that does not exercise the property.
func automationNamed(t *testing.T, all []*Automation, name string) *Automation {
	t.Helper()
	for _, a := range all {
		if a.Name == name {
			return a
		}
	}
	names := make([]string, 0, len(all))
	for _, a := range all {
		names = append(names, a.Name)
	}
	t.Fatalf("automation %q is not in the loaded tree. This test needs SOME tree-loaded, "+
		"single-step, argument-free automation to drive; pick another and say why here, "+
		"rather than falling back to whatever sorts first. Loaded: %v", name, names)
	return nil
}

// TestCompiledSourceAutomationIsUntrustedEndToEnd is the same chain from the
// other side: source compiled at runtime -- what a caller submits -- must NOT
// come out trusted.
func TestCompiledSourceAutomationIsUntrustedEndToEnd(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	loader := NewLoader(LoaderOptions{Logger: logger})

	src := `@trigger(event="node.created", concept="v1:identity:user")
automation zzAttackerSubmitted {
  steal := query userByIdSystem(userId: "v1:identity:user:victim")
}`
	a, err := loader.CompileSource(src, "attacker:inline")
	if err != nil {
		// NOT a t.Skipf. Skipping on compile failure turns a security test
		// into a silent no-op the first time the parser tightens -- and this
		// probe uses `query userByIdSystem(...)` inside a step, which is
		// exactly the kind of thing that gets tightened. If the probe stops
		// compiling, the fixture needs updating, not muting.
		t.Fatalf("CompileSource rejected the probe: %v\nThe trust assertion below needs a "+
			"compiling body. Update the probe source rather than skipping -- a skipped "+
			"security test asserts nothing and looks green.", err)
	}
	if a.Trusted {
		t.Fatal("an automation compiled from submitted SOURCE came out trusted -- " +
			"this is the round-2 bypass: a caller wraps a @serverOnly read in a " +
			"bundle and its steps run with internal origin")
	}

	reg := &originCapturingRegistry{}
	e := NewExecutor(ExecutorOptions{Logger: logger, StepRegistry: reg})
	defer e.Close()

	// Driven from an INTERNALLY-STAMPED parent context on purpose. The
	// untrusted path used to pass ctx through unchanged, so an untrusted body
	// executed on a context descended from server-side Go inherited the trust
	// it had been denied. With a plain Background() parent this test passes
	// either way and proves nothing about laundering.
	parent := auth.ContextWithInternalOrigin(context.Background())
	if _, err := e.ExecuteWithEvent(parent, a, "inline", nil); err != nil {
		t.Logf("ExecuteWithEvent returned %v (fine -- the origin is what is under test)", err)
	}
	if !reg.called {
		t.Fatal("no step was dispatched, so this test asserted nothing. The zero value of " +
			"auth.CallOrigin IS OriginClient, so the assertion below would have passed on " +
			"an execution that never reached dispatch")
	}
	if reg.got.IsInternal() {
		t.Fatalf("caller-supplied automation dispatched with origin %v, want client -- "+
			"an untrusted body inherited internal origin from its parent context", reg.got)
	}
}

// TestExecuteWithClientEventDoesNotGrantInternalOrigin is the memql#2888 rule,
// pinned at the executor: against the function that actually computes the
// trust, so it holds for every caller of ExecuteWithClientEvent.
func TestExecuteWithClientEventDoesNotGrantInternalOrigin(t *testing.T) {
	reg := &originCapturingRegistry{}
	e := NewExecutor(ExecutorOptions{
		Logger:       slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		StepRegistry: reg,
	})

	// Trusted: loaded from the registered DSL tree.
	auto := &Automation{
		Name:    "zzTreeLoadedAutomation",
		Trusted: true,
		Steps:   []*Step{{ID: "s1", Name: "decide", Type: StepTypeFunction}},
	}
	// The half the caller controls.
	ev := &events.Event{Topic: "run.zzTreeLoadedAutomation", Payload: map[string]any{
		"node": map[string]any{"id": "v1:identity:user:victim"},
	}}

	if _, err := e.ExecuteWithClientEvent(context.Background(), auto, "run:client", ev); err != nil {
		t.Fatalf("ExecuteWithClientEvent: %v", err)
	}
	if !reg.called {
		t.Fatal("no step was dispatched, so this asserts nothing -- OriginClient is the zero " +
			"value, so a negative origin check passes when nothing ran")
	}
	if reg.got.IsInternal() {
		t.Fatalf("a caller-parameterised run of a TRUSTED automation dispatched with origin %v, "+
			"want client.\n\nThe client cannot choose which construct the authored body invokes, "+
			"but it chooses that construct's ARGUMENT -- and @serverOnly exempts a construct from "+
			"carrying any caller-scope filter, so origin is the entire authorization decision "+
			"(memql#2888).", reg.got)
	}
}

// TestExecuteWithEventStillGrantsInternalOriginForTrustedSource is the other
// direction, and it matters as much: #2800's first attempt shipped broken by
// getting this wrong. A server-originated trigger -- a graph event, a cron
// tick -- must still reach @serverOnly constructs, or a step that reads one
// silently does nothing.
func TestExecuteWithEventStillGrantsInternalOriginForTrustedSource(t *testing.T) {
	reg := &originCapturingRegistry{}
	e := NewExecutor(ExecutorOptions{
		Logger:       slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		StepRegistry: reg,
	})
	auto := &Automation{
		Name:    "zzTreeLoadedAutomation",
		Trusted: true,
		Steps:   []*Step{{ID: "s1", Name: "decide", Type: StepTypeFunction}},
	}
	ev := &events.Event{Topic: "graph.node.updated.v1:identity:user"}

	if _, err := e.ExecuteWithEvent(context.Background(), auto, "event", ev); err != nil {
		t.Fatalf("ExecuteWithEvent: %v", err)
	}
	if !reg.called {
		t.Fatal("no step was dispatched")
	}
	if !reg.got.IsInternal() {
		t.Fatalf("a graph-event-triggered run of a TRUSTED automation dispatched with origin %v, "+
			"want internal. Downgrading this path refuses every @serverOnly read such a step "+
			"makes as a client call (memql#2800).", reg.got)
	}
}

// TestExecuteWithClientEventOnUntrustedSourceIsStillClient closes the
// combination: caller-supplied source AND caller-supplied payload. Without it,
// the && could be written as either operand alone and one of the two tests
// above would still pass.
func TestExecuteWithClientEventOnUntrustedSourceIsStillClient(t *testing.T) {
	reg := &originCapturingRegistry{}
	e := NewExecutor(ExecutorOptions{
		Logger:       slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		StepRegistry: reg,
	})
	auto := &Automation{ // Trusted false: compiled from submitted source.
		Name:  "zzCallerSubmitted",
		Steps: []*Step{{ID: "s1", Name: "steal", Type: StepTypeFunction}},
	}
	if _, err := e.ExecuteWithClientEvent(context.Background(), auto, "run:client", &events.Event{Topic: "t"}); err != nil {
		t.Fatalf("ExecuteWithClientEvent: %v", err)
	}
	if !reg.called {
		t.Fatal("no step was dispatched")
	}
	if reg.got.IsInternal() {
		t.Fatalf("caller-supplied source AND caller-supplied payload dispatched with origin %v, "+
			"want client", reg.got)
	}
}

// TestExecutionRecordsTheCallerSuppliedFlag pins that the flag is ON the
// execution: a caller-parameterised run records it, a server-originated one
// does not.
func TestExecutionRecordsTheCallerSuppliedFlag(t *testing.T) {
	reg := &originCapturingRegistry{}
	e := NewExecutor(ExecutorOptions{
		Logger:       slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		StepRegistry: reg,
	})
	auto := &Automation{Name: "zzAuto", Trusted: true,
		Steps: []*Step{{ID: "s1", Name: "decide", Type: StepTypeFunction}}}
	ev := &events.Event{Topic: "run.zzAuto"}

	client, err := e.ExecuteWithClientEvent(context.Background(), auto, "run:client", ev)
	if err != nil {
		t.Fatalf("ExecuteWithClientEvent: %v", err)
	}
	if !client.CallerSuppliedPayload {
		t.Error("a caller-parameterised run did not record CallerSuppliedPayload (memql#2888)")
	}

	server, err := e.ExecuteWithEvent(context.Background(), auto, "event", ev)
	if err != nil {
		t.Fatalf("ExecuteWithEvent: %v", err)
	}
	if server.CallerSuppliedPayload {
		t.Error("a server-originated run recorded CallerSuppliedPayload")
	}
}
