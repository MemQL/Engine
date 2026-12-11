package automations

import (
	"context"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// call_account_test.go -- the account a run acts in: the account of the row
// that triggered it, when that row's concept declares an account form. A
// scheduled automation has none.
//
// A run acts as the cluster, which belongs to no account, so the only thing that
// can place what it writes is the row that started it. These hold the run to
// that row, and to nothing a row did not say: a field of the same name on a
// cluster-wide concept, a payload a caller handed in, and an event that is not
// the write path's own account of a row each place nothing.

const (
	callAccountNoteConcept        = "v1:callaccounttest:note"
	callAccountEntitlementConcept = "v1:callaccounttest:entitlement"
	callAccountLegacyConcept      = "v1:callaccounttest:legacy"
	// A concept whose own mutations name the account, and which the
	// organization rules do not govern: nothing holds its `accountId` to the
	// accounts its writer may work in.
	callAccountStatedConcept = "v1:callaccounttest:stated"
	// One the organization rules do govern, by its real name: a group's
	// account is held to its writer's on every write.
	callAccountGroupConcept = "v1:identity:group"
)

// registerCallAccountConcepts puts three concepts in the registry the executor
// reads: one whose rows belong to an account, one that is cluster-wide and
// happens to carry a field named accountId with another meaning, and one that
// declares nothing.
func registerCallAccountConcepts(t *testing.T) {
	t.Helper()
	concepts := map[string]*memoryNodes.Concept{
		callAccountNoteConcept: {Name: callAccountNoteConcept,
			BelongsTo: &languageParser.BelongsToDecl{Scope: languageParser.BelongsToAccount}},
		callAccountEntitlementConcept: {Name: callAccountEntitlementConcept,
			BelongsTo: &languageParser.BelongsToDecl{Scope: languageParser.BelongsToCluster}},
		callAccountLegacyConcept: {Name: callAccountLegacyConcept},
		callAccountStatedConcept: {Name: callAccountStatedConcept,
			BelongsTo: &languageParser.BelongsToDecl{Scope: languageParser.BelongsToAccount, Stated: true}},
	}
	// The group concept is registered only when the registry does not
	// already hold it, and only then removed again: another test in this
	// package may have loaded the real one.
	if existing, err := memoryNodes.Get(callAccountGroupConcept); err != nil || existing == nil {
		concepts[callAccountGroupConcept] = &memoryNodes.Concept{Name: callAccountGroupConcept,
			BelongsTo: &languageParser.BelongsToDecl{Scope: languageParser.BelongsToAccount, Stated: true}}
	}
	memoryNodes.MergeAll(concepts)
	t.Cleanup(func() {
		registry := memoryNodes.DefaultRegistry().(*memoryNodes.MemoryRegistry)
		for name := range concepts {
			registry.Remove(name)
		}
	})
}

// callAccountProbe records the account each step's context states, by asking the
// context the way the engine does.
type callAccountProbe struct {
	accounts map[string]string
}

const noCallAccount = "(none)"

func (p *callAccountProbe) Execute(ctx context.Context, step *Step, _ *StepContext) (*StepResult, error) {
	if p.accounts == nil {
		p.accounts = map[string]string{}
	}
	account, stated := auth.CallAccountFromContext(ctx)
	if !stated {
		account = noCallAccount
	}
	p.accounts[step.ID] = account
	now := time.Now()
	return &StepResult{StepId: step.ID, Status: "completed", Result: map[string]any{"ok": true}, StartedAt: now, CompletedAt: now}, nil
}

// callAccountRowEvent is the event the write path publishes for a row: the
// concept on the topic, the row's fields flattened into the payload beside its
// id.
func callAccountRowEvent(base string, kind events.Kind, concept string, fields map[string]any) *events.Event {
	payload := map[string]any{"id": concept + ":row-1", "nodeId": concept + ":row-1", "concept": concept, "nodeType": "node"}
	for k, v := range fields {
		payload[k] = v
	}
	ev := events.NewEvent(events.BuildTopicWithConcept(base, concept), kind, payload)
	return &ev
}

func callAccountNoteCreated(fields map[string]any) *events.Event {
	return callAccountRowEvent(events.TopicGraphNodeCreated, events.KindNodeCreated, callAccountNoteConcept, fields)
}

// firedByEvent is the triggeredBy of an event firing.
func firedByEvent(ev *events.Event) string { return TriggeredByEventPrefix + ev.Topic }

func TestARunActsInTheAccountOfTheRowThatTriggeredIt(t *testing.T) {
	registerCallAccountConcepts(t)
	probe := &callAccountProbe{}
	e := NewExecutor(ExecutorOptions{StepRegistry: probe})
	defer e.Close()

	for step, ev := range map[string]*events.Event{
		// Stored canonical on most concepts and bare on a few; one account.
		"created":   callAccountNoteCreated(map[string]any{"accountId": "v1:accounts:account:harbor", "title": "Minutes"}),
		"bare":      callAccountNoteCreated(map[string]any{"accountId": "harbor"}),
		"updated":   callAccountRowEvent(events.TopicGraphNodeUpdated, events.KindNodeUpdated, callAccountNoteConcept, map[string]any{"accountId": "v1:accounts:account:harbor"}),
		"canonical": callAccountNoteCreated(map[string]any{"accountId": " v1:accounts:account:harbor "}),
		// A stated concept the organization rules govern: its account was held
		// to its writer's on the write, so it places the run too.
		"governed": callAccountRowEvent(events.TopicGraphNodeCreated, events.KindNodeCreated, callAccountGroupConcept, map[string]any{"accountId": "v1:accounts:account:harbor"}),
	} {
		a := &Automation{Name: "onNote-" + step, Steps: scheduledSteps(step)}
		if _, err := e.ExecuteWithEvent(context.Background(), a, firedByEvent(ev), ev); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if got := probe.accounts[step]; got != "harbor" {
			t.Errorf("%s: the run's steps act in %q, want harbor -- a row this run writes would record "+
				"no account, because the run's own actor is the cluster", step, got)
		}
	}

	// The row's account is the run's, whatever the frame that fired it carried.
	ev := callAccountNoteCreated(map[string]any{"accountId": "harbor"})
	inherited := auth.ContextWithCallAccount(context.Background(), "generalLedger")
	if _, err := e.ExecuteWithEvent(inherited, &Automation{Name: "onNote-inherited", Steps: scheduledSteps("inherited")}, firedByEvent(ev), ev); err != nil {
		t.Fatal(err)
	}
	if got := probe.accounts["inherited"]; got != "harbor" {
		t.Errorf("an inherited account outlived the triggering row's: %q", got)
	}
}

// What must NOT place a run. Each case is a payload carrying `accountId: harbor`
// that is not a statement by a row of an account-scoped concept.
func TestARunTakesNoAccountFromAnythingButAnAccountsRow(t *testing.T) {
	registerCallAccountConcepts(t)
	harbor := map[string]any{"accountId": "v1:accounts:account:harbor"}

	for name, ev := range map[string]*events.Event{
		// The field means something else here (a cluster-wide concept may
		// keep a user id in it). Readers go through the declaration, never
		// through the name of a field.
		"a cluster-wide concept with a field named accountId": callAccountRowEvent(events.TopicGraphNodeCreated, events.KindNodeCreated, callAccountEntitlementConcept, harbor),
		"a concept that declares nothing":                     callAccountRowEvent(events.TopicGraphNodeCreated, events.KindNodeCreated, callAccountLegacyConcept, harbor),
		// Its own mutations wrote the value and nothing held it to the
		// writer's accounts, so it places nothing (memql.TriggerAccountTrusted).
		"a stated concept the organization rules do not govern": callAccountRowEvent(events.TopicGraphNodeCreated, events.KindNodeCreated, callAccountStatedConcept, harbor),
		"a concept the registry does not hold":                  callAccountRowEvent(events.TopicGraphNodeCreated, events.KindNodeCreated, "v1:callaccounttest:unknown", harbor),
		"a row with no account yet":                             callAccountNoteCreated(map[string]any{"title": "Unassigned"}),
		"a row with an empty account":                           callAccountNoteCreated(map[string]any{"accountId": "  "}),
		"an account that is not a string":                       callAccountNoteCreated(map[string]any{"accountId": []any{"harbor", "generalLedger"}}),
		"an event that is not a row's":                          func() *events.Event { ev := events.NewEvent("probe.fired", events.KindMessage, harbor); return &ev }(),
		// A row's event is its topic AND one of the node kinds, which only the
		// write path gives an event. Either without the other is not one.
		"a row's topic under the message kind":      callAccountRowEvent(events.TopicGraphNodeCreated, events.KindMessage, callAccountNoteConcept, harbor),
		"a row's topic under the graph_update kind": callAccountRowEvent(events.TopicGraphNodeCreated, events.KindGraphUpdate, callAccountNoteConcept, harbor),
		"a row's kind on some other topic": func() *events.Event {
			ev := events.NewEvent("notes.imported", events.KindNodeCreated, harbor)
			return &ev
		}(),
		"the bare topic, naming no concept": func() *events.Event {
			ev := events.NewEvent(events.TopicGraphNodeCreated, events.KindNodeCreated, harbor)
			return &ev
		}(),
		"a sub-automation's call arguments": func() *events.Event {
			return &events.Event{Topic: "automation.invocation.child", Kind: events.KindUnspecified, Payload: harbor}
		}(),
		"a telemetry event": func() *events.Event {
			return &events.Event{Topic: "probe.dispatched", Kind: events.KindTelemetry, Payload: harbor}
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			probe := &callAccountProbe{}
			e := NewExecutor(ExecutorOptions{StepRegistry: probe})
			defer e.Close()
			if _, err := e.ExecuteWithEvent(context.Background(), &Automation{Name: "probe: " + name, Steps: scheduledSteps("a")}, firedByEvent(ev), ev); err != nil {
				t.Fatal(err)
			}
			if got := probe.accounts["a"]; got != noCallAccount {
				t.Fatalf("the run acts in %q; nothing here is an account-scoped row saying so", got)
			}

			// And it leaves alone what the frame around it stated: a
			// sub-automation acts in its caller's account.
			inherited := &callAccountProbe{}
			child := NewExecutor(ExecutorOptions{StepRegistry: inherited})
			defer child.Close()
			ctx := auth.ContextWithCallAccount(context.Background(), "generalLedger")
			if _, err := child.ExecuteWithEvent(ctx, &Automation{Name: "probe, inherited: " + name, Steps: scheduledSteps("a")}, firedByEvent(ev), ev); err != nil {
				t.Fatal(err)
			}
			if got := inherited.accounts["a"]; got != "generalLedger" {
				t.Fatalf("the run acts in %q, want the account its caller was acting in (generalLedger)", got)
			}
		})
	}

	t.Run("a scheduled run has none", func(t *testing.T) {
		probe := &callAccountProbe{}
		e := NewExecutor(ExecutorOptions{StepRegistry: probe})
		defer e.Close()
		if _, err := e.Execute(context.Background(), &Automation{Name: "sweep", Steps: scheduledSteps("a")}, TriggeredBySchedule); err != nil {
			t.Fatal(err)
		}
		if got := probe.accounts["a"]; got != noCallAccount {
			t.Fatalf("a scheduled run acts in %q", got)
		}
	})
}

// A PAYLOAD A CALLER SUPPLIED PLACES NOTHING, however much it looks like a row's
// event. A caller's run hands the executor an event the caller wrote, topic and
// kind included, and the same rule that keeps such a run at client origin
// (ExecuteWithClientEvent) keeps it from choosing the account its rows are
// recorded in. The caller's own account is resolved from who they are.
func TestACallerSuppliedTriggerPlacesNothing(t *testing.T) {
	registerCallAccountConcepts(t)
	probe := &callAccountProbe{}
	e := NewExecutor(ExecutorOptions{StepRegistry: probe})
	defer e.Close()

	ev := callAccountNoteCreated(map[string]any{"accountId": "v1:accounts:account:harbor"})
	a := &Automation{Name: "onNote", Trusted: true, Steps: scheduledSteps("a")}
	if _, err := e.ExecuteWithClientEvent(context.Background(), a, "run:client", ev); err != nil {
		t.Fatal(err)
	}
	if got := probe.accounts["a"]; got != noCallAccount {
		t.Fatalf("a caller-supplied payload placed the run in %q", got)
	}

	// The control: the same automation and the same event, fired by the bus.
	if _, err := e.ExecuteWithEvent(context.Background(), &Automation{Name: "onNote-bus", Trusted: true, Steps: scheduledSteps("b")}, firedByEvent(ev), ev); err != nil {
		t.Fatal(err)
	}
	if got := probe.accounts["b"]; got != "harbor" {
		t.Fatalf("control: the bus-fired run acts in %q, want harbor", got)
	}
}

func scheduledSteps(ids ...string) []*Step {
	steps := make([]*Step, len(ids))
	for i, id := range ids {
		steps[i] = &Step{ID: id, Type: StepTypeFunction, Function: &FunctionStepConfig{Name: "q", Kind: "query"}}
	}
	return steps
}
