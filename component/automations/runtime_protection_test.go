package automations

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/metrics"
)

func TestRowBudgetLimitsAndPrunes(t *testing.T) {
	now := time.Unix(100, 0)
	b := newTestBudget(0, 0, time.Minute, &now)
	b.perRowMax = 30
	for i := 0; i < 30; i++ {
		if ok, _, _ := b.admitRow("a", "row"); !ok {
			t.Fatal(i)
		}
	}
	if ok, dim, alert := b.admitRow("a", "row"); ok || dim != "per-row" || !alert {
		t.Fatalf("%v %s %v", ok, dim, alert)
	}
	if ok, dim, alert := b.admitRow("a", "row"); ok || dim != "per-row" || alert {
		t.Fatalf("repeat: %v %s %v", ok, dim, alert)
	}
	for i := 0; i < 100; i++ {
		b.admitRow("a", fmt.Sprint(i))
		if ok, _, _ := b.admitRow("a", ""); !ok {
			t.Fatal("non-row budget")
		}
	}
	now = now.Add(time.Minute)
	b.admitRow("a", "fresh")
	if len(b.perRow) != 1 {
		t.Fatal(len(b.perRow))
	}
}
func TestDedupClaimsInflightUntilReleased(t *testing.T) {
	d := newExecutionDedup(time.Hour)
	defer d.stop()
	if dup, _ := d.claimOrDuplicate("a", "key", "event1", "run1"); dup {
		t.Fatal("first")
	}
	if dup, echo := d.claimOrDuplicate("a", "key", "event1", "run2"); !dup || echo {
		t.Fatal("redelivery")
	}
	if dup, echo := d.claimOrDuplicate("a", "key", "event2", "run2"); !dup || !echo {
		t.Fatal("echo")
	}
	d.release("a", "key", "run2")
	if !d.isDuplicate("a", "key") {
		t.Fatal("non-owner released")
	}
	d.release("a", "key", "run1")
	if dup, _ := d.claimOrDuplicate("a", "key", "event1", "retry"); dup {
		t.Fatal("retry blocked")
	}
}

type blockingRuntimeRegistry struct {
	entered chan string
	finish  chan struct{}
}

func (p *blockingRuntimeRegistry) Execute(ctx context.Context, s *Step, _ *StepContext) (*StepResult, error) {
	p.entered <- s.ID
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.finish:
		return &StepResult{StepId: s.ID, Status: "completed"}, nil
	}
}
func TestModeExecutorSingleAndRestart(t *testing.T) {
	for _, kind := range []string{"single", "restart"} {
		t.Run(kind, func(t *testing.T) {
			p := &blockingRuntimeRegistry{make(chan string, 2), make(chan struct{})}
			e := NewExecutor(ExecutorOptions{StepRegistry: p})
			defer e.Close()
			a := causeProbeAutomation(t.Name())
			a.Mode = &ModeConfig{Kind: kind}
			done := make(chan *AutomationExecution, 2)
			go func() { run, _ := e.Execute(context.Background(), a, "manual"); done <- run }()
			<-p.entered
			before := metrics.AutomationLoopsStoppedValue(a.Name, metrics.LoopStopMode)
			if kind == "single" {
				run, err := e.Execute(context.Background(), a, "manual")
				if err != nil || run.Status != "skipped" {
					t.Fatalf("%+v %v", run, err)
				}
				if metrics.AutomationLoopsStoppedValue(a.Name, metrics.LoopStopMode) != before+1 {
					t.Fatal("mode counter")
				}
				close(p.finish)
				<-done
			} else {
				go func() { run, _ := e.Execute(context.Background(), a, "manual"); done <- run }()
				<-p.entered
				first := <-done
				if first.Status != "cancelled" {
					t.Fatal(first.Status)
				}
				close(p.finish)
				if second := <-done; second.Status != "completed" {
					t.Fatal(second.Status)
				}
			}
		})
	}
}

func TestRowBudgetExecutorCountsEveryRefusal(t *testing.T) {
	original := sharedAutomationBudget
	defer func() { sharedAutomationBudget = original }()
	now := time.Now()
	b := newTestBudget(0, 0, time.Minute, &now)
	b.perRowMax = 1
	sharedAutomationBudget = b
	p := &causeProbeRegistry{}
	e := NewExecutor(ExecutorOptions{StepRegistry: p})
	defer e.Close()
	a := causeProbeAutomation(t.Name())
	event := events.NewEvent("graph.node.updated.v1:t:x", events.KindNodeUpdated, map[string]any{"nodeId": "row"})
	before := metrics.AutomationLoopsStoppedValue(a.Name, metrics.LoopStopRowBudget)
	for i := 0; i < 3; i++ {
		run, err := e.ExecuteWithEvent(context.Background(), a, event.Topic, &event)
		if err != nil {
			t.Fatal(err)
		}
		want := "skipped"
		if i == 0 {
			want = "completed"
		}
		if run.Status != want {
			t.Fatal(run.Status)
		}
	}
	if metrics.AutomationLoopsStoppedValue(a.Name, metrics.LoopStopRowBudget) != before+2 {
		t.Fatal("row refusal count")
	}
	event.Topic = "custom.event"
	for i := 0; i < 3; i++ {
		run, err := e.ExecuteWithEvent(context.Background(), a, event.Topic, &event)
		if err != nil || run.Status != "completed" {
			t.Fatalf("non graph row: %+v %v", run, err)
		}
	}
}

func TestChainedEventUsesCompiledReads(t *testing.T) {
	a, err := NewLoader(LoaderOptions{}).CompileSource(`@trigger(event="node.updated", concept="v1:t:thing")
automation projectStatus {
  args {
    status string
  }
  value := args.status ?? ""
}`, "test:projectStatus")
	if err != nil {
		t.Fatal(err)
	}
	e := NewExecutor(ExecutorOptions{StepRegistry: &causeProbeRegistry{}, ChainTrackingEnabled: true, DedupEnabled: true})
	defer e.Close()
	fire := func(status, noise, chain string) string {
		t.Helper()
		ev := events.NewEvent(a.Trigger.Event, events.KindNodeUpdated, map[string]any{"nodeId": "one", "status": status, "noise": noise})
		if chain != "" {
			ev = ev.WithCause(events.Cause{CorrelationId: chain, Depth: 1})
		}
		run, err := e.ExecuteWithEvent(context.Background(), a, ev.Topic, &ev)
		if err != nil {
			t.Fatal(err)
		}
		return run.Status
	}
	for _, c := range []struct{ status, noise, chain, want string }{
		{"open", "one", "chain", "completed"},
		{"open", "two", "chain", "skipped"},
		{"closed", "two", "chain", "completed"},
		{"open", "two", "other-chain", "completed"},
		{"open", "three", "", "completed"},
		{"open", "four", "", "completed"},
	} {
		if got := fire(c.status, c.noise, c.chain); got != c.want {
			t.Fatalf("status=%q, noise=%q, chain=%q: got %q, want %q", c.status, c.noise, c.chain, got, c.want)
		}
	}
}

func TestReadsProjectionIsConservative(t *testing.T) {
	source := registrySource{reg: Registry{"write": {ConstructKind: ConstructMutation}, "read": {ConstructKind: ConstructQuery}}}
	a := &Automation{Name: "projection", Trigger: &TriggerConfig{Filter: "row => row.status != \"done\""}, Steps: []*Step{{ID: "write", Type: StepTypeFunction, Function: &FunctionStepConfig{Name: "write", Kind: "mutation", Args: map[string]any{"x": map[string]any{"$expr": "event.payload.value"}}}}}}
	if err := PrepareExpressions(a); err != nil {
		t.Fatal(err)
	}
	fields := computeReads(a, source)
	if fmt.Sprint(fields) != "[id nodeId status value]" {
		t.Fatal(fields)
	}
	a.Steps[0].Function.Name = "read"
	if computeReads(a, source) != nil {
		t.Fatal("storage query narrowed")
	}
}

func TestReadsRejectAmbientExpressions(t *testing.T) {
	source := registrySource{reg: Registry{}}
	for _, expr := range []string{`now`, `config`, `partition`, `var("x")`, `systemVar("x")`, `secret("x")`, `systemSecret("x")`} {
		t.Run(expr, func(t *testing.T) {
			a := &Automation{Name: "ambient", Steps: []*Step{{ID: "value", Type: StepTypeExpression, Expression: expr}}}
			if err := PrepareExpressions(a); err != nil {
				t.Fatal(err)
			}
			if got := computeReads(a, source); got != nil {
				t.Fatalf("ambient %s narrowed to %v", expr, got)
			}
		})
	}
}

func TestRawTopicUsesReadProjectionButRetainsImpureClock(t *testing.T) {
	a := &Automation{Name: "raw", Reads: []string{"status"}}
	ev := events.NewEvent("raw.topic", events.KindUnspecified, map[string]any{"status": "open", "noise": 1, "createdAt": "first"})
	first := chainEventData(&ev, a, events.Cause{CorrelationId: "chain", Depth: 2})
	ev.Payload["noise"] = 2
	second := chainEventData(&ev, a, events.Cause{CorrelationId: "chain", Depth: 2})
	if ComputeInitialChainHead(a.Name, "event", first, "") != ComputeInitialChainHead(a.Name, "event", second, "") {
		t.Fatal("raw payload ignored its read projection")
	}
	a.Reads = nil
	if got := chainEventData(&ev, a, events.Cause{CorrelationId: "chain", Depth: 2})["payload"].(map[string]any)["createdAt"]; got != "first" {
		t.Fatalf("raw createdAt was stripped: %v", got)
	}
}
