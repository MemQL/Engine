package automations

import (
	"context"
	"fmt"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/metrics"
	"testing"
	"time"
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
