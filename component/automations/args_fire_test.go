package automations

// G1 (event-payload-binding ADR Decision 2, memql#2363) fire-time tests: the
// refusal path through the executor (the universal gate).

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/events"
)

// deployArgsSchema is the contract used across the fire tests: one required
// enum string plus an optional int.
func deployArgsSchema() *ArgsSchema {
	return &ArgsSchema{Fields: []*ArgsField{
		{Name: "environment", Type: "string", Optional: false, Enum: []any{"development", "staging", "production"}},
		{Name: "replicas", Type: "int", Optional: true},
	}}
}

func loggedExecutor(buf *bytes.Buffer, bus *events.Bus) *Executor {
	return NewExecutor(ExecutorOptions{Logger: capturingLogger(buf), EventBus: bus})
}

// A missing @required field refuses the run: status "skipped", zero steps,
// the skip counter increments, and the loud Warn names the field.
func TestExecuteWithEvent_RefusesMissingRequired(t *testing.T) {
	bus := events.NewBus()
	defer bus.Close()
	var buf bytes.Buffer
	exec := loggedExecutor(&buf, bus)

	auto := &Automation{
		Name:  "deployWithArgs",
		Args:  deployArgsSchema(),
		Steps: []*Step{{ID: "gate", Type: StepTypeFunction}},
	}
	ev := events.NewEvent("deploy.requested", events.KindNodeCreated, map[string]any{"replicas": 2})

	before := refusedFires.CountFor(auto.Name)
	result, err := exec.ExecuteWithEvent(context.Background(), auto, "test", &ev)
	if err != nil {
		t.Fatalf("ExecuteWithEvent error: %v", err)
	}
	if result.Status != "skipped" {
		t.Fatalf("status = %q, want skipped (missing @required must refuse before any step)", result.Status)
	}
	if len(result.Steps) != 0 {
		t.Errorf("expected 0 step results on refusal, got %d", len(result.Steps))
	}
	if got := refusedFires.CountFor(auto.Name) - before; got != 1 {
		t.Errorf("skip counter delta = %d, want 1", got)
	}
	logs := buf.String()
	if !strings.Contains(logs, "refused to fire") || !strings.Contains(logs, "environment") {
		t.Errorf("expected a loud Warn naming the failing field 'environment'; logs:\n%s", logs)
	}
}

func TestExecuteWithEvent_RefusesWrongType(t *testing.T) {
	bus := events.NewBus()
	defer bus.Close()
	var buf bytes.Buffer
	exec := loggedExecutor(&buf, bus)

	auto := &Automation{Name: "wrongType", Args: deployArgsSchema(), Steps: []*Step{{ID: "gate", Type: StepTypeFunction}}}
	ev := events.NewEvent("deploy.requested", events.KindNodeCreated,
		map[string]any{"environment": "staging", "replicas": "two"})

	before := refusedFires.CountFor(auto.Name)
	result, err := exec.ExecuteWithEvent(context.Background(), auto, "test", &ev)
	if err != nil {
		t.Fatalf("ExecuteWithEvent error: %v", err)
	}
	if result.Status != "skipped" {
		t.Fatalf("status = %q, want skipped (type mismatch must refuse)", result.Status)
	}
	if got := refusedFires.CountFor(auto.Name) - before; got != 1 {
		t.Errorf("skip counter delta = %d, want 1", got)
	}
	if !strings.Contains(buf.String(), "replicas") {
		t.Errorf("Warn must name the mistyped field 'replicas'; logs:\n%s", buf.String())
	}
}

func TestExecuteWithEvent_RefusesEnumViolation(t *testing.T) {
	bus := events.NewBus()
	defer bus.Close()
	var buf bytes.Buffer
	exec := loggedExecutor(&buf, bus)

	auto := &Automation{Name: "enumViol", Args: deployArgsSchema(), Steps: []*Step{{ID: "gate", Type: StepTypeFunction}}}
	ev := events.NewEvent("deploy.requested", events.KindNodeCreated, map[string]any{"environment": "qa"})

	before := refusedFires.CountFor(auto.Name)
	result, err := exec.ExecuteWithEvent(context.Background(), auto, "test", &ev)
	if err != nil {
		t.Fatalf("ExecuteWithEvent error: %v", err)
	}
	if result.Status != "skipped" {
		t.Fatalf("status = %q, want skipped (enum violation must refuse)", result.Status)
	}
	if got := refusedFires.CountFor(auto.Name) - before; got != 1 {
		t.Errorf("skip counter delta = %d, want 1", got)
	}
}

// A valid payload carrying UNDECLARED extra fields is NOT refused
// (tolerant-reader). A zero-step automation completes cleanly so the assertion
// does not depend on a wired step registry.
func TestExecuteWithEvent_ToleratesExtraFields(t *testing.T) {
	bus := events.NewBus()
	defer bus.Close()
	var buf bytes.Buffer
	exec := loggedExecutor(&buf, bus)

	auto := &Automation{Name: "tolerant", Args: deployArgsSchema()} // zero steps
	ev := events.NewEvent("deploy.requested", events.KindNodeCreated, map[string]any{
		"environment": "staging",
		"triggeredBy": "harbor", // undeclared -> tolerated
	})

	before := refusedFires.CountFor(auto.Name)
	result, err := exec.ExecuteWithEvent(context.Background(), auto, "test", &ev)
	if err != nil {
		t.Fatalf("ExecuteWithEvent error: %v", err)
	}
	if result.Status == "skipped" {
		t.Fatalf("status = skipped, but extra fields must be tolerated (not refused)")
	}
	if got := refusedFires.CountFor(auto.Name) - before; got != 0 {
		t.Errorf("skip counter delta = %d, want 0 (tolerant extras are not a refusal)", got)
	}
	if !strings.Contains(buf.String(), "undeclared payload fields ignored") {
		t.Errorf("expected a Debug note about ignored extra fields; logs:\n%s", buf.String())
	}
}
