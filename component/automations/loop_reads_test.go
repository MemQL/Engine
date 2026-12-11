package automations

import (
	"context"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/events"
)

func TestChainReadsStoredRowWhenEnvelopeShadowsItsField(t *testing.T) {
	a := graphAutomation(t, `@trigger(event="node.updated", concept="v1:t:thing")
@filter(row => row.oldStatus == "current")
automation compareStatus {
  publish "queue.ready" {}
}`)
	a.Reads = computeReads(a, fakeSource{})
	makeEvent := func(stored string) *events.Event {
		ev := events.NewEvent(a.Trigger.Event, events.KindNodeUpdated, map[string]any{
			"nodeId": "thing", "oldStatus": "previous",
			"payload": map[string]any{"oldStatus": stored},
		})
		return &ev
	}
	first, second := makeEvent("current"), makeEvent("other")
	for _, c := range []struct {
		event *events.Event
		want  bool
	}{{first, true}, {second, false}} {
		got, err := evaluateTriggerFilter(a, c.event, nil)
		if err != nil || got != c.want {
			t.Fatalf("filter = %v, %v; want %v", got, err, c.want)
		}
	}
	if chainReadHead(a, first) == chainReadHead(a, second) {
		t.Fatal("distinct stored values shared a chain head because their envelope had the same oldStatus")
	}
}

func chainReadHead(a *Automation, ev *events.Event) string {
	return ComputeInitialChainHead(a.Name, "event", chainEventData(ev, a, events.Cause{CorrelationId: "chain", Depth: 2}), "")
}

func TestChainReadsNestedFieldAndWholePayload(t *testing.T) {
	for _, c := range []struct {
		name, expression string
		whole            bool
	}{
		{"nested field", "event.payload.settings.label", false},
		{"whole payload", "event.payload", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := &Automation{
				Name:    "describe",
				Trigger: &TriggerConfig{Event: "queue.ready"},
				Steps:   []*Step{{ID: "value", Type: StepTypeExpression, Expression: c.expression}},
			}
			if err := PrepareExpressions(a); err != nil {
				t.Fatal(err)
			}
			a.Reads = computeReads(a, fakeSource{})
			if (a.Reads == nil) != c.whole {
				t.Fatalf("reads = %v, want whole payload %t", a.Reads, c.whole)
			}
			makeHead := func(payload map[string]any) string {
				ev := events.NewEvent(a.Trigger.Event, events.KindUnspecified, payload)
				return chainReadHead(a, &ev)
			}
			absent := makeHead(map[string]any{})
			explicitNull := makeHead(map[string]any{"settings": nil})
			if absent == explicitNull {
				t.Fatal("missing settings and explicit null shared a chain head")
			}
			field := func(label, noise string) string {
				return makeHead(map[string]any{"settings": map[string]any{"label": label}, "noise": noise})
			}
			if field("one", "x") == field("two", "x") {
				t.Fatal("changed nested field shared a chain head")
			}
			if (field("one", "x") != field("one", "y")) != c.whole {
				t.Fatal("unrelated change should only affect a whole-payload read")
			}
		})
	}
}

func TestChainReadsRowColumnFromItsEnvelopeKey(t *testing.T) {
	for _, c := range []struct{ field, key, first, second string }{
		{"CreatedAt", "createdAt", "2026-01-01T12:00:00Z", "2026-01-01T12:00:01Z"},
		{"type", "nodeType", "instance", "concept"},
		{"createdBy", "actor", "user-one", "user-two"},
		{"CreatedBy", "metadata.actor", "user-one", "user-two"},
	} {
		t.Run(c.field, func(t *testing.T) {
			a := graphAutomation(t, "@trigger(event=\"node.updated\", concept=\"v1:t:thing\")\n@filter(row => row."+c.field+" == \""+c.first+"\")\nautomation watch {\n  publish \"queue.ready\" {}\n}")
			a.Reads = computeReads(a, fakeSource{})
			makeEvent := func(value string) *events.Event {
				ev := events.NewEvent(a.Trigger.Event, events.KindNodeUpdated, map[string]any{"nodeId": "one", "payload": map[string]any{}, c.key: value})
				if c.key == "metadata.actor" {
					delete(ev.Payload, c.key)
					ev.Payload["actor"] = "stored value"
					ev = ev.WithMetadata("actor", value)
				}
				return &ev
			}
			first, second := makeEvent(c.first), makeEvent(c.second)
			match, err := evaluateTriggerFilter(a, first, nil)
			if err != nil || !match {
				t.Fatalf("first filter = %v, %v", match, err)
			}
			match, err = evaluateTriggerFilter(a, second, nil)
			if err != nil || match {
				t.Fatalf("second filter = %v, %v", match, err)
			}
			if chainReadHead(a, first) == chainReadHead(a, second) {
				t.Fatalf("changes to row.%s via %s were lost; reads = %v", c.field, c.key, a.Reads)
			}
		})
	}
}

func TestOnlyAChainedRowClockReadUsesTheEventTime(t *testing.T) {
	const clockFilter = `row => row.createdAt >= "2026-01-01T12:00:01Z"`
	for _, tc := range []struct {
		name, filter                     string
		child, storedTime, wantDifferent bool
	}{
		{"row time comes from event", clockFilter, true, false, true},
		{"stored time wins", clockFilter, true, true, false},
		{"root clock remains excluded", clockFilter, false, false, false},
		{"unobserved clock stays out", `row => row.status == "open"`, true, false, false},
		{"payload time is not row time", `row => args.createdAt == nil`, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := graphAutomation(t, "@trigger(event=\"node.updated\", concept=\"v1:t:thing\")\n@filter("+tc.filter+")\nautomation observe {\n  args {\n    createdAt string\n  }\n  publish \"queue.ready\" {}\n}")
			a.Reads = computeReads(a, fakeSource{})
			early := events.NewEvent(a.Trigger.Event, events.KindNodeUpdated, map[string]any{"nodeId": "one", "status": "open", "payload": map[string]any{"status": "open"}})
			early.Timestamp = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			if tc.storedTime {
				early.Payload["createdAt"] = early.Timestamp.Format(time.RFC3339Nano)
			}
			if tc.child {
				early = early.WithCause(events.Cause{Depth: 1, CorrelationId: "siblings"})
			}
			late := early
			late.Timestamp = early.Timestamp.Add(time.Second)
			if tc.filter == clockFilter && !tc.storedTime {
				for _, c := range []struct {
					ev   *events.Event
					want bool
				}{{&early, false}, {&late, true}} {
					got, err := evaluateTriggerFilter(a, c.ev, nil)
					if err != nil || got != c.want {
						t.Fatalf("row filter = %v, %v; want %v", got, err, c.want)
					}
				}
			}
			executor := NewExecutor(ExecutorOptions{ChainTrackingEnabled: true, StepRegistry: &causeProbeRegistry{}})
			defer executor.Close()
			head := func(ev *events.Event) string {
				run, err := executor.ExecuteWithEvent(context.Background(), a, ev.Topic, ev)
				if err != nil || run.InitialChainHead == "" {
					t.Fatalf("missing chain head: %+v, %v", run, err)
				}
				return run.InitialChainHead
			}
			if (head(&early) != head(&late)) != tc.wantDifferent {
				t.Fatalf("want changed key %t", tc.wantDifferent)
			}
		})
	}
}
