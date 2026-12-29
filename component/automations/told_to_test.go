package automations

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/events"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// eventProbe keeps the event that a step is given.
type eventProbe struct{ given []map[string]any }

func (p *eventProbe) Execute(_ context.Context, s *Step, in *StepContext) (*StepResult, error) {
	p.given = append(p.given, in.TriggeringEvent.Payload)
	return &StepResult{StepId: s.ID, Status: "completed"}, nil
}

// WHAT THE SERVER KEEPS OF A ROW is in no event for an automation that people write: not for its
// filter, and not for its steps. The Engine's own and an app's have it.
func TestAnAutomationThatPeopleWriteIsNotToldWhatIsKept(t *testing.T) {
	for source, told := range map[memqldsl.Source]bool{memqldsl.SourceEngine: true, memqldsl.SourcePack: true, memqldsl.SourceRuntime: false, memqldsl.SourceUnknown: false} {
		for concept, field := range map[string]string{"v1:identity:user": "broughtInBy", "v1:identity:groupMembership": "removedBy"} {
			for _, filter := range []string{"", `row => row.` + field + ` == "somebody"`} {
				bus := events.NewBus()
				var buf bytes.Buffer
				s, probe := newMinimalScheduler(&buf, bus), &eventProbe{}
				s.eventExecutor = NewExecutor(ExecutorOptions{Logger: s.logger, EventBus: bus, StepRegistry: probe})
				a := &Automation{Name: "watches", Source: source, Trigger: &TriggerConfig{Event: "graph.node.created", Filter: filter}, Steps: []*Step{{ID: "one"}}}
				require.NoError(t, s.subscribeToEventTrigger(a))
				row := map[string]any{"status": "active", field: "somebody"}
				payload := map[string]any{"concept": concept, "id": "one", "status": "active", field: "somebody", "payload": row}
				bus.PublishSync(events.NewEvent("graph.node.created", events.KindNodeCreated, payload))
				bus.Close()

				assert.Equal(t, "somebody", row[field], "the event itself is as it was")
				assert.Equal(t, "somebody", payload[field])
				if filter != "" && !told {
					assert.Empty(t, probe.given, "%s, %s: %s", source, field, buf.String())
					continue
				}
				require.Len(t, probe.given, 1, "%s, %s: %s", source, field, buf.String())
				is := probe.given[0]
				assert.Equal(t, "active", is["status"])
				if told {
					assert.Equal(t, "somebody", is[field])
				} else {
					assert.NotContains(t, is, field)
					assert.NotContains(t, is["payload"], field)
				}
			}
		}
	}
}
