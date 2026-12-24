package memql

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/core/id"
)

// An event names the kind of its row, and whoever is told of it is judged by that kind's
// rule. A field of the row goes before a word of the event that is called the same, but
// not before that one.
func TestAnEventNamesTheKindOfItsRowWhateverTheRowHolds(t *testing.T) {
	event := map[string]any{"id": "v1:cluster:node:one", "nodeId": "v1:cluster:node:one", "nodeType": "object"}
	flattenOnto(event, map[string]any{"concept": "v1:cluster:nodeType", "nodeType": "bff", "address": "10.0.0.7:50051"}, "v1:cluster:node")
	require.Equal(t, map[string]any{
		"id": "v1:cluster:node:one", "nodeId": "v1:cluster:node:one",
		"concept": "v1:cluster:node", "nodeType": "bff", "address": "10.0.0.7:50051",
	}, event)
}

// Every event of a write goes by that: the one of the version that it lands, and the one
// that says of a change that it is one.
func TestEveryEventOfAWriteNamesTheKindOfItsRow(t *testing.T) {
	eng, _, ctx := readMergeTestEngine(t)
	ctx = theDeployment(ctx)
	bus := events.NewBus()
	eng.SetEventBus(bus)
	t.Cleanup(bus.Close)
	heard := make(chan events.Event, 16)
	t.Cleanup(bus.Subscribe("graph.node.#", func(ev events.Event) { heard <- ev }))
	announces := func(topics ...string) {
		t.Helper()
		var told []string
		for range topics {
			select {
			case ev := <-heard:
				kind, isRow := ev.RowConcept()
				require.True(t, isRow)
				require.Equal(t, "v1:cluster:node", kind, ev.Topic)
				require.Equal(t, "bff", ev.Payload["nodeType"], "%s: the field of the row", ev.Topic)
				told = append(told, ev.Topic)
			case <-time.After(10 * time.Second):
				t.Fatalf("told of %v, and not of all of %v", told, topics)
			}
		}
		require.ElementsMatch(t, topics, told)
	}

	node := "kind-" + id.NewShortId()
	runMutation(t, ctx, eng, "createNode", map[string]any{"id": node, "nodeType": "bff", "address": "10.0.0.7:50051", "health": "healthy"})
	announces("graph.node.created.v1:cluster:node")
	runMutation(t, ctx, eng, "updateNodeHealth", map[string]any{"id": node, "health": "degraded", "lastSeen": "2026-06-18T00:00:00Z"})
	announces("graph.node.created.v1:cluster:node", "graph.node.updated.v1:cluster:node")
}
