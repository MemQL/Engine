package node

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/events"
)

// A BFF writes a row locally; its sibling replicas hear it through their own
// buses and the real NodeService transport, with no shared subscriptions.
func TestRowDeliverySurvivesSubscriptionChurnOnEveryReplica(t *testing.T) {
	m := newWireMesh(t)
	m.node("bff-a", NodeTypeBFF)
	m.node("bff-b", NodeTypeBFF)
	m.node("bff-c", NodeTypeBFF)
	m.dials("bff-a", "bff-b", "bff-c")
	m.start()
	m.awaitLinks()

	const topic = "graph.node.created.v1:identity:group"
	counts := map[string]*atomic.Int32{}
	for _, id := range []string{"bff-b", "bff-c"} {
		n := &atomic.Int32{}
		counts[id] = n
		t.Cleanup(m.nodes[id].bus.Subscribe(topic, func(event events.Event) {
			if event.Payload["id"] == "v1:identity:group:after-churn" {
				n.Add(1)
			}
		}))
	}
	for _, replica := range m.nodes {
		for range 2 * 26 * 10 * 26 {
			unsubscribe := replica.bus.Subscribe("graph.node.created.v1:cluster:node", func(events.Event) {})
			unsubscribe()
		}
	}
	m.nodes["bff-a"].bus.Publish(events.NewEvent(topic, events.KindNodeCreated,
		map[string]any{"id": "v1:identity:group:after-churn"}))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if counts["bff-b"].Load() == 1 && counts["bff-c"].Load() == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	for id, n := range counts {
		if got := n.Load(); got != 1 {
			t.Errorf("%s received %d group events after subscription churn, want 1", id, got)
		}
	}
}
