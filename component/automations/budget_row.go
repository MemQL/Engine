package automations

import (
	"strings"

	"github.com/MemQL/Engine/component/events"
)

func budgetRowId(ev *events.Event) string {
	if ev == nil || !strings.HasPrefix(ev.Topic, "graph.node.") {
		return ""
	}
	// Mutation events flatten business payload fields, so nodeId can name
	// another node; id is the graph record being changed.
	if id, ok := ev.Payload["id"].(string); ok && id != "" {
		return id
	}
	id, _ := ev.Payload["nodeId"].(string)
	return id
}
