package automations

import (
	"maps"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// toldTo is an event as this automation is told of it. The Engine's own and those of a compiled
// app have it whole. For any other, which people write, what the server keeps of a row for
// itself (memql.KeptOnServer) is taken out, before its filter and its steps see it.
func toldTo(a *Automation, event *events.Event) *events.Event {
	if a == nil || event == nil || a.Source == memqldsl.SourceEngine || a.Source == memqldsl.SourcePack {
		return event
	}
	concept, isRow := event.RowConcept()
	if !isRow || len(memql.KeptOnServer(concept)) == 0 {
		return event
	}
	told := event.Clone()
	if row, is := told.Payload["payload"].(map[string]any); is {
		told.Payload["payload"] = maps.Clone(row)
	}
	memql.WithoutWhatIsKept(concept, told.Payload)
	return &told
}
