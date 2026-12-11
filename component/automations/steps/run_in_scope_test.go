package steps

import (
	"context"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/automations"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/memql"
)

// probeRowConcept is the concept of the rows a probe's query answers with.
const probeRowConcept = "v1:probe:row"

// runInScope runs a compiled automation the one way the engine runs one
// until it has its event and schedule runner: through ExecuteInScope, as a
// callable template, with the event's payload as its arguments.
func runInScope(ctx context.Context, a *automations.Automation, ev *events.Event, opts automations.ExecutorOptions) (*automations.AutomationExecution, error) {
	a.Template, a.Trigger, a.Schedule = true, nil, ""
	var args map[string]any
	if ev != nil {
		args = ev.Payload
	}
	return automations.ExecuteInScope(ctx, a, args, opts)
}

// stepResultFor is a probe answer as the engine hands a step its result: a
// query's rows (and a mutation's row) as a bundle, anything else as the
// flat output a builtin's or a logic's result carries.
func stepResultFor(kind string, answer any) any {
	var rows []any
	switch kind {
	case "query":
		rows = answer.([]any)
	case "mutation":
		rows = []any{answer}
	default:
		return memql.NewResultWithOutput(answer)
	}
	bundle := &memqlv1.GraphBundle{}
	for _, r := range rows {
		m := r.(map[string]any)
		payload, _ := structpb.NewStruct(m["payload"].(map[string]any))
		id := m["id"].(string)
		bundle.Nodes = append(bundle.Nodes, &memqlv1.MemoryNode{Id: id, Concept: probeRowConcept, Payload: payload})
		bundle.RootIds = append(bundle.RootIds, id)
	}
	return &memql.ExecuteResult{Bundle: bundle}
}
