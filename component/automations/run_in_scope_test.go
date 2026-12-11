package automations

import (
	"context"

	"github.com/MemQL/Engine/component/events"
)

// runInScope runs a compiled automation the one way the engine runs one
// until it has its event and schedule runner: through ExecuteInScope, as a
// callable template, with the event's payload as its arguments.
func runInScope(ctx context.Context, a *Automation, ev *events.Event, opts ExecutorOptions) (*AutomationExecution, error) {
	a.Template, a.Trigger, a.Schedule = true, nil, ""
	var args map[string]any
	if ev != nil {
		args = ev.Payload
	}
	return ExecuteInScope(ctx, a, args, opts)
}
