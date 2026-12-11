package groups

// The groups plug-in (epic memql#5165).

import (
	"context"

	"github.com/MemQL/Engine/component/memql"
)

// NewForEngine builds the plug-in over a running engine, through the adapter
// below: the wiring a node's start-up gives it.
func NewForEngine(engine *memql.MemQLEngine, warn func(msg string, args ...any)) *Integration {
	return New(engineAdapter{engine}, warn)
}

// engineAccess is the one engine method this package uses.
type engineAccess interface {
	Execute(ctx context.Context, query string) (*memql.ExecuteResult, error)
}

// engineAdapter narrows the engine to the one method this package uses.
// Narrow deliberately: nothing here should be able to reach anything else of
// the engine.
type engineAdapter struct{ engine engineAccess }

func (a engineAdapter) Execute(ctx context.Context, query string) (any, error) {
	return a.engine.Execute(ctx, query)
}
