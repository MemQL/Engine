package groups

// The groups plug-in.
//
// Registered on EVERY node type: the concepts and their queries load
// everywhere anyway, and the caller-facing verbs are reached from whichever
// node serves a client's connection. Gating the registration by build tag
// would make a verb's availability depend on which replica a stream happened
// to land on.

import (
	"context"

	"github.com/MemQL/Engine/component/memql"
)

func init() {
	memql.RegisterPlugin("groups", func(pctx memql.PluginContext) (memql.IntegrationProvider, error) {
		warn := func(msg string, args ...any) {}
		if pctx.Logger != nil {
			logger := pctx.Logger
			warn = func(msg string, args ...any) { logger.Warn(msg, args...) }
		}
		return New(engineAdapter{pctx.Engine}, warn), nil
	})
}

// engineAdapter narrows IntegrationEngineAccess to the one method this package
// uses. Narrow deliberately: nothing here should be able to reach anything
// else of the engine.
type engineAdapter struct{ engine memql.IntegrationEngineAccess }

func (a engineAdapter) Execute(ctx context.Context, query string) (any, error) {
	return a.engine.Execute(ctx, query)
}
