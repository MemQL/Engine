package app

import (
	"context"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/memql"
)

// materializePlugins iterates the registrations made at init time via
// memql.RegisterPlugin / RegisterPluginForContract and materializes each one
// with a live PluginContext. Each registrant's IntegrationProvider is then
// registered with the engine, making its capabilities callable from the DSL.
//
// A factory returning an error is a fatal startup error: registrants that can
// run in degraded mode should return an instance that no-ops instead, so the
// node still starts.
func (a *App) materializePlugins() {
	plugins := memql.RegisteredPlugins()
	if len(plugins) == 0 {
		return
	}

	pctx := a.pluginContext()
	for _, p := range plugins {
		// Reject a plug-in built against an incompatible contract version
		// before materializing it: a stale plug-in fails loudly here instead
		// of binding against a contract it was not built for.
		if err := p.ValidateContract(); err != nil {
			a.fatal("plug-in contract incompatible", "plugin", p.Name, "error", err)
		}
		prov, err := p.Factory(pctx)
		if err != nil {
			a.fatal("plug-in factory failed", "plugin", p.Name, "error", err)
		}
		if prov == nil {
			// (nil, nil) is the documented opt-out: the plug-in is compiled
			// in but its dependencies are not satisfied in this environment.
			// The factory logs its own warning if the opt-out is worth one.
			a.Logger.Info("plug-in opted out", "plugin", p.Name)
			continue
		}
		if err := a.engine.RegisterIntegration(prov); err != nil {
			a.fatal("plug-in registration failed", "plugin", p.Name, "error", err)
		}
		a.Logger.Info("plug-in registered", "plugin", p.Name)
	}
}

// pluginContext builds the narrow surface every registrant receives. All
// callbacks are lazy, so a plug-in observes live state even if it stashes the
// context.
func (a *App) pluginContext() memql.PluginContext {
	return memql.PluginContext{
		Logger: a.Logger,
		NodeID: func() string {
			if a.nodeIdentity == nil {
				return ""
			}
			return a.nodeIdentity.ID
		},
		Concepts:          a.engine.Concepts(),
		InvalidateConcept: a.engine.InvalidateCacheForConcept,
		Engine:            a.engine,
		BunDB: func() *bun.DB {
			if a.db == nil {
				return nil
			}
			return a.db.BunDB()
		},
		DirectBunDB: a.directDBGetter(),
		// The pool write gates run on: not the request pool above.
		GateDB: a.gateDBGetter(),
		// The long-statement session: not any pool above, whose statement
		// and read deadlines would end it part-way.
		OpenMaintenanceSession: a.maintenanceSessionOpener(),
		ResolvePartitionFromContext: func(ctx context.Context) string {
			return a.engine.ResolvePartitionFromContext(ctx)
		},
		ResolveVariable: func(ctx context.Context, name string) (string, error) {
			return a.engine.ResolveVariable(ctx, name)
		},
		ResolveSystemVariable: func(ctx context.Context, name string) (string, error) {
			return a.engine.ResolveSystemVariable(ctx, name)
		},
		ResolveSecret: func(ctx context.Context, name string) (string, error) {
			return a.engine.ResolveSecret(ctx, name)
		},
		ResolveSystemSecret: func(ctx context.Context, name string) (string, error) {
			return a.engine.ResolveSystemSecret(ctx, name)
		},
		AdmitSourceRow: memql.AdmitSourceRow,
	}
}
