package database

import "github.com/MemQL/Engine/component/memql"

// init self-registers the database integration as a plug-in. Always on:
// every node-type binary has the database integration available (even
// binaries that don't query a lot still need healthCheck/stats).
func init() {
	memql.RegisterPlugin("database", func(pctx memql.PluginContext) (memql.IntegrationProvider, error) {
		d := NewDatabaseIntegration(pctx.BunDB)
		d.Logger = pctx.Logger
		d.NodeID = pctx.NodeID
		return d, nil
	})
}
