package identity

import (
	"github.com/MemQL/Engine/component/memql"
)

// init self-registers the identity integration as a plug-in. Always on.
func init() {
	memql.RegisterPlugin("identity", func(pctx memql.PluginContext) (memql.IntegrationProvider, error) {
		// The engine + DB are handed over so ownership transfer (memql#4838)
		// can enumerate declared concepts and write back through the engine.
		// The logger goes with them for the audit trail of a user edit.
		return NewIdentityIntegrationWithEngine(pctx.Engine, pctx.BunDB, pctx.Logger), nil
	})
}
