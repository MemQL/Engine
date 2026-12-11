package timeutil

import "github.com/MemQL/Engine/component/memql"

// init self-registers the timeutil integration as a core plug-in.
// Always on: stateless, no external dependencies, and the builtin it
// serves is declared in the DSL every node-type binary loads.
func init() {
	memql.RegisterPlugin("timeutil", func(pctx memql.PluginContext) (memql.IntegrationProvider, error) {
		return NewIntegration(), nil
	})
}
