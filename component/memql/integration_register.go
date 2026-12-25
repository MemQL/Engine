package memql

import "fmt"

// RegisterIntegration registers an IntegrationProvider, making its capabilities
// callable as builtin functions from the MemQL DSL. This is safe to call after
// engine startup.
//
// Each capability is injected into the builtin executor handler map under a
// fully-qualified name: integration.<integrationName>.<capabilityName>.
// Corresponding .memql builtin definitions with matching @executor values
// make these capabilities discoverable and callable from the DSL.
func (e *MemQLEngine) RegisterIntegration(provider IntegrationProvider) error {
	if err := e.integrations.Register(provider); err != nil {
		return err
	}

	// Ensure the builtin executor handler map is initialized.
	if e.builtinExecutorHandlers == nil {
		if err := e.initBuiltinExecutorHandlers(); err != nil {
			return fmt.Errorf("init builtin handlers: %w", err)
		}
	}

	// Inject each capability handler into the dispatch map and record
	// its PreserveOrder flag so the dispatch path can stamp monotonic
	// timestamps when the handler returns a pre-ordered slice, and its
	// Outlasts flag so that the dispatch path asks about its caller.
	if e.builtinPreserveOrder == nil {
		e.builtinPreserveOrder = make(map[string]bool)
	}
	if e.builtinOutlasts == nil {
		e.builtinOutlasts = make(map[string]bool)
	}
	for _, cap := range provider.Capabilities() {
		fqn := qualifiedCapabilityName(provider.IntegrationName(), cap.Name)
		e.builtinExecutorHandlers[fqn] = cap.Handler
		if cap.PreserveOrder {
			e.builtinPreserveOrder[fqn] = true
		}
		if cap.Outlasts {
			e.builtinOutlasts[fqn] = true
		}
	}

	return nil
}
