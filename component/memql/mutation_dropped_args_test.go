package memql

import (
	"testing"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

// loadTreeFunctions loads concepts + functions from the embedded DSL tree.
func loadTreeFunctions(t *testing.T) *FunctionRegistry {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	conceptRegistry := concept.DefaultRegistry()
	require.NotNil(t, conceptRegistry)

	fnRegistry := newFunctionRegistry()
	_, _, err := LoadUnifiedFunctions(nil, fnRegistry, conceptRegistry)
	require.NoError(t, err)
	return fnRegistry
}
