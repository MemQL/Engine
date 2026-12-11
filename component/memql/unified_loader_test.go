package memql

import (
	"log/slog"
	"os"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// TestLoadUnifiedConcepts_RegistersFromNewTree verifies the unified
// concept loader runs and registers concepts from the tree: the wiring works
// (>0 concepts registered, no fatal errors). It asserts the wiring, not
// coverage; the loader reads each concept block on its own
// (concepts_only_extractor.go), so a file that also declares queries,
// mutations or shapes cannot hide its concepts.
func TestLoadUnifiedConcepts_RegistersFromNewTree(t *testing.T) {
	// An error-only logger keeps the loader's own lines out of the test
	// output.
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	count, err := LoadUnifiedConcepts(logger)
	if err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	if count == 0 {
		t.Fatal("loader registered 0 concepts; the tree declares concepts")
	}
	t.Logf("registered %d concepts from unified tree", count)

	// The concepts land in the registry the engine reads.
	concepts := memoryNodes.List()
	if len(concepts) == 0 {
		t.Fatal("expected at least one concept in the registry after LoadUnifiedConcepts")
	}
}
