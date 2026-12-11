package memql

import (
	"log/slog"
	"os"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// TestLoadUnifiedFunctions_RegistersFromNewTree verifies the unified
// function loader extracts function slices from the tree's domain files
// and registers them through the per-construct parse pipeline.
func TestLoadUnifiedFunctions_RegistersFromNewTree(t *testing.T) {
	// Concepts load first, so each construct's concept binding resolves.
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	if _, err := LoadUnifiedConcepts(logger); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}

	registry := newFunctionRegistry()
	total, counts, err := LoadUnifiedFunctions(logger, registry, memoryNodes.DefaultRegistry())
	if err != nil {
		t.Fatalf("LoadUnifiedFunctions: %v", err)
	}
	if total == 0 {
		t.Fatal("loader registered 0 functions; expected dozens")
	}
	t.Logf("registered %d functions from unified tree: %v", total, counts)
}
