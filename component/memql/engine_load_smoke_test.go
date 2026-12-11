package memql

import (
	"io"
	"log/slog"
	"testing"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// TestEngineInitLoadsFullDSL is the engine-bootstrap smoke test.
//
// It loads the entire embedded DSL tree into the concept registry and runs
// the engine's Init path against it -- the SAME validation the cluster runs
// at startup (concept + relationship validation, the spec, shape, function,
// builtin and seed loaders, cross-registry CQS). No Postgres is required:
// Init's DSL load + validation is DB-free.
//
// The offline checks never spin up the engine against the loaded concept
// tree, so a validator that runs only at engine bootstrap -- the
// relationship-type validator, which refuses an unregistered relationship
// type -- is exercised nowhere else. A regression of that class crashes every
// node at boot; this test turns it into a unit-test failure instead.
func TestEngineInitLoadsFullDSL(t *testing.T) {
	// Load the unified domain-first tree (dsl/<domain>/concepts.memql), where
	// the concepts and their relationships live, as a node does before Init.
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts (dsl/ domain-first tree): %v", err)
	}

	registry := concept.DefaultRegistry()
	if registry == nil || len(registry.List()) == 0 {
		t.Fatal("concept registry is empty after LoadUnifiedConcepts; DSL tree did not load")
	}

	eng, err := New(nil)
	if err != nil {
		t.Fatalf("construct engine: %v", err)
	}
	// Quiet the boot: its own log lines are not what this test checks, so
	// keep only errors.
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))

	if err := eng.Init(registry); err != nil {
		t.Fatalf("engine.Init over the full DSL tree failed -- a DSL load/validation "+
			"regression that would crash the cluster at bootstrap: %v", err)
	}
}
