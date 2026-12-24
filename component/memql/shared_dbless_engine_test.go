package memql

import (
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// The package-shared DB-LESS engine: `LoadUnifiedConcepts(nil)` + `New(nil)` +
// `Init(registry)`, over the embedded tree, for a test that only wants to ASK
// the engine something. The boot is the expensive part of such a test -- it is
// Init, not the tree parse, that costs -- so a boot per test would be the bulk
// of this package's run time. sharedReadMergeEngine is the same arrangement
// for the DB-GATED boot.
//
// WHAT MAY BORROW THIS, AND WHAT MAY NOT. Exactly the rule sharedReadMergeEngine
// states: a test that only READS -- resolves a construct, inspects the
// registry, classifies a verb, asks what a relationship traverses to -- may
// borrow. A test that MUTATES engine or registry state must keep booting
// privately, and several deliberately do: a test that mounts overlay domains
// and restores the registry, one that loads deliberately-broken fixtures
// (strict_boot_gate_test.go), one that feeds Init a violating bundle. Each of those
// is a test ABOUT booting, so sharing one would remove the thing under test.
//
// NO DATABASE, DELIBERATELY. This engine is `New(nil)`. Nothing that borrows it
// touches a row, so it neither skips without a database nor consumes a
// connection -- which is also why these tests are not a db-gated concern at
// all.
var sharedDblessEngineState struct {
	once sync.Once
	// boots counts Once-body executions so the sharing can be asserted as a
	// NUMBER rather than inferred from wall time, exactly as its db sibling does.
	boots   int
	eng     *MemQLEngine
	bootErr error
}

// sharedDblessEngine returns the package-wide db-less engine, booting it on
// first use.
//
// LAZY, and the verdict is re-reported per caller: the Once body never touches
// a *testing.T, so a boot failure fails EVERY borrower with the same message
// rather than letting the first caller's t answer for the package and handing
// everyone after it a nil engine.
func sharedDblessEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	s := &sharedDblessEngineState
	s.once.Do(func() {
		s.boots++
		if _, err := LoadUnifiedConcepts(nil); err != nil {
			s.bootErr = fmt.Errorf("LoadUnifiedConcepts: %w", err)
			return
		}
		registry := concept.DefaultRegistry()
		if registry == nil || len(registry.List()) == 0 {
			s.bootErr = fmt.Errorf("concept registry empty after LoadUnifiedConcepts")
			return
		}
		eng, err := New(nil)
		if err != nil {
			s.bootErr = fmt.Errorf("New(nil): %w", err)
			return
		}
		// The boot's own log lines are not what any borrower checks.
		eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
		if err := eng.Init(registry); err != nil {
			s.bootErr = fmt.Errorf("Init: %w", err)
			return
		}
		s.eng = eng
	})
	if s.bootErr != nil {
		t.Fatalf("shared db-less engine did not boot: %v", s.bootErr)
	}
	return s.eng
}

// TestSharedDblessEngine_SharesOneBoot is the gate that keeps the saving.
//
// Asserted as a COUNT, not as wall time: a boot per borrower would still pass
// a duration threshold on a fast machine, and would show up only as the
// package slowly getting slower.
func TestSharedDblessEngine_SharesOneBoot(t *testing.T) {
	for i := 0; i < 3; i++ {
		if eng := sharedDblessEngine(t); eng == nil {
			t.Fatal("shared db-less engine is nil")
		}
	}
	if got := sharedDblessEngineState.boots; got != 1 {
		t.Errorf("the shared db-less engine booted %d times, want exactly 1: a boot per "+
			"borrower is the cost this engine is shared to avoid.", got)
	}
}
