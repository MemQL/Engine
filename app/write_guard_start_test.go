package app

// write_guard_start_test.go -- a node does not start with an app's write
// guard for a concept it did not load. That guard would never run, so the
// writes it was written to refuse would be stored. See
// component/memql/write_guard.go.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	memoryNodesDatabase "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

func TestANodeDoesNotStartWithAWriteGuardForAConceptItDidNotLoad(t *testing.T) {
	const missing = "v1:guardapp:missing"
	memql.RegisterWriteGuard(missing, func(context.Context, *memql.GuardedWrite) error { return nil })
	t.Cleanup(func() { memql.UnregisterWriteGuard(missing) })

	var fatal string
	a := newApp(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", Overrides{
		FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			fatal = msg + " " + fmt.Sprint(args...)
		},
	})
	a.registry = guardStartRegistry{}
	a.checkWriteGuards()
	if !strings.Contains(fatal, "write guard") || !strings.Contains(fatal, missing) {
		t.Fatalf("the node started with a guard for %s, which it did not load; fatal: %q", missing, fatal)
	}

	// The break-glass that boots despite skipped concepts boots here too.
	fatal = ""
	t.Setenv(memql.AllowSkipsEnvVar, "1")
	a.checkWriteGuards()
	if fatal != "" {
		t.Fatalf("under %s the node refused to start: %s", memql.AllowSkipsEnvVar, fatal)
	}
}

func TestTheNodeChecksWriteGuardsOnceItsConceptsAreLoaded(t *testing.T) {
	src, err := os.ReadFile("database.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	at := strings.Index(body, "func (a *App) databaseAndConcepts()")
	if at < 0 {
		t.Fatal("database.go no longer defines databaseAndConcepts")
	}
	fn := body[at:]
	if end := strings.Index(fn, "\n}\n"); end > 0 {
		fn = fn[:end]
	}
	registry := strings.Index(fn, "a.registry = memoryNodesDatabase.DefaultRegistry()")
	check := strings.Index(fn, "a.checkWriteGuards()")
	if registry < 0 || check < registry {
		t.Fatalf("databaseAndConcepts must check the write guards after it sets the registry:\n%s", fn)
	}
}

// guardStartRegistry is a concept registry that holds no concept.
type guardStartRegistry struct{}

func (guardStartRegistry) Get(name string) (*memoryNodesDatabase.Concept, error) {
	return nil, fmt.Errorf("concept %q not found", name)
}

func (guardStartRegistry) List() []*memoryNodesDatabase.Concept { return nil }
