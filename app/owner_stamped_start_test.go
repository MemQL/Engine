package app

// owner_stamped_start_test.go -- a node does not start with a concept
// registered as keeping its rows' owner when it did not load that concept. A
// misspelt registration would protect nothing: a transfer would move the rows
// it was written to keep. See component/memql/owner_stamped_at_birth.go.

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/memql"
)

func TestANodeDoesNotStartWithAnOwnerStampedAtBirthForAConceptItDidNotLoad(t *testing.T) {
	const missing = "v1:stampapp:missing"
	memql.RegisterOwnerStampedAtBirth(missing, "a row of it is one person's, and stays theirs")
	t.Cleanup(func() { memql.UnregisterOwnerStampedAtBirth(missing) })

	var fatal string
	a := newApp(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", Overrides{
		FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			fatal = msg + " " + fmt.Sprint(args...)
		},
	})
	a.registry = guardStartRegistry{}
	a.checkOwnersStampedAtBirth()
	if !strings.Contains(fatal, "keeps its rows' owner") || !strings.Contains(fatal, missing) {
		t.Fatalf("the node started with %s registered, which it did not load; fatal: %q", missing, fatal)
	}

	// The break-glass that boots despite skipped concepts boots here too.
	fatal = ""
	t.Setenv(memql.AllowSkipsEnvVar, "1")
	a.checkOwnersStampedAtBirth()
	if fatal != "" {
		t.Fatalf("under %s the node refused to start: %s", memql.AllowSkipsEnvVar, fatal)
	}
}

func TestTheNodeChecksOwnersStampedAtBirthOnceItsConceptsAreLoaded(t *testing.T) {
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
	check := strings.Index(fn, "a.checkOwnersStampedAtBirth()")
	if registry < 0 || check < registry {
		t.Fatalf("databaseAndConcepts must check the owners stamped at birth after it sets the registry:\n%s", fn)
	}
}
