package memql

import (
	"io"
	"log/slog"
	"testing"
)

// newQuietEngine builds an engine with an error-only discard logger --
// with no DB + no seeded secrets the provider loader WARNs once per
// provider (auth falls back to OS env), which is expected here and not
// what these tests assert.
func newQuietEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	eng, err := New(nil)
	if err != nil {
		t.Fatalf("construct engine: %v", err)
	}
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	return eng
}
