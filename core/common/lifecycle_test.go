package common

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// A node stops what reads its database before it closes the pool, and everything
// after that, so an ordinary stop comes by twice. The log says so and does not warn.
func TestAStopOfWhatHasEndedIsNoWarning(t *testing.T) {
	var l Lifecycle
	untilStopped := func(ctx context.Context, _ func()) error { <-ctx.Done(); return nil }
	if err := l.Start(t.Context(), nil, LifecycleHooks{Run: untilStopped}); err != nil {
		t.Fatal(err)
	}
	if err := l.Stop(t.Context(), nil); err != nil {
		t.Fatal(err)
	}

	var log strings.Builder
	if err := l.Stop(t.Context(), slog.New(slog.NewTextHandler(&log, nil))); !errors.Is(err, ErrLifecycleNotRunning) {
		t.Errorf("a stop that found nothing to stop answered %v", err)
	}
	if want := `level=INFO msg="stop skipped; not running"`; !strings.Contains(log.String(), want) {
		t.Errorf("the log says %q, want %s", log.String(), want)
	}
}
