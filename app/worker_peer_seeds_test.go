package app

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/node"
)

// An entry MEMQL_WORKER_PEERS could not turn into a dial target used to vanish
// with no error, no warning and no peer, so a documented configuration
// silently did nothing. Every rejected entry must reach the operator at start.
func TestWorkerPeerSeeds_WarnsOnRejectedEntry(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	seeds := workerPeerSeeds("identty=identity:50051,identity=identity:50051,garbage", logger)

	if len(seeds) != 1 {
		t.Fatalf("expected 1 usable seed, got %d: %v", len(seeds), seeds)
	}
	if seeds[0].NodeType != node.NodeTypeIdentity {
		t.Errorf("expected the identity seed to survive, got %s", seeds[0].NodeType)
	}

	out := buf.String()
	if !strings.Contains(out, "MEMQL_WORKER_PEERS") {
		t.Errorf("warning should name the env var so an operator can find it: %q", out)
	}
	for _, want := range []string{"identty=identity:50051", "garbage"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the rejected entry %q in the log, got %q", want, out)
		}
	}
	if strings.Contains(out, "entry=identity=identity:50051") {
		t.Errorf("a usable entry must not be warned about: %q", out)
	}
}

// A valid seed survives the seed path end to end, quietly.
func TestWorkerPeerSeeds_AcceptsIdentitySeedQuietly(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	seeds := workerPeerSeeds("identity=identity:50051", logger)

	if len(seeds) != 1 || seeds[0].NodeType != node.NodeTypeIdentity {
		t.Fatalf("expected the identity seed to survive, got %v", seeds)
	}
	if buf.Len() != 0 {
		t.Errorf("expected no warnings for a valid seed, got %q", buf.String())
	}
}

func TestWorkerPeerSeeds_NilLoggerDoesNotPanic(t *testing.T) {
	if seeds := workerPeerSeeds("garbage", nil); len(seeds) != 0 {
		t.Errorf("expected no seeds, got %v", seeds)
	}
}
