package node

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/events"
)

func thinnedRow(concept, id string) events.Event {
	return events.Event{Topic: "graph.node.updated." + concept, Payload: map[string]any{"concept": concept, "id": id}}
}

// Thinning an oversized row is designed behaviour and is counted on
// memql_mesh_events_total{outcome="thinned"}. The line's job is to NAME the
// kind of row that is too heavy, which it does the first time this node meets
// it: one field that thins on every write of every row made 68 WARNs in one
// rollout window, and the thousandth line said what the first had.
func TestEventBridge_ThinningNamesEachKindOfRowOnce(t *testing.T) {
	logger, lines := newRecordingLogger()
	eb := &EventBridge{logger: logger}

	eb.noteThinned(thinnedRow("v1:accounts:account", "v1:accounts:account:a"), 168980, []string{"snapshot"})
	eb.noteThinned(thinnedRow("v1:accounts:account", "v1:accounts:account:b"), 170112, []string{"snapshot"})
	eb.noteThinned(thinnedRow("v1:accounts:account", "v1:accounts:account:c"), 169001, []string{"snapshot"})
	// A different kind of oversized row is news again.
	eb.noteThinned(thinnedRow("v1:cluster:node", "v1:cluster:node:x"), 300000, []string{"journal"})
	// So is the same concept losing a different field.
	eb.noteThinned(thinnedRow("v1:accounts:account", "v1:accounts:account:d"), 400000, []string{"snapshot", "report"})

	var levels []slog.Level
	for _, l := range lines() {
		if strings.HasPrefix(l.msg, "mesh: a row too large to broadcast") {
			levels = append(levels, l.level)
		}
	}
	want := []slog.Level{slog.LevelInfo, slog.LevelDebug, slog.LevelDebug, slog.LevelInfo, slog.LevelInfo}
	if len(levels) != len(want) {
		t.Fatalf("logged %d thinning lines, want %d: %v", len(levels), len(want), levels)
	}
	for i := range want {
		if levels[i] != want[i] {
			t.Errorf("line %d at %v, want %v (all: %v)", i, levels[i], want[i], levels)
		}
	}
}
