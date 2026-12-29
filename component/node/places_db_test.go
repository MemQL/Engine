package node

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// A NODE SAYS HOW IT DECIDES, with what else it says of itself, and names in its log each
// other node that decides differently, once. One of a version that says nothing is unknown,
// and so is one that has stopped or was not heard of for a while. None is refused anything.
func TestNodesThatDecideDifferentlyAreNamedOnce(t *testing.T) {
	ctx := context.Background()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(ctx); err != nil {
		dbtest.Unreachable(t, "how nodes decide", dbtest.DSN(), err)
		return
	}
	_, err := memqlengine.LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	engine, err := memqlengine.New(db)
	require.NoError(t, err)
	engine.Logger = testLogger()
	require.NoError(t, engine.Init(memorynodes.DefaultRegistry()))
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept = 'v1:cluster:node' AND id LIKE 'v1:cluster:node:decides-%'`)
	})

	var log bytes.Buffer
	node := func(name string) *SelfStatusWriter {
		lifecycle := NewNodeLifecycle()
		require.NoError(t, lifecycle.MarkReady())
		w := NewSelfStatusWriter(&Identity{ID: "decides-" + name, Type: NodeTypeBFF, Address: name + ":50062"}, lifecycle, engine, slog.New(slog.NewTextHandler(&log, nil)))
		w.SetMeshReporter(func() MeshReport { return MeshReport{Since: time.Now()} })
		return w
	}
	says := func(w *SelfStatusWriter, places bool) {
		t.Helper()
		defer auth.SetPlacesDecide(places)()
		require.NoError(t, w.refresh(ctx))
	}
	// named is what the log says of the others since it was asked last.
	named := func() (lines []string) {
		for _, line := range strings.Split(log.String(), "\n") {
			if strings.Contains(line, "decides differently") {
				lines = append(lines, line)
			}
		}
		log.Reset()
		return lines
	}
	here, other, older := node("here"), node("other"), node("older")

	// Only what was stored of late is read: a row of an hour ago is no node that is there.
	_, err = db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, concept, type, schema, payload, metadata, provenance, "createdBy", "createdAt") VALUES ('v1:cluster:node:decides-long-ago', 'v1:cluster:node', 'object', '{}', ?::jsonb, '{}', '{}', 'test', now() - interval '1 hour')`,
		fmt.Sprintf(`{"nodeType": "bff", "address": "a:1", "health": "healthy", "lastSeen": %q, "mesh": {"places": "off"}}`, time.Now().UTC().Format(time.RFC3339)))
	require.NoError(t, err)
	says(here, true)
	says(other, true)
	call, err := buildUpdateNodeHealthCall(older.nodeID, older.nodeType, older.address, "healthy", time.Now().UTC().Format(time.RFC3339), map[string]any{"receives": true})
	require.NoError(t, err)
	require.NoError(t, older.writer.persistHealthTransition(systemWriteContext(ctx), call, older.nodeID, older.nodeType, older.address, "healthy", time.Now().UTC().Format(time.RFC3339)))
	says(here, true)
	require.Empty(t, named(), "they agree, and one says nothing")

	says(other, false)
	lines := named()
	require.Len(t, lines, 1, "the one that changed names the one that did not, and not the older one")
	for _, part := range []string{"level=WARN", auth.PlacesEnv, "node=decides-here", "there=on", "here=off"} {
		require.Contains(t, lines[0], part)
	}
	says(here, true)
	says(here, true)
	says(other, false)
	lines = named()
	require.Len(t, lines, 1, "each says it once")
	require.Contains(t, lines[0], "node=decides-other there=off here=on")

	says(other, true)
	says(here, true)
	require.Empty(t, named())
	says(other, false)
	says(here, true)
	require.Len(t, named(), 2, "it is said again when they differ again")

	for what, change := range map[string]string{
		"it has stopped":  `{"health": "stopped"}`,
		"it is not heard": fmt.Sprintf(`{"lastSeen": %q}`, time.Now().Add(-10*time.Minute).UTC().Format(time.RFC3339)),
	} {
		says(other, false)
		_, err := db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || ?::jsonb WHERE id = 'v1:cluster:node:decides-other'`, change)
		require.NoError(t, err)
		log.Reset()
		says(node("here"), true)
		require.Empty(t, named(), what)
	}
}
