package memql

// first_version_event_db_test.go -- graph.node.created says whether the write
// materialised the row's FIRST version.
//
// Every write publishes graph.node.created, because the store is append-only
// and every write lands a new version. A rule on "created" that reads only the
// topic fires on every change to the row, not once when the row appears. The
// marker is what lets a created rule fire once per row, and it is read off the
// prior-version lookup the write path already makes.
//
// createNode is the fixture: an insert with an explicit id, so the same
// mutation both creates a row and, called again with that id, writes a later
// version of it through the same insert path and the same lookup.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/core/id"
)

func TestCreatedEventSaysWhetherTheWriteIsTheRowsFirstVersion(t *testing.T) {
	eng, _, ctx := readMergeTestEngine(t)
	ctx = theDeployment(ctx)
	bus := events.NewBus()
	eng.SetEventBus(bus)
	t.Cleanup(bus.Close)

	created := make(chan map[string]any, 16)
	unsubscribe := bus.Subscribe("graph.node.created.v1:cluster:node", func(ev events.Event) {
		created <- ev.Payload
	})
	t.Cleanup(unsubscribe)

	// Each write is awaited before the next: the bus delivers every event
	// in its own goroutine, so consecutive writes could otherwise arrive out
	// of order.
	write := func(name string, args map[string]any) map[string]any {
		t.Helper()
		stored := runMutation(t, ctx, eng, name, args)
		select {
		case payload := <-created:
			require.Equal(t, stored, payload["id"], "the event belongs to the write just made")
			return payload
		case <-time.After(10 * time.Second):
			t.Fatalf("%s published no graph.node.created", name)
			return nil
		}
	}

	first := "fv-" + id.NewShortId()
	require.Equal(t, true, write("createNode", map[string]any{"id": first, "nodeType": "bff", "address": "10.0.0.1:50051"})["firstVersion"],
		"the insert that materialises a new row is its first version")
	require.Equal(t, false, write("createNode", map[string]any{"id": first, "nodeType": "bff", "address": "10.0.0.2:50051"})["firstVersion"],
		"a later write to the same row is not, although it publishes .created too")
	require.Equal(t, false, write("createNode", map[string]any{"id": first, "nodeType": "bff", "address": "10.0.0.3:50051"})["firstVersion"])

	second := "fv-" + id.NewShortId()
	require.Equal(t, true, write("createNode", map[string]any{"id": second, "nodeType": "bff", "address": "10.0.0.1:50051"})["firstVersion"],
		"a second new row is a first version of its own")
}
