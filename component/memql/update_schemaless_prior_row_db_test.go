package memql

import (
	"encoding/json"
	"testing"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

// A row whose stored schema names no $id, through the engine's write path. An
// update reads the row it is about to rewrite through Concept.Query
// (loadPriorPayload). Reading such a row as a deletion tombstone whenever the
// concept has no delete variant -- which is every concept the DSL builds --
// would make an update of it fail with "no existing row" while a query of the
// same row returns it. No engine writer stamps a schema without an $id; the
// database test fixtures that insert `Schema: {}` rows directly do, and any
// writer that forgot the stamp would make its rows silently unwritable.
//
// v1:cluster:node because it declares no row tier and updateNodeHealth is a
// read-merge update: a minimal health transition only works if the prior row
// is found, and the address it never restates proves the merge read it.
func TestUpdateReadsAPriorRowWhoseSchemaNamesNoId(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const conceptName = "v1:cluster:node"
	nodeId := "node-" + uniqueSuffix("schemaless-prior")
	storedId := conceptName + ":" + nodeId

	payload, err := json.Marshal(map[string]any{
		"nodeType": "bff",
		"address":  "10.0.0.9:50051",
		"health":   "healthy",
		"lastSeen": "2026-09-26T00:00:00Z",
	})
	require.NoError(t, err)
	row := memorynodes.MemoryNode{
		ID: storedId, CreatedAt: time.Now().UTC().Add(-time.Minute), CreatedBy: "system:test", Concept: conceptName,
		Type: memorynodes.NodeTypeObject, Schema: json.RawMessage(`{}`), Payload: payload,
		Metadata: json.RawMessage(`{}`), Provenance: json.RawMessage(`{"kind":"direct","name":"schemaless-prior-row"}`),
	}
	_, err = db.NewInsert().Model(&row).Exec(ctx)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).
			Where("concept = ?", conceptName).Where("id = ?", storedId).Exec(ctx)
		require.NoError(t, err)
	})

	runMutation(t, ctx, eng, "updateNodeHealth", map[string]any{
		"id":       nodeId,
		"health":   "degraded",
		"lastSeen": "2026-09-27T00:00:00Z",
	})

	p := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "degraded", p["health"], "health must update")
	require.Equal(t, "10.0.0.9:50051", p["address"],
		"address must be inherited from the schemaless prior row; an update that did not find that row could not have it")
	require.Equal(t, "bff", p["nodeType"], "nodeType inherited from the prior row")
}
