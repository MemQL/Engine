package memql

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/MemQL/Engine/component/auth"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

// loadTreeFunctions loads concepts + functions from the embedded DSL tree.
func loadTreeFunctions(t *testing.T) *FunctionRegistry {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	conceptRegistry := concept.DefaultRegistry()
	require.NotNil(t, conceptRegistry)

	fnRegistry := newFunctionRegistry()
	_, _, err := LoadUnifiedFunctions(nil, fnRegistry, conceptRegistry)
	require.NoError(t, err)
	return fnRegistry
}

// renderPayload renders a loaded mutation's template with args and returns the
// decoded insert/update payload. A concepts-less engine makes
// canonicalizeRelationshipFields a no-op, so no DB is needed.
func renderPayload(t *testing.T, fnRegistry *FunctionRegistry, name string, args map[string]any) map[string]any {
	t.Helper()
	fn, err := fnRegistry.Get(name)
	require.NoError(t, err, "%s must load from the DSL tree", name)
	require.NotNil(t, fn.MutationTemplate, "%s must have a mutation template", name)

	e := &MemQLEngine{} // concepts nil -> canonicalize is a no-op
	// A CALLER, because several of these mutations stamp
	// `ownerUserId: actor.userId` and the engine refuses to bind that against
	// an envelope carrying no caller identity -- a row owned by nobody wears
	// the value an owned-tier read compares against. No test here asserts an
	// empty owner; they are about which ARGS reach the payload.
	ctx := auth.ContextWithUserActor(context.Background(), "system:render-payload-test")
	mutation, err := e.renderMutationTemplate(ctx, fn.MutationTemplate, args)
	require.NoError(t, err)

	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(mutation.PayloadRaw), &payload))
	return payload
}

func TestDroppedArgs_WireThrough(t *testing.T) {
	reg := loadTreeFunctions(t)

	// A caller-supplied enum must reach the payload, and an absent one must
	// take the `??` default: createNode's `health`, a caller-supplied value
	// beside a `?? "healthy"` default.
	t.Run("createNode carries health", func(t *testing.T) {
		payload := renderPayload(t, reg, "createNode", map[string]any{
			"id": "n2", "nodeType": "bff", "health": "degraded",
		})
		require.Equal(t, "degraded", payload["health"],
			"caller-supplied health must reach the v1:cluster:node payload")
	})

	t.Run("createNode defaults health to healthy", func(t *testing.T) {
		payload := renderPayload(t, reg, "createNode", map[string]any{
			"id": "n3", "nodeType": "bff",
		})
		require.Equal(t, "healthy", payload["health"],
			"an absent health must take the `?? \"healthy\"` default")
	})

	t.Run("createNode carries capabilities", func(t *testing.T) {
		payload := renderPayload(t, reg, "createNode", map[string]any{
			"id": "n1", "nodeType": "bff", "capabilities": []any{"http"},
		})
		require.Equal(t, []any{"http"}, payload["capabilities"],
			"caller-supplied capabilities must reach the v1:cluster:node payload")
	})

	t.Run("createSpawnEvent carries initiatorId and metadata", func(t *testing.T) {
		payload := renderPayload(t, reg, "createSpawnEvent", map[string]any{
			"nodeId": "n1", "nodeType": "bff", "action": "spawned",
			"initiatorId": "n0", "metadata": map[string]any{"k": "v"},
		})
		require.Equal(t, "n0", payload["initiatorId"], "initiatorId must persist")
		require.Equal(t, map[string]any{"k": "v"}, payload["metadata"], "metadata must persist")
	})

	t.Run("createCluster carries region", func(t *testing.T) {
		payload := renderPayload(t, reg, "createCluster", map[string]any{
			"clusterId": "c1", "name": "staging", "region": "region-1",
		})
		require.Equal(t, "region-1", payload["region"],
			"caller-supplied region must reach the v1:cluster:cluster payload")
	})

	t.Run("setUserSignInPolicy maps policy to signInPolicy", func(t *testing.T) {
		payload := renderPayload(t, reg, "setUserSignInPolicy", map[string]any{
			"userId": "u1", "policy": "passkey_only",
		})
		require.Equal(t, "passkey_only", payload["signInPolicy"],
			"`policy` must land on the concept's signInPolicy field")
	})
}
