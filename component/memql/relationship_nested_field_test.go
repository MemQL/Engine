package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// nestedRelationshipEngine builds an engine whose concept declares relationships
// on fields nested inside object blocks.
func nestedRelationshipEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	return newTestEngineWithConcepts(t, map[string]*memoryNodes.Concept{
		"v1:identity:identity": {Name: "v1:identity:identity"},
		"v1:test:record":       {Name: "v1:test:record"},
		"v1:catalog:item": {
			Name: "v1:catalog:item",
			Relationships: []memoryNodes.RelationshipDefinition{
				{Type: "references", Field: "identity.identityId", TargetConcept: "v1:identity:identity", Direction: "outgoing"},
				{Type: "createdBy", Field: "lineage.originatingRecordId", TargetConcept: "v1:test:record", Direction: "outgoing"},
				{Type: "references", Field: "lineage.sourceRecordIds", TargetConcept: "v1:test:record", Direction: "outgoing"},
			},
		},
	})
}

// TestCanonicalizeNestedRelationshipField pins a relationship on a field nested
// inside an object block on the WRITE path.
//
// A flat `payload[field]` lookup with no path walking resolves such a field to
// nothing -- neither by its leaf name nor by a dotted path, because nothing
// splits on ".". The relationship would pass every gate and then do nothing,
// leaving the ids it is meant to canonicalize stored in bare form.
func TestCanonicalizeNestedRelationshipField(t *testing.T) {
	engine := nestedRelationshipEngine(t)
	ctx := context.Background()

	t.Run("nested scalar canonicalizes", func(t *testing.T) {
		payload := map[string]any{
			"identity": map[string]any{
				"identityId":      "id-abc",
				"identitySubject": "sub-abc", // not a relationship field
			},
			"name": "alpha",
		}
		require.NoError(t, engine.canonicalizeRelationshipFields(ctx, "v1:catalog:item", payload))

		identity := payload["identity"].(map[string]any)
		require.Equal(t, "v1:identity:identity:id-abc", identity["identityId"])
		require.Equal(t, "sub-abc", identity["identitySubject"], "a sibling key must not be touched")
		require.Equal(t, "alpha", payload["name"])
	})

	t.Run("nested array canonicalizes every entry", func(t *testing.T) {
		payload := map[string]any{
			"lineage": map[string]any{
				"sourceRecordIds": []any{"rec-1", "rec-2"},
			},
		}
		require.NoError(t, engine.canonicalizeRelationshipFields(ctx, "v1:catalog:item", payload))

		got := payload["lineage"].(map[string]any)["sourceRecordIds"].([]any)
		require.Equal(t, []any{"v1:test:record:rec-1", "v1:test:record:rec-2"}, got)
	})

	t.Run("already-canonical nested value passes through", func(t *testing.T) {
		payload := map[string]any{
			"identity": map[string]any{"identityId": "v1:identity:identity:already"},
		}
		require.NoError(t, engine.canonicalizeRelationshipFields(ctx, "v1:catalog:item", payload))
		require.Equal(t, "v1:identity:identity:already", payload["identity"].(map[string]any)["identityId"])
	})

	t.Run("missing intermediate object is skipped, not created", func(t *testing.T) {
		payload := map[string]any{"name": "beta"}
		require.NoError(t, engine.canonicalizeRelationshipFields(ctx, "v1:catalog:item", payload))
		_, has := payload["identity"]
		require.False(t, has, "canonicalization must not materialise an absent object")
	})

	t.Run("missing leaf inside a present object is skipped", func(t *testing.T) {
		payload := map[string]any{
			"identity": map[string]any{"identitySubject": "sub-only"},
		}
		require.NoError(t, engine.canonicalizeRelationshipFields(ctx, "v1:catalog:item", payload))
		identity := payload["identity"].(map[string]any)
		_, has := identity["identityId"]
		require.False(t, has)
	})

	t.Run("empty nested value is skipped", func(t *testing.T) {
		payload := map[string]any{
			"identity": map[string]any{"identityId": ""},
		}
		require.NoError(t, engine.canonicalizeRelationshipFields(ctx, "v1:catalog:item", payload))
		require.Equal(t, "", payload["identity"].(map[string]any)["identityId"])
	})

	t.Run("a non-object at the path root is left alone", func(t *testing.T) {
		// Defensive: the schema says `identity` is an object, but a malformed
		// write must not panic the engine.
		payload := map[string]any{"identity": "not-an-object"}
		require.NoError(t, engine.canonicalizeRelationshipFields(ctx, "v1:catalog:item", payload))
		require.Equal(t, "not-an-object", payload["identity"])
	})
}

// TestCanonicalizeNestedRelationshipComparison pins the same on the READ path.
// An asymmetry here is an edge that half-works: writes landing canonical while
// filters compare against bare ids would find nothing.
func TestCanonicalizeNestedRelationshipComparison(t *testing.T) {
	engine := nestedRelationshipEngine(t)
	ctx := context.Background()

	got, ok := engine.canonicalizeRelationshipFieldValue(ctx, "v1:catalog:item", "identity.identityId", "id-abc")
	require.True(t, ok, "a nested relationship field must canonicalize on the filter path")
	require.Equal(t, "v1:identity:identity:id-abc", got)
}

// TestShippedNestedRelationshipsNowFire is the acceptance check on the tree's
// own declarations: every nested relationship the embedded tree ships must
// actually canonicalize.
//
// It runs against the REAL embedded concepts rather than a fixture, because a
// declaration can be written in good faith, pass every gate, and still do
// nothing; the mechanism working in isolation does not show that the
// declarations the tree carries reach it.
func TestShippedNestedRelationshipsNowFire(t *testing.T) {
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	engine := newTestEngineWithConcepts(t, memoryNodes.All())
	ctx := context.Background()

	t.Run("identity.credentials.boundOwnerUserId", func(t *testing.T) {
		payload := map[string]any{"credentials": map[string]any{"boundOwnerUserId": "owner-1"}}
		require.NoError(t, engine.canonicalizeRelationshipFields(ctx, "v1:identity:identity", payload))
		require.Equal(t, "v1:identity:user:owner-1",
			payload["credentials"].(map[string]any)["boundOwnerUserId"])
	})
}
