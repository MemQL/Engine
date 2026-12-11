package memql

import (
	"context"
	"encoding/json"
	"testing"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

// These tests pin update()'s nested-field semantics: update() does TOP-LEVEL
// field replacement (mergePayloadFields with no merge list), so a mutation
// that writes `preferences: { notificationsEnabled: ... }` replaces the
// ENTIRE stored preferences object -- wiping theme, timezone,
// archiveRetentionDays and every other sibling preference on each write. The
// @mergeFields("preferences") annotation opts that one field into an
// engine-side deep-merge so sibling keys survive.

// TestMergePayloadFields_DefaultTopLevelReplaceWipesNestedKeys documents
// (and pins) the default update() contract -- WITHOUT a merge list, a
// partial nested object replaces the stored object wholesale. If this test
// ever fails, the global update() contract changed and every mutation
// written against top-level-replace semantics (some deliberately restate
// every nested field) must be re-audited.
func TestMergePayloadFields_DefaultTopLevelReplaceWipesNestedKeys(t *testing.T) {
	prior := map[string]any{
		"displayName": "Sample",
		"preferences": map[string]any{
			"theme":                "dark",
			"timezone":             "Europe/Madrid",
			"archiveRetentionDays": float64(60),
			"notificationsEnabled": true,
		},
	}
	partial := map[string]any{
		"preferences": map[string]any{
			"notificationsEnabled": false,
		},
	}

	mergePayloadFields(prior, partial, nil)

	prefs, ok := prior["preferences"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, false, prefs["notificationsEnabled"])
	// The wipe: every sibling key is gone under the default contract.
	require.NotContains(t, prefs, "theme",
		"default update() semantics changed from top-level replace; re-audit mutations that restate every field")
	require.NotContains(t, prefs, "timezone")
	require.NotContains(t, prefs, "archiveRetentionDays")
	// Unrelated top-level fields inherit from the prior row as before.
	require.Equal(t, "Sample", prior["displayName"])
}

// TestMergePayloadFields_MergeFieldPreservesSiblingKeys pins the opt-in:
// with "preferences" in the merge list, a single-key write merges into
// the stored object and every sibling preference survives.
func TestMergePayloadFields_MergeFieldPreservesSiblingKeys(t *testing.T) {
	prior := map[string]any{
		"displayName": "Sample",
		"role":        "owner",
		"preferences": map[string]any{
			"theme":                "dark",
			"timezone":             "Europe/Madrid",
			"archiveRetentionDays": float64(60),
			"digestEnabled":        true,
			"autosaveDelayMs":      float64(250),
			"density":              "compact",
			"notificationsEnabled": true,
		},
	}
	partial := map[string]any{
		"preferences": map[string]any{
			"notificationsEnabled": false,
		},
	}

	mergePayloadFields(prior, partial, []string{"preferences"})

	prefs, ok := prior["preferences"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, false, prefs["notificationsEnabled"], "the written key must win")
	require.Equal(t, "dark", prefs["theme"])
	require.Equal(t, "Europe/Madrid", prefs["timezone"])
	require.Equal(t, float64(60), prefs["archiveRetentionDays"])
	require.Equal(t, true, prefs["digestEnabled"])
	require.Equal(t, float64(250), prefs["autosaveDelayMs"])
	require.Equal(t, "compact", prefs["density"])
	require.Equal(t, "owner", prior["role"], "untouched top-level fields inherit from the prior row")
}

// TestMergePayloadFields_MergeFieldNonObjectFallsBackToReplace pins
// the type-mismatch edges: when the prior value is absent / null /
// scalar, or the partial value is not an object, the merge-listed
// field falls back to plain replacement instead of erroring.
func TestMergePayloadFields_MergeFieldNonObjectFallsBackToReplace(t *testing.T) {
	// Prior value absent: partial object lands as-is.
	prior := map[string]any{"displayName": "Sample"}
	mergePayloadFields(prior, map[string]any{
		"preferences": map[string]any{"notificationsEnabled": false},
	}, []string{"preferences"})
	prefs, ok := prior["preferences"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, false, prefs["notificationsEnabled"])

	// Prior value scalar (malformed data): replaced, no panic.
	prior = map[string]any{"preferences": "corrupt"}
	mergePayloadFields(prior, map[string]any{
		"preferences": map[string]any{"theme": "light"},
	}, []string{"preferences"})
	prefs, ok = prior["preferences"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "light", prefs["theme"])

	// Partial value scalar: replaces the stored object (explicit
	// caller intent to overwrite the field wins).
	prior = map[string]any{"preferences": map[string]any{"theme": "dark"}}
	mergePayloadFields(prior, map[string]any{"preferences": nil}, []string{"preferences"})
	require.Nil(t, prior["preferences"])
}

// TestDeepMergeObjects_RecursiveAndNonMutating pins the recursive
// merge used for merge-listed fields: nested sub-objects merge level
// by level, the partial wins on scalar collision, and neither input
// map is mutated.
func TestDeepMergeObjects_RecursiveAndNonMutating(t *testing.T) {
	prior := map[string]any{
		"theme":  "dark",
		"layout": map[string]any{"mode": "list", "columns": float64(1)},
	}
	partial := map[string]any{
		"layout": map[string]any{"mode": "grid"},
	}

	out := deepMergeObjects(prior, partial)

	layout, ok := out["layout"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "grid", layout["mode"])
	require.Equal(t, float64(1), layout["columns"], "sibling sub-key must survive the nested merge")
	require.Equal(t, "dark", out["theme"])

	// Inputs untouched.
	require.Equal(t, "list", prior["layout"].(map[string]any)["mode"])
	require.NotContains(t, partial["layout"].(map[string]any), "columns")
}

// TestMutationTemplate_MergeFieldsAnnotationPlumbing parses an inline
// @mergeFields mutation through the same loader path the unified tree
// uses and asserts the annotation lands on the rendered MutationNode
// (the value executeUpdate consults).
func TestMutationTemplate_MergeFieldsAnnotationPlumbing(t *testing.T) {
	registry := newMemoryRegistry(map[string]*concept.Concept{
		"v1:identity:user": {Name: "v1:identity:user"},
	})

	src := `
@mergeFields("preferences")
@description("Set User.preferences.notificationsEnabled.")
mutation user setNotificationsEnabled {
  args {
    userId   string  @required
    enabled  bool    @required
  }
  update {
    id: args.userId
    preferences: {
        notificationsEnabled: args.enabled
      }
  }
}`

	fn, err := tryParseNewFunctionSyntax("setNotificationsEnabled", "mutation", src, "test.memql", registry)
	require.NoError(t, err)
	require.NotNil(t, fn.MutationTemplate)
	require.Equal(t, []string{"preferences"}, fn.MutationTemplate.MergeFields)

	engine := &MemQLEngine{}
	mutation, err := engine.renderMutationTemplate(context.Background(), fn.MutationTemplate, map[string]any{
		"userId":  "user-001",
		"enabled": false,
	})
	require.NoError(t, err)
	require.Equal(t, []string{"preferences"}, mutation.MergeFields)

	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(mutation.PayloadRaw), &payload))
	prefs, ok := payload["preferences"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, false, prefs["notificationsEnabled"])
}

// TestMutationTemplate_MergeFieldsRejectedOnInsert pins the load-time
// gate: @mergeFields on an insert-kind mutation is a hard error (an
// insert writes the full payload; a silent no-op would hide an
// authoring mistake).
func TestMutationTemplate_MergeFieldsRejectedOnInsert(t *testing.T) {
	registry := newMemoryRegistry(map[string]*concept.Concept{
		"v1:identity:user": {Name: "v1:identity:user"},
	})

	src := `
@mergeFields("preferences")
mutation user mutationCreateUserBad {
  args {
    userId  string  @required
  }
  insert {
    id: args.userId
    preferences: {}
  }
}`

	_, err := tryParseNewFunctionSyntax("mutationCreateUserBad", "mutation", src, "test.memql", registry)
	require.Error(t, err)
	require.Contains(t, err.Error(), "@mergeFields is only valid on update mutations")
}
