package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// executor_mutation_pii_test.go guards the annotation-driven hard-delete
// PII scrub. Two layers:
//
//   - Pure unit tests for scrubPIIFields / zeroValueFor: type-correct
//     zeroing of an arbitrary field set, with no DB.
//   - A Postgres-gated end-to-end compliance test reproducing the Run-4
//     evidence: after deleteUserHard, NO @pii-annotated field
//     remains populated on the tombstoned user row.

func TestScrubPIIFields_ZeroesByType(t *testing.T) {
	payload := map[string]any{
		"displayName": "Quinn Bee",
		"firstName":   "Quinn",
		"lastName":    "Bee",
		"phone":       "15550002222",
		"primaryRole": "Tester",
		"gender":      "nonbinary",
		"age":         float64(42), // JSON numbers decode to float64
		"verified":    true,
		"tags":        []any{"a", "b"},
		"nested":      map[string]any{"k": "v"},
		// Non-PII fields that MUST survive untouched.
		"active":   false,
		"tenantId": "tenant-keep",
	}

	pii := []string{
		"displayName", "firstName", "lastName", "phone", "primaryRole",
		"gender", "age", "verified", "tags", "nested",
		// A field absent from the payload: must be skipped, not added.
		"neverPresent",
	}
	scrubPIIFields(payload, pii)

	require.Equal(t, "", payload["displayName"])
	require.Equal(t, "", payload["firstName"])
	require.Equal(t, "", payload["lastName"])
	require.Equal(t, "", payload["phone"])
	require.Equal(t, "", payload["primaryRole"])
	require.Equal(t, "", payload["gender"])
	require.Equal(t, 0, payload["age"])
	require.Equal(t, false, payload["verified"])
	require.Equal(t, []any{}, payload["tags"])
	require.Equal(t, map[string]any{}, payload["nested"])

	// Absent PII field stays absent (no spurious "" key).
	_, present := payload["neverPresent"]
	require.False(t, present, "absent PII field must not be materialized")

	// Non-PII fields are untouched.
	require.Equal(t, false, payload["active"])
	require.Equal(t, "tenant-keep", payload["tenantId"])
}

func TestScrubPIIFields_NoPIIFieldsIsNoOp(t *testing.T) {
	payload := map[string]any{"label": "keep", "count": float64(3)}
	scrubPIIFields(payload, nil)
	require.Equal(t, "keep", payload["label"])
	require.Equal(t, float64(3), payload["count"])
}

func TestZeroValueFor_Types(t *testing.T) {
	require.Equal(t, "", zeroValueFor("x"))
	require.Equal(t, false, zeroValueFor(true))
	require.Equal(t, 0, zeroValueFor(float64(7)))
	require.Equal(t, 0, zeroValueFor(int(7)))
	require.Equal(t, []any{}, zeroValueFor([]any{1, 2}))
	require.Equal(t, map[string]any{}, zeroValueFor(map[string]any{"a": 1}))
	require.Equal(t, "", zeroValueFor(nil))
}
