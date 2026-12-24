package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// cluster_settings_partial_update_db_test.go holds a real-engine guard for a partial
// settings update: updateClusterSettings must not wipe internalDomains when the
// call omits it. The engine-level proof that a partial write onto an existing
// id merges rather than replaces lives in executor_mutation_readmerge_db_test.go,
// which asserts it on the raw insert() surface as well as through named
// mutations.
//
// Postgres-gated, the same setup as executor_mutation_readmerge_db_test.go:
// skips when no DB is reachable.

// TestUpdateClusterSettings_PreservesInternalDomains: a partial update that
// omits internalDomains must NOT wipe it.
//
// The id is per-run unique and deliberately NOT the singleton "cluster".
// Running the component/memql db suite against a real cluster's database would
// otherwise append blank-bootstrappedAt versions of the ONE row that says
// whether the cluster is bootstrapped -- disabling sign-in for everyone and
// re-opening the unauthenticated ownership setup. Nothing about read-merge
// needs the singleton; a row of the same concept proves the same property with
// no blast radius.
func TestUpdateClusterSettings_PreservesInternalDomains(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const conceptName = "v1:identity:clusterSettings"
	settingsId := "cs-" + uniqueSuffix("internaldomains")

	// Seed the row with a non-empty internalDomains.
	storedId := runServerMutation(t, ctx, eng, "createClusterSettings", map[string]any{
		"id":                  settingsId,
		"registrationMode":    "open",
		"internalDefaultRole": "reader",
		"internalDomains":     "example.org,example.com",
	})
	before := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "example.org,example.com", before["internalDomains"])

	// Partial update: change brandName ONLY, omit internalDomains.
	runServerMutation(t, ctx, eng, "updateClusterSettings", map[string]any{
		"id":                  storedId,
		"registrationMode":    "open",
		"internalDefaultRole": "reader",
		"brandName":           "Acme",
	})
	after := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "Acme", after["brandName"], "brandName must update")
	require.Equal(t, "example.org,example.com", after["internalDomains"],
		"omitted internalDomains must be preserved, not wiped")
}
