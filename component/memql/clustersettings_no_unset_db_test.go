package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// clustersettings_no_unset_db_test.go guards the one-way bootstrap stamp of
// v1:identity:clusterSettings against a real engine. A write carrying an EMPTY
// bootstrappedAt that landed on the singleton row would un-bootstrap a live
// cluster: it would read as unclaimed again, and `/setup` -- the
// unauthenticated ownership claim -- would answer on a cluster that already
// has an owner.
//
// WHY READ-MERGE ALONE DOES NOT PROTECT THE FIELD. Read-merge inherits a
// stored value for every field ABSENT from the delta. It cannot help when the
// delta explicitly CARRIES the field. createClusterSettings is authored as
// `insert { ... bootstrappedAt: args.bootstrappedAt ?? "" ... }`, so an omitted
// arg is materialised by `??` into an explicit empty string -- present in the
// delta, and therefore the winner of the merge. The field is never "omitted"
// from the engine's point of view; it is written blank.
//
// So both clusterSettings mutations carry @noUnset("bootstrappedAt"): on the
// read-merge path a named field whose incoming value is empty is dropped from
// the delta when the stored row holds a non-empty one, so
// bootstrapped -> un-bootstrapped is not an expressible write.
//
// Postgres-gated, set up like executor_mutation_readmerge_db_test.go: skips
// when no DB is reachable.

// bootstrapStamp is the "cluster is claimed" stamp these tests seed and then
// try (and must fail) to erase. Every test here writes a per-run unique id --
// never the singleton id="cluster" a live cluster's identity service reads.
const bootstrapStamp = "2026-08-09T07:38:20Z"

// TestNoUnset_CreateClusterSettings_CannotBlankBootstrappedAt: a caller re-runs
// createClusterSettings without supplying bootstrappedAt. `?? ""` puts an
// explicit empty string in the delta, which without @noUnset would win the
// read-merge and un-bootstrap the cluster.
func TestNoUnset_CreateClusterSettings_CannotBlankBootstrappedAt(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const conceptName = "v1:identity:clusterSettings"
	settingsId := "cs-" + uniqueSuffix("create")

	storedId := runServerMutation(t, ctx, eng, "createClusterSettings", map[string]any{
		"id":                  settingsId,
		"registrationMode":    "open",
		"internalDefaultRole": "reader",
		"bootstrappedAt":      bootstrapStamp,
	})
	before := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, bootstrapStamp, before["bootstrappedAt"],
		"seed row must start out bootstrapped")

	// The clobber: same id, no bootstrappedAt arg.
	runServerMutation(t, ctx, eng, "createClusterSettings", map[string]any{
		"id":                  storedId,
		"registrationMode":    "open",
		"internalDefaultRole": "reader",
		"brandName":           "Acme",
	})

	after := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "Acme", after["brandName"], "the supplied field must still win")
	require.Equal(t, bootstrapStamp, after["bootstrappedAt"],
		"a write that omits bootstrappedAt must NOT un-bootstrap the cluster")
}

// TestNoUnset_UpdateClusterSettings_CannotBlankBootstrappedAt closes the
// other half: a caller that passes bootstrappedAt EXPLICITLY empty. Omitting it
// is safe under read-merge alone; passing "" is not, and "un-bootstrap the
// cluster" must not be an ordinary write on any path.
func TestNoUnset_UpdateClusterSettings_CannotBlankBootstrappedAt(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const conceptName = "v1:identity:clusterSettings"
	settingsId := "cs-" + uniqueSuffix("update")

	storedId := runServerMutation(t, ctx, eng, "createClusterSettings", map[string]any{
		"id":                  settingsId,
		"registrationMode":    "open",
		"internalDefaultRole": "reader",
		"bootstrappedAt":      bootstrapStamp,
	})

	runServerMutation(t, ctx, eng, "updateClusterSettings", map[string]any{
		"id":                  storedId,
		"registrationMode":    "open",
		"internalDefaultRole": "reader",
		"bootstrappedAt":      "",
	})

	after := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, bootstrapStamp, after["bootstrappedAt"],
		"an explicitly-empty bootstrappedAt must be refused, not applied")
}

// TestNoUnset_StampingStillWorks is the counterweight: the guard must refuse
// only the set -> unset direction. The magic-link verifier writes a NON-empty
// stamp onto a row that has none, and that must keep working, or a fresh
// cluster can never bootstrap.
func TestNoUnset_StampingStillWorks(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const conceptName = "v1:identity:clusterSettings"
	settingsId := "cs-" + uniqueSuffix("stamp")

	// Fresh, unclaimed row: bootstrappedAt empty.
	storedId := runServerMutation(t, ctx, eng, "createClusterSettings", map[string]any{
		"id":                  settingsId,
		"registrationMode":    "open",
		"internalDefaultRole": "reader",
	})
	before := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, "", before["bootstrappedAt"], "a fresh row starts unclaimed")

	// The stamp lands.
	runServerMutation(t, ctx, eng, "updateClusterSettings", map[string]any{
		"id":                  storedId,
		"registrationMode":    "open",
		"internalDefaultRole": "reader",
		"bootstrappedAt":      bootstrapStamp,
	})

	after := latestPayload(t, ctx, db, conceptName, storedId)
	require.Equal(t, bootstrapStamp, after["bootstrappedAt"],
		"empty -> set must remain writable (the one-way transition's allowed direction)")
}
