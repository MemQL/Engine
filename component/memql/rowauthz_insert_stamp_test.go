package memql

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// Row-authz OWNER STAMPING on the raw `insert(` path.
//
// The two sibling files answer the other two questions. The read path
// decides who may SEE a row; the write guard decides who may write an
// EXISTING row. Neither reaches a CREATE over the raw surface: a create
// has no target row to resolve an owner from, so its problem is STAMPING
// rather than guarding, and the write guard says so in
// TestWriteGuardLeavesCreatesAlone. This file covers that gap.
//
// Shape of these tests, deliberately the same as the write guard's: they
// call the stamp directly, with fixtures taken from REAL declared concepts
// rather than hand-built declarations, so a change in what the loader
// produces shows up here instead of being papered over.

// The two values of MutationNode.FromTemplate, named at the call site so
// a reader does not have to decode a bare boolean.
const (
	rawWrite = false
)

// COVERAGE BOUNDARY: an undeclared concept is untouched, exactly as the
// write guard leaves it untouched.
func TestTheStampLeavesUndeclaredConceptsAlone(t *testing.T) {
	undeclared := registerProbeConcept(t, "v1:fixture:undeclaredRow", nil)
	payload := map[string]any{"ownerUserId": "user-victim"}
	if err := stampRowAuthzOwner(callerCtx("user-caller"), undeclared, payload, rawWrite); err != nil {
		t.Fatalf("a create on an UNDECLARED concept was refused: %v", err)
	}
	if payload["ownerUserId"] != "user-victim" {
		t.Fatalf("the stamp rewrote a field on an undeclared concept (%s). It reaches exactly "+
			"the concepts that declare an owner.", undeclared)
	}
}

// The tiers with no owner FIELD are left alone, and each for its own
// stated reason rather than by falling off the end of a switch.
func TestTheStampLeavesTheOtherTiersAlone(t *testing.T) {
	withDeclaredTierConcepts(t)
	// clusterOwner: administrative rows, no owner field. Who may write
	// them is the write guard's question on an existing row and the read
	// gate's on the way out; there is nothing here to stamp.
	payload := map[string]any{"disposition": "completed"}
	if err := stampRowAuthzOwner(callerCtx("user-a"), declaredClusterOwnerConcept, payload, rawWrite); err != nil {
		t.Fatalf("a create on the clusterOwner tier was refused by the stamp: %v", err)
	}
	if len(payload) != 1 || payload["disposition"] != "completed" {
		t.Fatalf("the stamp rewrote a clusterOwner-tier payload: %v", payload)
	}
}

// SELF-OWNED (`@rowAuthz(owner="id")`) has no payload field to stamp:
// the row's identity IS the owner, and the id is not something the
// server can rewrite without changing which row is being written.
//
// Zero concepts declare it today, so the stamp's silence there is inert.
// This gate says so out loud and fails the day one does -- the same
// shape the write guard uses for the `granted` tier, so the gap is
// adjudicated at merge rather than discovered in production.
func TestSelfOwnedConceptsHaveNoFieldToStamp(t *testing.T) {
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	for _, c := range memorynodes.List() {
		if c == nil || c.RowAuthz == nil || c.RowAuthz.Tier != langparser.RowAuthzOwned {
			continue
		}
		if c.RowAuthz.Owner == langparser.RowAuthzSelfOwnedField {
			t.Errorf("%s declares the self-owned form `@rowAuthz(owner=%q)`. There is no "+
				"payload field to stamp -- the row's id IS the owner -- so a raw insert "+
				"naming somebody else's id still mints a row under their identity. "+
				"Adjudicate before merging: either the concept takes the field form, or "+
				"the stamp grows an id-side rule.",
				c.Name, langparser.RowAuthzSelfOwnedField)
		}
	}
}

// The stamp runs BEFORE the row reaches storage, and after the
// read-merge -- so the value it writes is the one that lands rather than
// one a later merge step can displace. Asserted on the source because
// the ordering is the property, and a DB-free engine cannot observe the
// stored row.
func TestTheStampRunsAfterTheReadMergeAndBeforeTheStore(t *testing.T) {
	source := readExecutorMutationSource(t)
	stamp := strings.Index(source, "stampRowAuthzOwner(ctx,")
	merge := strings.Index(source, "mergePayloadFields(priorPayload, payload,")
	store := strings.Index(source, "conceptMeta.Create(ctx, store, createParams)")
	if stamp < 0 || merge < 0 || store < 0 {
		t.Fatalf("could not locate the ordering landmarks in executor_mutation.go "+
			"(stamp=%d merge=%d store=%d)", stamp, merge, store)
	}
	if !(merge < stamp && stamp < store) {
		t.Fatalf("the owner stamp must run AFTER the read-merge (which replaces the payload "+
			"map wholesale with the merged prior row) and BEFORE the store; got "+
			"merge=%d stamp=%d store=%d", merge, stamp, store)
	}
}

func readExecutorMutationSource(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("executor_mutation.go"))
	if err != nil {
		t.Fatalf("read executor_mutation.go: %v", err)
	}
	return string(body)
}
