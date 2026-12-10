package config

import (
	"testing"

	busv1 "github.com/MemQL/Engine/component/bus/gen"
)

// The guard for sensitive configuration. A Sensitive entry is read through
// readSensitivePresence, which returns bool, so its raw value has no path into
// the policy context. There is no Sensitive entry yet, so the tests that range
// over them range over an empty set; TestThereIsCurrentlyNoSensitiveEntry says
// so out loud and fails the moment it stops being true.

// sensitiveEntries returns the Sensitive half of the allow-list.
func sensitiveEntries() []PolicyConfigField {
	var out []PolicyConfigField
	for _, f := range PolicyExposableConfig {
		if f.Sensitive {
			out = append(out, f)
		}
	}
	return out
}

// TestThereIsCurrentlyNoSensitiveEntry makes this file's vacuity visible. It
// does not assert that a Sensitive entry would be wrong -- the mechanism exists
// so one can be added safely. It asserts the count the rest of this file
// assumes, so nobody reads a green run here as coverage of a new Sensitive
// field.
func TestThereIsCurrentlyNoSensitiveEntry(t *testing.T) {
	if got := len(sensitiveEntries()); got != 0 {
		t.Fatalf("PolicyExposableConfig now carries %d Sensitive entry/entries.\n\n"+
			"That is fine, and it means the other tests in this file have just "+
			"stopped being vacuous. Do three things:\n"+
			"  1. add a case for the new FieldName to readSensitivePresence;\n"+
			"  2. do NOT add one to readConfigField -- its `any` return would "+
			"carry the raw value;\n"+
			"  3. update this test's expected count, and give the presence test "+
			"below a snapshot that sets the field.",
			got)
	}
}

// TestReadConfigFieldCannotReturnSensitiveValues is the structural half: the
// presence collapse is correct because of the reader's TYPE, not because of a
// runtime type switch a static analyser cannot follow. Vacuous while there are
// no Sensitive entries.
func TestReadConfigFieldCannotReturnSensitiveValues(t *testing.T) {
	snapshot := &busv1.ConfigSnapshot{AuthEnabled: true}

	for _, f := range sensitiveEntries() {
		if got := readConfigField(snapshot, f.FieldName); got != nil {
			t.Errorf("readConfigField(%q) returned %T(%v), want nil.\n\n"+
				"Sensitive fields must be absent from readConfigField's switch "+
				"so its `any` return can never carry credential material.", f.FieldName, got, got)
		}
		if !readSensitivePresence(snapshot, f.FieldName) {
			t.Errorf("readSensitivePresence(%q) = false for a set field -- the "+
				"Sensitive entry has no reader, so its key is stuck at false",
				f.FieldName)
		}
	}
}

// TestNonSensitiveConfigStillCarriesItsValue is the reachable positive: without
// it, "no credential appears in the policy context" would be satisfied by a
// BuildPolicyConfigCtx that returned nothing at all.
func TestNonSensitiveConfigStillCarriesItsValue(t *testing.T) {
	ctx := BuildPolicyConfigCtx(&busv1.ConfigSnapshot{AuthEnabled: true})

	if len(ctx) == 0 {
		t.Fatal("BuildPolicyConfigCtx returned an empty map, so every absence " +
			"asserted in this file is trivially satisfied")
	}
	if ctx["authEnabled"] != true {
		t.Errorf("authEnabled = %v, want true -- non-sensitive config must still "+
			"expose its value", ctx["authEnabled"])
	}

	// Every allow-listed key must be PRESENT whatever its value, so a policy
	// body can reference it unconditionally.
	for _, f := range PolicyExposableConfig {
		if _, ok := ctx[f.Key]; !ok {
			t.Errorf("allow-listed key %q is missing from the policy context", f.Key)
		}
	}
}

// TestThePolicyContextHoldsOnlyAllowListedKeys: each entry reads its OWN field
// into its own key, and nothing else reaches the context -- a key outside the
// allow-list is how a future Sensitive value would leak.
func TestThePolicyContextHoldsOnlyAllowListedKeys(t *testing.T) {
	allowed := map[string]bool{}
	for _, f := range PolicyExposableConfig {
		allowed[f.Key] = true
	}
	for _, snapshot := range []*busv1.ConfigSnapshot{nil, {}, {AuthEnabled: true}} {
		for key := range BuildPolicyConfigCtx(snapshot) {
			if !allowed[key] {
				t.Errorf("the policy context holds %q, which is not an allow-listed key", key)
			}
		}
	}
}
