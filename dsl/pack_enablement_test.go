package dsl

import "testing"

// The subject of these tests is the disabled-domain SET and the path matcher
// over it, not any particular pack: nothing here loads the tree, so the domain
// names are fixtures.

func TestDisabledPackSet(t *testing.T) {
	t.Cleanup(func() { SetDisabledPackDomains(nil) })

	if PackDomainDisabled("samplepack") {
		t.Fatalf("fresh set: no domain should be disabled")
	}

	SetDisabledPackDomains([]string{" samplepack ", "", "probepack"})
	if !PackDomainDisabled("samplepack") || !PackDomainDisabled("probepack") {
		t.Fatalf("set membership lost trimmed entries: %v", DisabledPackDomains())
	}
	if got := DisabledPackDomains(); len(got) != 2 || got[0] != "probepack" || got[1] != "samplepack" {
		t.Fatalf("DisabledPackDomains = %v; want sorted [probepack samplepack]", got)
	}

	// Replace semantics, not merge: a later boot read owns the whole set.
	SetDisabledPackDomains([]string{"probepack"})
	if PackDomainDisabled("samplepack") {
		t.Fatalf("SetDisabledPackDomains must replace, not merge")
	}
}

func TestSkipsBehavioralLoad(t *testing.T) {
	t.Cleanup(func() { SetDisabledPackDomains(nil) })
	SetDisabledPackDomains([]string{"probepack"})

	cases := []struct {
		path string
		want bool
	}{
		// Behavioral files of the disabled domain are invisible to loaders.
		{"probepack/mutations.memql", true},
		{"probepack/queries.memql", true},
		{"probepack/automations.memql", true},
		{"probepack/shapes.memql", true},
		{"probepack/logic.memql", true},
		// Mounted-inert: concepts still load so cross-domain imports,
		// relationship targets, and existing rows keep resolving.
		{"probepack/concepts.memql", false},
		// Enabled domains are untouched.
		{"orders/mutations.memql", false},
		{"inventory/concepts.memql", false},
		// Degenerate inputs.
		{"", false},
		{"probepack", true}, // a domain-level path with no basename split
	}
	for _, tc := range cases {
		if got := SkipsBehavioralLoad(tc.path); got != tc.want {
			t.Errorf("SkipsBehavioralLoad(%q) = %v; want %v", tc.path, got, tc.want)
		}
	}
}

func TestSkipsBehavioralLoadDefaultAllEnabled(t *testing.T) {
	SetDisabledPackDomains(nil)
	for _, p := range []string{"probepack/mutations.memql", "samplepack/shapes.memql"} {
		if SkipsBehavioralLoad(p) {
			t.Errorf("empty disabled set must skip nothing, skipped %q", p)
		}
	}
}
