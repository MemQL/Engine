package dsl

import (
	"testing"
	"testing/fstest"
)

// SourceOf answers from the layer that serves a path, so a domain's name can
// never make it the engine's.
func TestSourceOfAnswersFromTheLayerThatServesThePath(t *testing.T) {
	const pack, runtime = "zzsourcepack", "zzsourceruntime"
	tree := fstest.MapFS{"automations.memql": {Data: []byte("// empty\n")}}
	RegisterTree(pack, tree)
	t.Cleanup(func() { UnregisterTree(pack) })
	registerTree(runtime, tree, true)
	t.Cleanup(func() { UnregisterTree(runtime) })

	live := Tree()
	for path, want := range map[string]Source{
		"accounts/automations.memql":     SourceEngine,
		"accounts/nested/x.memql":        SourceEngine,
		pack + "/automations.memql":      SourcePack,
		pack + "/nested/x.memql":         SourcePack,
		runtime + "/automations.memql":   SourceRuntime,
		"zznotmounted/automations.memql": SourceUnknown,
		"automations.memql":              SourceUnknown,
		"":                               SourceUnknown,
	} {
		if got := SourceOf(live, path); got != want {
			t.Errorf("SourceOf(Tree(), %q) = %s, want %s", path, got, want)
		}
	}

	// The engine's tree with nothing registered is the embed itself.
	if got := SourceOf(embedFS, "accounts/automations.memql"); got != SourceEngine {
		t.Errorf("SourceOf(embedFS, accounts/...) = %s, want engine", got)
	}

	// A tree this package did not build is never the engine's, whatever its
	// directories are called.
	foreign := fstest.MapFS{"accounts/automations.memql": {Data: []byte("// empty\n")}}
	if got := SourceOf(foreign, "accounts/automations.memql"); got != SourceUnknown {
		t.Errorf("SourceOf(a test map, accounts/...) = %s, want unknown", got)
	}
}

// The engine's own domains are one tree, and each domain directory beside them is
// one. A directory goes by the name it was mounted under, also where that is one a
// namespace leaves out.
func TestSameTreeTellsTheEnginesDomainsFromEveryOther(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"accounts/queries.memql", "accounts/concepts.memql", true},
		{"accounts/queries.memql", "identity/concepts.memql", true},
		{"./accounts/nested/queries.memql", "identity/concepts.memql", true},
		{"library/queries.memql", "library/desk/concepts.memql", true},
		{"library/queries.memql", "annex/concepts.memql", false},
		{"library/queries.memql", "identity/concepts.memql", false},
		{"library/identity/queries.memql", "identity/concepts.memql", false},
		{"v1/identity/queries.memql", "identity/concepts.memql", false},
		{"v1/identity/queries.memql", "v1/library/concepts.memql", true},
		{"identity", "identity/concepts.memql", false},
		{"queries.memql", "queries.memql", false},
		{"", "", false},
	} {
		if got := SameTree(tc.a, tc.b); got != tc.want {
			t.Errorf("SameTree(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
		if got := SameTree(tc.b, tc.a); got != tc.want {
			t.Errorf("SameTree(%q, %q) = %v, want %v", tc.b, tc.a, got, tc.want)
		}
	}
}
