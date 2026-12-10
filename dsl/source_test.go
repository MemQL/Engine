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

	// A tree this package did not build is never the engine's, whatever its
	// directories are called.
	foreign := fstest.MapFS{pack + "/automations.memql": {Data: []byte("// empty\n")}}
	if got := SourceOf(foreign, pack+"/automations.memql"); got != SourceUnknown {
		t.Errorf("SourceOf(a test map, %s/...) = %s, want unknown", pack, got)
	}
}
