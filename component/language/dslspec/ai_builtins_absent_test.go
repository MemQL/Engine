package dslspec

import "testing"

// TestTheAIBuiltinsAreNotCatalogued pins the engine's extraction: ai, similar
// and embed called a model, and the engine calls none, so the catalogue the
// editor and the generated docs read does not describe them.
func TestTheAIBuiltinsAreNotCatalogued(t *testing.T) {
	for _, b := range Build().Builtins {
		switch b.Name {
		case "ai", "similar", "embed":
			t.Errorf("builtin %s is catalogued; the engine calls no model", b.Name)
		}
	}
}
