package memql

// user_preferences_closed_test.go pins the closure of
// v1:identity:user.preferences, the block a person writes through
// updateMyPreferences: a misspelled key stored beside the real one would leave
// the real setting unchanged with nothing reporting anything.
//
// A nested block is closed by default, and that behaviour is covered by
// fixtures in component/database/memory-nodes. What is checked HERE is the live
// concept: the real block reaches the real emitted schema closed. A test that
// only exercised a fixture would pass just as happily with the block opened in
// the tree, which is the failure this guards against.

import (
	"encoding/json"
	"testing"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

func TestUserPreferencesBlockIsClosed(t *testing.T) {
	concept.ReplaceAll(nil)
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	t.Cleanup(func() {
		concept.ReplaceAll(nil)
		_, _ = LoadUnifiedConcepts(nil)
	})

	user, err := concept.DefaultRegistry().Get("v1:identity:user")
	if err != nil || user == nil {
		t.Fatalf("v1:identity:user must be registered: %v", err)
	}
	raw, err := user.DefinitionSchema()
	if err != nil {
		t.Fatalf("definition schema: %v", err)
	}

	var schema struct {
		Properties map[string]struct {
			AdditionalProperties *bool          `json:"additionalProperties"`
			Properties           map[string]any `json:"properties"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("unmarshal schema: %v", err)
	}

	prefs, ok := schema.Properties["preferences"]
	if !ok {
		t.Fatal("v1:identity:user declares no `preferences` block; the concept shape changed and this " +
			"guard has silently stopped protecting anything")
	}
	if _, declared := prefs.Properties["notifications"]; !declared {
		t.Error("preferences does not declare notifications -- a setting this closure " +
			"protects. Check the concept before assuming this test is stale.")
	}
	if prefs.AdditionalProperties == nil || *prefs.AdditionalProperties {
		t.Fatalf("v1:identity:user.preferences does not emit additionalProperties:false. An undeclared "+
			"key inside it is then ACCEPTED, so `notifcations` stores beside the real field and "+
			"the notifications setting keeps its old value with nothing reporting anything. "+
			"additionalProperties = %v", prefs.AdditionalProperties)
	}
}
