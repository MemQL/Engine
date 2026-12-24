package memoryNodes

import (
	"encoding/json"
	"testing"
)

func TestConceptPropertyDocumentation(t *testing.T) {
	c, err := ParseConceptMemQL([]byte(`/// A record.
concept record {
  /// The record name.
  ///
  /// Shown to members.
  // Private implementation note.
  name string! @description("Fallback.")
  /// Detached.

  status enum("ready","paused") @description("Current status.")
  /// Contact details.
  details {
    /// Local part.
    code string
    // Never a description.
    enabled bool
  }
  /// Region.
  @description("Fallback.")
  region string
}`), "v1/common/record")
	if err != nil {
		t.Fatal(err)
	}
	type field struct {
		Description string
		Properties  map[string]*field
		Enum        []string
		Required    []string
	}
	var schema field
	if err := json.Unmarshal(c.Schemas["definition"], &schema); err != nil {
		t.Fatal(err)
	}
	p := schema.Properties
	if schema.Description != "A record." || len(schema.Required) != 1 || schema.Required[0] != "name" || len(p["status"].Enum) != 2 {
		t.Fatalf("lost declaration metadata: %s", c.Schemas["definition"])
	}
	for k, want := range map[string]string{"name": "The record name.\nShown to members.", "status": "Current status.", "details": "Contact details.", "region": "Region."} {
		if got := p[k].Description; got != want {
			t.Errorf("%s description = %q, want %q", k, got, want)
		}
	}
	nested := p["details"].Properties
	if nested["code"].Description != "Local part." || nested["enabled"].Description != "" {
		t.Errorf("nested field descriptions: %q and %q", nested["code"].Description, nested["enabled"].Description)
	}
}
