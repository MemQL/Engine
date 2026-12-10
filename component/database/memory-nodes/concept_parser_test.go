package memoryNodes

import (
	"encoding/json"
	"testing"
)

func TestParseConceptMemQL_Product(t *testing.T) {
	content := []byte(`
@description("Products on sale.")
concept Product {
  name         string  @required @description("Display name.")
  active       bool
  status       enum("active", "archived")    @required

  capabilities {
    avatar       bool
    domains      array(string)
  }

  shipping {
    box {
      carrier      string
      weight       float
      maxItems     int
    }
  }
}
`)

	concept, err := ParseConceptMemQL(content, "v1/catalog/product")
	if err != nil {
		t.Fatalf("ParseConceptMemQL failed: %v", err)
	}

	if concept.Name != "v1:catalog:product" {
		t.Errorf("Name = %q, want %q", concept.Name, "v1:catalog:product")
	}
	if concept.Description != "Products on sale." {
		t.Errorf("Description = %q, want %q", concept.Description, "Products on sale.")
	}
	if concept.SchemaId != "v1:catalog:product" {
		t.Errorf("SchemaId = %q, want %q", concept.SchemaId, "v1:catalog:product")
	}
	if concept.NodeType != NodeTypeObject {
		t.Errorf("NodeType = %q, want %q", concept.NodeType, NodeTypeObject)
	}

	// Verify schema was generated
	raw, ok := concept.Schemas["definition"]
	if !ok {
		t.Fatal("missing definition schema")
	}

	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("unmarshal schema: %v", err)
	}

	if schema["$id"] != "v1:catalog:product" {
		t.Errorf("schema.$id = %v, want %q", schema["$id"], "v1:catalog:product")
	}

	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("missing properties in schema")
	}

	// Check string property
	nameProp, ok := props["name"].(map[string]any)
	if !ok {
		t.Fatal("missing 'name' property")
	}
	if nameProp["type"] != "string" {
		t.Errorf("name.type = %v, want string", nameProp["type"])
	}

	// Check bool property with default
	activeProp, ok := props["active"].(map[string]any)
	if !ok {
		t.Fatal("missing 'active' property")
	}
	if activeProp["type"] != "boolean" {
		t.Errorf("active.type = %v, want boolean", activeProp["type"])
	}
	// `active` carried @default("true") until epic memql#5375 retired
	// @default on a concept field: it was emitted as the JSON-Schema
	// `default` keyword and applied by nothing, so the assertion below
	// measured the emission of a value no insert path ever used.
	if _, present := activeProp["default"]; present {
		t.Errorf("active still emits a schema default, which memql#5375 retired: %v", activeProp["default"])
	}

	// Check enum property
	statusProp, ok := props["status"].(map[string]any)
	if !ok {
		t.Fatal("missing 'status' property")
	}
	if statusProp["type"] != "string" {
		t.Errorf("status.type = %v, want string", statusProp["type"])
	}
	enumVals, ok := statusProp["enum"].([]any)
	if !ok || len(enumVals) != 2 {
		t.Errorf("status.enum = %v, want [active, archived]", statusProp["enum"])
	}

	// Check nested object
	capsProp, ok := props["capabilities"].(map[string]any)
	if !ok {
		t.Fatal("missing 'capabilities' property")
	}
	if capsProp["type"] != "object" {
		t.Errorf("capabilities.type = %v, want object", capsProp["type"])
	}
	capsNested, ok := capsProp["properties"].(map[string]any)
	if !ok {
		t.Fatal("missing capabilities.properties")
	}
	domainsProp, ok := capsNested["domains"].(map[string]any)
	if !ok {
		t.Fatal("missing capabilities.domains")
	}
	if domainsProp["type"] != "array" {
		t.Errorf("domains.type = %v, want array", domainsProp["type"])
	}

	// Check deeply nested object
	pcProp, ok := props["shipping"].(map[string]any)
	if !ok {
		t.Fatal("missing 'shipping' property")
	}
	pcNested, ok := pcProp["properties"].(map[string]any)
	if !ok {
		t.Fatal("missing shipping.properties")
	}
	boxProp, ok := pcNested["box"].(map[string]any)
	if !ok {
		t.Fatal("missing shipping.box")
	}
	boxNested, ok := boxProp["properties"].(map[string]any)
	if !ok {
		t.Fatal("missing shipping.box.properties")
	}
	tempProp, ok := boxNested["weight"].(map[string]any)
	if !ok {
		t.Fatal("missing weight property")
	}
	if tempProp["type"] != "number" {
		t.Errorf("weight.type = %v, want number", tempProp["type"])
	}
	maxProp, ok := boxNested["maxItems"].(map[string]any)
	if !ok {
		t.Fatal("missing maxItems property")
	}
	if maxProp["type"] != "integer" {
		t.Errorf("maxItems.type = %v, want integer", maxProp["type"])
	}

	// Check required fields
	required, ok := schema["required"].([]any)
	if !ok {
		t.Fatal("missing required array")
	}
	requiredNames := make(map[string]bool)
	for _, r := range required {
		requiredNames[r.(string)] = true
	}
	if !requiredNames["name"] || !requiredNames["status"] {
		t.Errorf("required = %v, want to include 'name' and 'status'", required)
	}
}

func TestParseConceptMemQL_WithRelationships(t *testing.T) {
	content := []byte(`
@description("An item on a shelf.")
concept Item {
  partitionId          string  @required
  itemType         enum("physical", "digital")  @required
  displayName      string  @required

  @relationship(type="parent", field="partitionId", target="v1:catalog:shelf", direction="outgoing")
}
`)

	concept, err := ParseConceptMemQL(content, "v1/catalog/item")
	if err != nil {
		t.Fatalf("ParseConceptMemQL failed: %v", err)
	}

	if len(concept.Relationships) != 1 {
		t.Fatalf("expected 1 relationship, got %d", len(concept.Relationships))
	}

	rel := concept.Relationships[0]
	if rel.Type != "parent" {
		t.Errorf("relationship.Type = %q, want %q", rel.Type, "parent")
	}
	if rel.Field != "partitionId" {
		t.Errorf("relationship.Field = %q, want %q", rel.Field, "partitionId")
	}
	if rel.TargetConcept != "v1:catalog:shelf" {
		t.Errorf("relationship.TargetConcept = %q, want %q", rel.TargetConcept, "v1:catalog:shelf")
	}
}

func TestParseConceptMemQL_Comments(t *testing.T) {
	content := []byte(`
// This is a comment
@description("Test concept.")
concept Test {
  // A property comment
  name  string  @required
  /* block comment */
  age   int
}
`)

	concept, err := ParseConceptMemQL(content, "v1/test/example")
	if err != nil {
		t.Fatalf("ParseConceptMemQL failed: %v", err)
	}

	if concept.Name != "v1:test:example" {
		t.Errorf("Name = %q, want %q", concept.Name, "v1:test:example")
	}

	raw := concept.Schemas["definition"]
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	props := schema["properties"].(map[string]any)
	if _, ok := props["name"]; !ok {
		t.Error("missing 'name' property")
	}
	if _, ok := props["age"]; !ok {
		t.Error("missing 'age' property")
	}
}
