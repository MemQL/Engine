package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// These tests cover the named-shape resolution path end to end: if any link
// breaks, every query that uses a named shape returns empty `data`. The chain
// is:
//
//	shape(filter, "name") -> parser -> ShapeExpression{TemplateName}
//	                        -> parseShapeExpressionString (string -> shapeTemplate)
//	                        -> convertShapeDefinitionTemplate (map -> shapeTemplate)
//	                        -> resolveNamedShape (registry lookup + convert)
//	                        -> applyShapeTemplate at runtime

// --- parseShapeExpressionString ----------------------------------------------

// parseShapeExpressionString receives the output of the relaxed shape parser,
// which stores node() calls as escaped strings (e.g., `node(\"id\")`). If the
// JSON-strict fallback fires instead, it receives the unescaped form
// (`node("id")`). Both have to round-trip to a shapeNodeFunc with the right
// FieldReference parts -- else every field quietly renders as nil at runtime.
func TestParseShapeExpressionString_EscapedFromRelaxedParser(t *testing.T) {
	tmpl, err := parseShapeExpressionString(`node(\"id\")`)
	require.NoError(t, err)
	fn, ok := tmpl.(*shapeNodeFunc)
	require.Truef(t, ok, "expected shapeNodeFunc, got %T", tmpl)
	require.Len(t, fn.Fields, 1)
	require.Equal(t, "id", fn.Fields[0].Raw)
	require.Equal(t, []string{"id"}, fn.Fields[0].Parts)
}

func TestParseShapeExpressionString_UnescapedFromJSONFallback(t *testing.T) {
	tmpl, err := parseShapeExpressionString(`node("id")`)
	require.NoError(t, err)
	fn, ok := tmpl.(*shapeNodeFunc)
	require.True(t, ok)
	require.Len(t, fn.Fields, 1)
	require.Equal(t, "id", fn.Fields[0].Raw)
}

func TestParseShapeExpressionString_NestedPath(t *testing.T) {
	tmpl, err := parseShapeExpressionString(`node(\"payload.partitionId\")`)
	require.NoError(t, err)
	fn, ok := tmpl.(*shapeNodeFunc)
	require.True(t, ok)
	require.Len(t, fn.Fields, 1)
	require.Equal(t, "payload.partitionId", fn.Fields[0].Raw)
	require.Equal(t, []string{"payload", "partitionId"}, fn.Fields[0].Parts)
}

func TestParseShapeExpressionString_MultipleFields(t *testing.T) {
	tmpl, err := parseShapeExpressionString(`node(\"id\", \"payload.name\")`)
	require.NoError(t, err)
	fn, ok := tmpl.(*shapeNodeFunc)
	require.True(t, ok)
	require.Len(t, fn.Fields, 2)
	require.Equal(t, "id", fn.Fields[0].Raw)
	require.Equal(t, "payload.name", fn.Fields[1].Raw)
}

func TestParseShapeExpressionString_EmptyFallsThroughToLiteral(t *testing.T) {
	tmpl, err := parseShapeExpressionString("")
	require.NoError(t, err)
	lit, ok := tmpl.(*shapeLiteral)
	require.True(t, ok)
	require.Equal(t, "", lit.Value)
}

func TestParseShapeExpressionString_NonNodeCallBecomesLiteral(t *testing.T) {
	// Strings that aren't `node(...)` calls are preserved as literal values.
	tmpl, err := parseShapeExpressionString("production")
	require.NoError(t, err)
	lit, ok := tmpl.(*shapeLiteral)
	require.True(t, ok)
	require.Equal(t, "production", lit.Value)
}

// --- convertShapeDefinitionTemplate ------------------------------------------

// convertShapeDefinitionTemplate is the bridge between the loaded shape
// definition (a map[string]any from either relaxed or JSON parsing) and the
// compiled runtime shapeTemplate tree. The test covers the three input flavors
// it handles: function-call strings, literal strings, and nested objects.
func TestConvertShapeDefinitionTemplate_MixedFieldTypes(t *testing.T) {
	tmpl := map[string]any{
		"id":             `node(\"id\")`,
		"displayName":    `node(\"payload.displayName\")`,
		"lifecycleState": "production", // literal fallback
		"nested": map[string]any{
			"partitionId": `node(\"payload.partitionId\")`,
		},
	}

	converted, err := convertShapeDefinitionTemplate(tmpl)
	require.NoError(t, err)

	obj, ok := converted.(*shapeObject)
	require.True(t, ok)
	require.Len(t, obj.Fields, 4)

	idNode, ok := obj.Fields["id"].(*shapeNodeFunc)
	require.True(t, ok)
	require.Equal(t, "id", idNode.Fields[0].Raw)

	nameNode, ok := obj.Fields["displayName"].(*shapeNodeFunc)
	require.True(t, ok)
	require.Equal(t, "payload.displayName", nameNode.Fields[0].Raw)

	lit, ok := obj.Fields["lifecycleState"].(*shapeLiteral)
	require.True(t, ok)
	require.Equal(t, "production", lit.Value)

	nestedObj, ok := obj.Fields["nested"].(*shapeObject)
	require.True(t, ok)
	spaceNode, ok := nestedObj.Fields["partitionId"].(*shapeNodeFunc)
	require.True(t, ok)
	require.Equal(t, "payload.partitionId", spaceNode.Fields[0].Raw)
}

// --- resolveNamedShape + shape loader -----------------------------------------

// TestResolveNamedShape_EndToEnd exercises the engine-level resolver against a
// minimal in-memory ShapeRegistry. This is the exact lookup path hit at
// execution time via engine.Execute when plan.ShapeTemplateName is non-empty.
func TestResolveNamedShape_EndToEnd(t *testing.T) {
	registry := newShapeRegistry()
	require.NoError(t, registry.add(&ShapeDefinition{
		Name: "itemFull",
		Template: map[string]any{
			"id":          `node(\"id\")`,
			"partitionId": `node(\"payload.partitionId\")`,
			"text":        `node(\"payload.text\")`,
		},
	}))

	engine := &MemQLEngine{shapes: registry}
	resolved, err := engine.resolveNamedShape("itemFull")
	require.NoError(t, err)
	require.NotNil(t, resolved)

	obj, ok := resolved.(*shapeObject)
	require.True(t, ok)
	require.Contains(t, obj.Fields, "id")
	require.Contains(t, obj.Fields, "partitionId")
	require.Contains(t, obj.Fields, "text")

	_, ok = obj.Fields["id"].(*shapeNodeFunc)
	require.True(t, ok, "id should be shapeNodeFunc, not shapeLiteral")
}

func TestResolveNamedShape_MissingShapeReturnsError(t *testing.T) {
	engine := &MemQLEngine{shapes: newShapeRegistry()}
	_, err := engine.resolveNamedShape("doesNotExist")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found")
}

func TestResolveNamedShape_NilRegistryReturnsError(t *testing.T) {
	engine := &MemQLEngine{}
	_, err := engine.resolveNamedShape("anything")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not initialized")
}
