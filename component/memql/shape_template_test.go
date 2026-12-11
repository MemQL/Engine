package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// singleShapeRow asserts the canonical query result envelope:
// applyShapeTemplate ALWAYS returns an array, so a single-match projection is a
// one-element []any whose sole element is the projected row map. It returns
// that row for the caller's field assertions.
func singleShapeRow(t *testing.T, value any) map[string]any {
	t.Helper()
	arr, ok := value.([]any)
	require.Truef(t, ok, "expected canonical array envelope ([]any), got %T", value)
	require.Lenf(t, arr, 1, "expected exactly one row in the envelope")
	row, ok := arr[0].(map[string]any)
	require.Truef(t, ok, "expected row to be a map[string]any, got %T", arr[0])
	return row
}

func TestRenderJSONWithNilInner(t *testing.T) {
	bundle := &memqlv1.GraphBundle{
		Nodes: []*memqlv1.MemoryNode{
			{
				Id:      "v1:test:test-1",
				Concept: "v1:test",
			},
		},
		Edges:   []*memqlv1.GraphEdge{},
		RootIds: []string{"v1:test:test-1"},
	}

	template := &shapeObject{
		Fields: map[string]shapeTemplate{
			"data": &shapeJSONFunc{Inner: nil},
		},
	}

	value, err := applyShapeTemplate(context.Background(), bundle, template, nil)
	require.NoError(t, err)

	result := singleShapeRow(t, value)
	require.Equal(t, "null", result["data"])
}

func TestRenderJSONWithLiteral(t *testing.T) {
	bundle := &memqlv1.GraphBundle{
		Nodes: []*memqlv1.MemoryNode{
			{
				Id:      "v1:test:test-1",
				Concept: "v1:test",
			},
		},
		Edges:   []*memqlv1.GraphEdge{},
		RootIds: []string{"v1:test:test-1"},
	}

	template := &shapeObject{
		Fields: map[string]shapeTemplate{
			"stringJSON": &shapeJSONFunc{Inner: &shapeLiteral{Value: "hello world"}},
			"numberJSON": &shapeJSONFunc{Inner: &shapeLiteral{Value: 42}},
			"boolJSON":   &shapeJSONFunc{Inner: &shapeLiteral{Value: true}},
		},
	}

	value, err := applyShapeTemplate(context.Background(), bundle, template, nil)
	require.NoError(t, err)

	result := singleShapeRow(t, value)
	require.Equal(t, `"hello world"`, result["stringJSON"])
	require.Equal(t, `42`, result["numberJSON"])
	require.Equal(t, `true`, result["boolJSON"])
}
