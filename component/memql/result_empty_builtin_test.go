package memql

import "testing"

func TestEmptyLogicObjectRemainsAValue(t *testing.T) {
	// Empty objects are meaningful logic outputs; their shape cannot tell a
	// client whether they were an empty builtin node map.
	_, data, err := NewResultWithOutput(map[string]any{}).ToAPIResult()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 1 || data[0].GetStructValue() == nil || len(data[0].GetStructValue().GetFields()) != 0 {
		t.Fatalf("empty object was lost: %v", data)
	}
}
