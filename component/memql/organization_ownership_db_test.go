package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	langparser "github.com/MemQL/Engine/component/language/parser"
)

func organizationInsert(t *testing.T, e *MemQLEngine, ctx context.Context, concept, id string, payload map[string]any) error {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.Execute(ctx, fmt.Sprintf(`insert(%s, id=%s, payload=%s)`, langparser.QuoteString(concept), langparser.QuoteString(id), encoded))
	return err
}
