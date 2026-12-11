package memql

import (
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// The author-written procedural form is retired. The DSL-load entry
// point (tryParseNewFunctionSyntax) calls
// parser.RejectLegacyProceduralAuthorForm before any rewriting runs;
// every author-written .memql slice in that shape fails fast.
//
// This test verifies the end-to-end loader path, not the regex
// alone -- the langparser package has its own per-receiver coverage
// (TestRejectLegacyProceduralAuthorForm_AllReceivers).

func TestTryParseNewFunctionSyntax_RejectsLegacyProcedural(t *testing.T) {
	registry := newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:catalog:item": {Name: "v1:catalog:item"},
	})

	src := `@description("procedural author form")
func (Query) proceduralQueryName(ctx any) (any, error) {
  return concept==v1:catalog:item, nil
}`

	_, err := tryParseNewFunctionSyntax("proceduralQueryName", "query", src, "test.memql", registry)
	if err == nil {
		t.Fatal("expected rejection for author-written procedural form")
	}
	if !strings.Contains(err.Error(), "retired") {
		t.Fatalf("error should mention retirement; got %q", err.Error())
	}
	if !strings.Contains(err.Error(), "struct form") {
		t.Fatalf("error should point to the struct form; got %q", err.Error())
	}
	if !strings.Contains(err.Error(), "Query") {
		t.Fatalf("error should name the receiver; got %q", err.Error())
	}
}
