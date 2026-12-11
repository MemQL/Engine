package memql

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// TestNamedInsertFormSurfacesRewriteCause: a struct-form mutation that uses
// the RETIRED named-write form `insert <Concept> { ... }` (instead of the
// canonical bare `insert { ... }`) must fail to load with an error that
// NAMES the real cause -- the retired named-write form -- rather than the
// parser's cryptic "unexpected token mutation".
//
// Were the rewrite error swallowed, the un-normalised struct source would
// fall through to the parser, which rejects the leading `mutation` keyword
// with a misleading token complaint that hides the retired form.
func TestNamedInsertFormSurfacesRewriteCause(t *testing.T) {
	registry := newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:exampleapp:canvasState": {Name: "v1:exampleapp:canvasState"},
	})

	// Named-write form -- retired. The bare `insert { ... }` form is
	// canonical; restating the concept after `insert` must be rejected.
	src := `use exampleapp.concepts.{ canvasState }

mutation canvasState mutationCreateCanvasState {
  args {
    stateId  string  @required
    kind     string  @required
  }
  insert canvasState {
    id: args.stateId
    args.kind
  }
}`

	_, err := tryParseNewFunctionSyntax(
		"mutationCreateCanvasState", "mutation",
		src, "exampleapp/mutations.memql", registry,
	)
	require.Error(t, err, "named-write form must fail to load")

	// The actionable cause -- the retired named-write form -- must be in the
	// error, not just the generic parser token complaint.
	msg := err.Error()
	require.Contains(t, msg, "retired",
		"error must surface the retired named-write rewrite cause; got: %s", msg)
	require.True(t, strings.Contains(msg, "insert"),
		"error must name the offending `insert` write block; got: %s", msg)
}

// TestBareInsertFormLoadsClean is the companion: the canonical bare
// `insert { ... }` form loads without error, so the remedy for the named
// form is "write it bare", not "accept the named form".
func TestBareInsertFormLoadsClean(t *testing.T) {
	registry := newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:exampleapp:canvasState": {Name: "v1:exampleapp:canvasState"},
	})

	src := `use exampleapp.concepts.{ canvasState }

mutation canvasState mutationCreateCanvasState {
  args {
    stateId  string  @required
    kind     string  @required
  }
  insert {
    id: args.stateId
    args.kind
  }
}`

	fn, err := tryParseNewFunctionSyntax(
		"mutationCreateCanvasState", "mutation",
		src, "exampleapp/mutations.memql", registry,
	)
	require.NoError(t, err, "bare insert form must load clean")
	require.NotNil(t, fn.MutationTemplate)
	require.Equal(t, "v1:exampleapp:canvasState", fn.MutationTemplate.Concept)
}
