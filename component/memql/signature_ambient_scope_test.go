package memql

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// signature_ambient_scope_test.go -- the ambient scope of a construct's
// SIGNATURE concept (`mutation <Concept> <name>`). An unimported signature
// concept binds only in the file's own namespace, and the namespace hint is
// the file's whole directory path, never its last segment.
//
// Every test here uses a NESTED origin, `catalog/items/probe.memql`, because
// that is the shape where the two disagree: assembly for that file emits
// `v1:catalog/items:*`, while the last segment says `items`. And `items` is
// not a namespace this file declares under -- it is a foreign domain any
// MEMQL_DSL_PATH bundle may claim, since it is not a core domain and
// RegisterTree permits it.
//
// The fixtures are stubRegistry rather than the real tree on purpose: the
// widening is only observable when BOTH `v1:items:widget` and
// `v1:catalog/items:widget` exist, so a bare trailing-segment match cannot
// pick one and the HINT decides. With only the foreign concept registered,
// resolveBareConceptNameWithNamespace returns its single match whatever the
// hint is, and the test would pass for the wrong reason.

// stubRegistry is a fixed concept set implementing the two-method Registry
// interface, so a fixture can state exactly which ids exist without depending
// on the real tree (the same reason the sibling canonicalId gate takes its
// declaredNS explicitly).
type stubRegistry struct{ ids []string }

func (s stubRegistry) List() []*memoryNodes.Concept {
	out := make([]*memoryNodes.Concept, 0, len(s.ids))
	for _, id := range s.ids {
		out = append(out, stubConcept(id))
	}
	return out
}

func (s stubRegistry) Get(name string) (*memoryNodes.Concept, error) {
	for _, id := range s.ids {
		if id == name {
			return stubConcept(id), nil
		}
	}
	return nil, fmt.Errorf("concept %q not registered", name)
}

// stubConcept is a concept that exists and declares no fields. It carries an
// EMPTY definition schema rather than none: a query's edition-2026 filter is
// lowered at load against the bound concept's declared fields,
// and a concept with no definition at all is refused there -- "read the
// declared fields" -- before the scope rule under test is reached. The
// fixtures' filters read only row intrinsics, which need no declaration.
func stubConcept(id string) *memoryNodes.Concept {
	return &memoryNodes.Concept{Name: id, NodeType: "object", Schemas: map[string]json.RawMessage{
		"definition": json.RawMessage(`{"type":"object","properties":{}}`),
	}}
}

const nestedForeignOrigin = "catalog/items/probe.memql"

// TestSignatureAmbientBind_NestedOriginUsesItsOwnNamespace asserts on the
// MUTATION WRITE TARGET, not only on BoundConcept: `catalog/items/probe.memql`
// binds `v1:catalog/items:widget`, and the hint is NOT the last path segment,
// so a foreign domain literally named `items` is never reachable ambiently
// from here.
//
// The write target is the whole point. There are two signature resolution
// sites: one rewrites the AST (the write target, the query filter) and one
// derives BoundConcept. Gating only the second would leave
// `BoundConcept == ""` while `MutationTemplate.Concept` was still
// `v1:items:widget` -- a defect a test that only looked at BoundConcept would
// miss. Asserting the write target is what makes this test able to fail.
func TestSignatureAmbientBind_NestedOriginUsesItsOwnNamespace(t *testing.T) {
	reg := stubRegistry{ids: []string{"v1:items:widget", "v1:catalog/items:widget"}}

	src := `mutation widget probeWrite {
  args {
    widgetId string @required
  }
  insert {
    id: args.widgetId
    createdAt: now
  }
}`

	fn, err := tryParseNewFunctionSyntax("probeWrite", "mutation", src, nestedForeignOrigin, reg)
	if err != nil {
		t.Fatalf("same-domain ambient bind must still load: %v", err)
	}
	if fn.MutationTemplate == nil {
		t.Fatal("mutation template missing")
	}
	// The hint is the file's NAMESPACE -- the whole directory path. It is not
	// the LAST segment, which would bind the foreign "v1:items:widget" also in
	// this registry, and that is the hazard this test exists for.
	if got := fn.MutationTemplate.Concept; got != "v1:catalog/items:widget" {
		t.Errorf("mutation write target = %q, want %q -- the ambient hint is the origin's own namespace (its whole directory path), never its last segment", got, "v1:catalog/items:widget")
	}
	if got := fn.BoundConcept; got != "v1:catalog/items:widget" {
		t.Errorf("BoundConcept = %q, want %q -- both signature sites must agree", got, "v1:catalog/items:widget")
	}
}

// TestSignatureAmbientBind_ForeignNamespaceIsRefused is the gate itself: a
// nested file whose subdirectory name collides with a foreign namespace, and
// NOTHING in the tree its root domain could have declared under that name.
//
// The refusal is a HARD ERROR, matching the sibling canonicalId path. A silent
// blank would be worse than no gate: an empty BoundConcept makes
// markSecretArgsFields a no-op, disabling @secret argument redaction, and
// skips ensureBoundConceptFilter -- while the ungated rewrite site stamps the
// foreign write target anyway.
func TestSignatureAmbientBind_ForeignNamespaceIsRefused(t *testing.T) {
	// Only the FOREIGN concept exists. `catalog/items` never declared a widget.
	reg := stubRegistry{ids: []string{"v1:items:widget"}}

	src := `mutation widget probeWrite {
  args {
    widgetId string @required
  }
  insert {
    id: args.widgetId
    createdAt: now
  }
}`

	fn, err := tryParseNewFunctionSyntax("probeWrite", "mutation", src, nestedForeignOrigin, reg)
	if err == nil {
		// Name the exact failure mode, so a failure reads as the defect it is
		// rather than as "a test went red".
		target, bound := "<nil template>", fn.BoundConcept
		if fn.MutationTemplate != nil {
			target = fn.MutationTemplate.Concept
		}
		t.Fatalf("ambient bind to a FOREIGN namespace must be refused, got a loaded function: write target = %q, BoundConcept = %q", target, bound)
	}
	if !strings.Contains(err.Error(), "widget") || !strings.Contains(err.Error(), "use ") {
		t.Errorf("refusal must name the concept and the import that fixes it, got: %v", err)
	}
}

// TestSignatureAmbientBind_QueryFilterIsGated is the query-side half of the
// same assertion. A refused signature bind must not leave a query filtering on
// a foreign concept -- the rewrite site sets a `concept ==` filter from the same
// symbol table that sets a mutation's write target, so gating one and not the
// other would leave the read path widened.
func TestSignatureAmbientBind_QueryFilterIsGated(t *testing.T) {
	src := `query widget probeRead {
  args {
    widgetId string @required
  }
  filter row => row.id == args.widgetId
}`

	// Refused: only the foreign concept exists.
	if _, err := tryParseNewFunctionSyntax("probeRead", "query", src,
		nestedForeignOrigin, stubRegistry{ids: []string{"v1:items:widget"}}); err == nil {
		t.Error("query with a foreign ambient signature bind must be refused, got nil error")
	}

	// Admitted, and bound to the file's OWN namespace rather than to the
	// foreign domain that shares its last path segment.
	fn, err := tryParseNewFunctionSyntax("probeRead", "query", src,
		nestedForeignOrigin, stubRegistry{ids: []string{"v1:items:widget", "v1:catalog/items:widget"}})
	if err != nil {
		t.Fatalf("same-namespace ambient query bind must load: %v", err)
	}
	if got := fn.BoundConcept; got != "v1:catalog/items:widget" {
		t.Errorf("query BoundConcept = %q, want %q", got, "v1:catalog/items:widget")
	}
	// The filter the engine actually executes must name the same id. Reading it
	// off the rendered expression rather than off BoundConcept is deliberate:
	// BoundConcept agreeing while the executed filter disagrees is exactly the
	// split a gate on one site alone would ship.
	if src := fn.ExprSource; strings.Contains(src, "v1:items:widget") {
		t.Errorf("query filter still references the foreign concept: %s", src)
	}
}

// TestSignatureAmbientBind_ExplicitImportStillWins pins the boundary of the
// gate. An explicit file-top import IS the authorization for a cross-domain
// reference, so the scope check must not apply to it -- otherwise every
// legitimate cross-domain signature binding breaks.
//
// The one exception is the COLLIDING case, and this fixture is it: the
// importing domain declares `widget` TOO, so an unaliased import would
// silently take the name away from every construct in the file that wanted the
// local one -- binding the wrong concept and reporting OK=true, on the path
// that derives row ids and compiles filters. There is no way to guess which was
// meant, so the unaliased import is refused and the ALIAS is how the author
// says.
//
// A cross-domain binding whose domain declares no concept of that name needs
// no alias: nothing is being captured. The alias below keeps what this test
// protects -- that an explicit import beats the ambient domain -- while making
// which `widget` is meant something the file states rather than something the
// reader has to know the resolution order to work out.
func TestSignatureAmbientBind_ExplicitImportStillWins(t *testing.T) {
	reg := stubRegistry{ids: []string{"v1:items:widget", "v1:catalog:widget"}}

	src := `use items.concepts.{ widget as itemsWidget }

mutation itemsWidget probeWrite {
  args {
    widgetId string @required
  }
  insert {
    id: args.widgetId
    createdAt: now
  }
}`

	fn, err := tryParseNewFunctionSyntax("probeWrite", "mutation", src, nestedForeignOrigin, reg)
	if err != nil {
		t.Fatalf("explicit cross-domain import must still load: %v", err)
	}
	if fn.MutationTemplate == nil {
		t.Fatal("mutation template missing")
	}
	if got := fn.MutationTemplate.Concept; got != "v1:items:widget" {
		t.Errorf("explicit import must win over the ambient domain: write target = %q, want %q", got, "v1:items:widget")
	}
}

// TestSignatureAmbientBind_OriginlessAuthoredConstructUngated documents the one
// case the gate deliberately does NOT cover, so that it is a recorded boundary
// rather than a hole someone finds later.
//
// A construct whose origin has no directory -- "authored:<kind>:<name>", say
// -- has no assembly directory and no domain to be ambient WITHIN. There is no
// last-path-segment for a foreign namespace to collide with, which is the
// widening this rule closes. Both signature sites resolve such origins by
// unique trailing-segment match; tightening that would change behaviour for
// every origin-less construct.
func TestSignatureAmbientBind_OriginlessAuthoredConstructUngated(t *testing.T) {
	reg := stubRegistry{ids: []string{"v1:items:widget"}}

	src := `mutation widget probeWrite {
  args {
    widgetId string @required
  }
  insert {
    id: args.widgetId
    createdAt: now
  }
}`

	fn, err := tryParseNewFunctionSyntax("probeWrite", "mutation", src, "authored:mutation:probeWrite", reg)
	if err != nil {
		t.Fatalf("origin-less authored construct must keep resolving by unique match: %v", err)
	}
	if fn.MutationTemplate == nil || fn.MutationTemplate.Concept != "v1:items:widget" {
		t.Errorf("origin-less authored construct: want write target %q, got %+v", "v1:items:widget", fn.MutationTemplate)
	}
}
