package memql

import (
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// declToSpec is a test helper: parse a single struct-form spec/trait
// declaration and run it through the production converter.
func declToSpec(t *testing.T, src string) (*Spec, error) {
	t.Helper()
	decl, err := languageParser.ParseSpecDecl(src)
	if err != nil {
		t.Fatalf("ParseSpecDecl(%q) failed: %v", src, err)
	}
	return specDeclToSpec(decl, "test.memql")
}

// TestSpecRole_AllowsContextSpec confirms an actor-bound spec converts
// cleanly as a spec (not a trait). Under the binding model the spec binds
// its shape in the signature and reads the projected field by bare name.
// Classification (row vs context) is deferred to the engine-bootstrap
// binding resolver, so Kind is empty at conversion time.
func TestSpecRole_AllowsContextSpec(t *testing.T) {
	spec, err := declToSpec(t, `@description("owner only")
spec actorEnvelope requiresOwner = actor => actor.role == "owner"`)
	if err != nil {
		t.Fatalf("context-spec should be a valid spec, got: %v", err)
	}
	if spec.IsTrait {
		t.Error("IsTrait = true, want false (this is a spec)")
	}
	if spec.BoundName != "actorEnvelope" {
		t.Errorf("BoundName = %q, want actorEnvelope", spec.BoundName)
	}
}

// TestSpecRole_AllowsTrait confirms a deliberately UNBOUND trait (a row
// predicate over bare payload fields) converts cleanly as a trait.
func TestSpecRole_AllowsTrait(t *testing.T) {
	spec, err := declToSpec(t, `@description("kind is primary")
trait recordKindPrimary = row => row.kind == "primary"`)
	if err != nil {
		t.Fatalf("row predicate should be a valid trait, got: %v", err)
	}
	if !spec.IsTrait {
		t.Error("IsTrait = false, want true (this is a trait)")
	}
}

// TestRejectAuthzSpecInFilter_AllowsTrait confirms the filter-usage guard is
// a no-op: a data `trait` (IsTrait == true) bare-referenced in a filter
// passes. Under the binding model rejectAuthzSpecInFilter always returns nil.
func TestRejectAuthzSpecInFilter_AllowsTrait(t *testing.T) {
	reg := newSpecRegistry()
	if err := reg.add(&Spec{Name: "recordKindPrimary", Kind: SpecKindRow, IsTrait: true}); err != nil {
		t.Fatalf("seed trait: %v", err)
	}

	filter := &LogicalExpression{
		Op:   "&&",
		Left: &SpecReferenceExpression{Name: "recordKindPrimary"},
		Right: &ComparisonExpression{
			Field:    FieldReference{Raw: "payload.ownerUserId", Parts: []string{"payload", "ownerUserId"}},
			Operator: OpEq,
			Value:    "u1",
		},
	}
	if err := rejectAuthzSpecInFilter(filter, reg); err != nil {
		t.Fatalf("a trait in a filter must pass, got: %v", err)
	}
}
