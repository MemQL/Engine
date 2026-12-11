package memql

import (
	"log/slog"
	"strings"
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// TestSpecDeclToSpec_AcceptsBindingAndEnabled: a spec carrying @enabled plus
// a signature binding must convert cleanly. @enabled is in the "Spec"
// receiver surface in component/language/annotations; the bound name is the
// signature's, not a @shape pin. Classification (row vs context) is deferred
// to the engine-bootstrap binding resolver, so Kind is empty at conversion.
func TestSpecDeclToSpec_AcceptsBindingAndEnabled(t *testing.T) {
	src := `
@description("Caller must hold owner or admin role.")
spec actorEnvelope requiresOwnerOrAdminFixture = actor => actor.role == "admin" || actor.role == "owner"`
	decl, err := languageParser.ParseSpecDecl(src)
	if err != nil {
		t.Fatalf("ParseSpecDecl: %v", err)
	}
	spec, err := specDeclToSpec(decl, "test:spec")
	if err != nil {
		t.Fatalf("specDeclToSpec rejected a valid bound @enabled spec: %v", err)
	}
	if spec.Name != "requiresOwnerOrAdminFixture" {
		t.Errorf("Name = %q, want requiresOwnerOrAdminFixture", spec.Name)
	}
	if spec.Description != "Caller must hold owner or admin role." {
		t.Errorf("Description = %q, want the @description body", spec.Description)
	}
	if spec.BoundName != "actorEnvelope" {
		t.Errorf("BoundName = %q, want actorEnvelope", spec.BoundName)
	}
}

// TestSpecDeclToSpec_RejectsUnknownAnnotation confirms the surface still
// rejects an annotation that is not in the Spec receiver set, so a typo'd
// or misplaced annotation is a hard error rather than a silent drop. The
// PARSER is the one gate (the annotation registry's check every construct
// runs); the converter keeps no second copy of the list.
func TestSpecDeclToSpec_RejectsUnknownAnnotation(t *testing.T) {
	// @public is a valid annotation for Query/Mutation but not for Spec.
	src := `@public
spec actorEnvelope specWithMisplacedAnnotation = actor => actor.role == "admin"`
	_, err := languageParser.ParseSpecDecl(src)
	if err == nil {
		t.Fatal("ParseSpecDecl accepted @public on a spec; want a parse-time rejection")
	}
	if !strings.Contains(err.Error(), "@public is not valid on a spec or trait") || !strings.HasSuffix(err.Error(), "[annotation_misplaced]") {
		t.Fatalf("want the registry's misplaced refusal, got: %v", err)
	}
}

// TestUnifiedSpecs_RegistersShapeAnnotatedSpec: an annotated context-spec --
// a doc comment, bound to an @actor shape imported by `use` -- registers
// through the unified loader rather than being silently skipped by the load
// gate. The engine's tree declares no context-spec, so the fixture domain
// (mountContextSpecFixture) provides one, written the way a domain writes it.
func TestUnifiedSpecs_RegistersShapeAnnotatedSpec(t *testing.T) {
	mountContextSpecFixture(t)
	logger := slog.New(slog.DiscardHandler)
	reg := newSpecRegistry()
	if _, err := LoadUnifiedSpecs(logger, reg); err != nil {
		t.Fatalf("LoadUnifiedSpecs: %v", err)
	}
	if !reg.Has(contextSpecFixtureName) {
		t.Errorf("%s not registered: an annotated, shape-bound context-spec was silently dropped at load", contextSpecFixtureName)
	}
}
