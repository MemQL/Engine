package memql

// description_flip_test.go -- description sourcing: a /// doc-comment wins
// over @description, which is the fallback; the two are never concatenated,
// and a @description-only declaration reads exactly as its annotation.

import (
	"encoding/json"
	"strings"
	"testing"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

func loadFlipProbe(t *testing.T, doc, annot string) *Function {
	t.Helper()
	var lines []string
	if doc != "" {
		lines = append(lines, "/// "+doc)
	}
	if annot != "" {
		lines = append(lines, "@description(\""+annot+"\")")
	}
	lines = append(lines,
		"logic flipProbeLogic {",
		"  args {",
		"    /// The subject arg.",
		"    a string @required",
		"  }",
		"  return args.a ?? \"\"",
		"}")
	fn, err := tryParseNewFunctionSyntax("flipProbeLogic", "logic", strings.Join(lines, "\n"), "common.logic.memql", dotAccessLoadRegistry())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return fn
}

// The engine Function.Description resolves precedence at the loader copy
// site, so every registry consumer (functions(), sense hover) inherits in
// one place.
func TestDescriptionFlip_FunctionPrecedence(t *testing.T) {
	if fn := loadFlipProbe(t, "Doc channel.", "Annot channel."); fn.Description != "Doc channel." {
		t.Errorf("both channels: Description = %q, want the /// channel", fn.Description)
	}
	if fn := loadFlipProbe(t, "Doc only.", ""); fn.Description != "Doc only." {
		t.Errorf("///-only: Description = %q", fn.Description)
	}
	if fn := loadFlipProbe(t, "", "Annot only."); fn.Description != "Annot only." {
		t.Errorf("@description-only must be the annotation's text exactly, got %q", fn.Description)
	}
}

// Function.clone must carry DocComment and the resolved Description
// together.
func TestDescriptionFlip_CloneCarriesDocComment(t *testing.T) {
	fn := loadFlipProbe(t, "Doc channel.", "Annot channel.")
	c := fn.clone()
	if c.DocComment != fn.DocComment || c.DocComment == "" {
		t.Errorf("clone dropped DocComment: %q vs %q", c.DocComment, fn.DocComment)
	}
}

// The concept-level JSON schema description agrees with Concept.Description
// (single-point precedence -- no contradictory surfaces within one concept).
func TestDescriptionFlip_ConceptSchemaCoherence(t *testing.T) {
	src := "/// Concept doc channel.\n@description(\"Concept annot channel.\")\nconcept flipCoherenceProbe {\n  ownerUserId string!\n}"
	file := parseKind(t, src)
	for _, def := range file.Definitions {
		if cd, ok := def.(*languageParser.ConceptDecl); ok {
			c, err := concept.BuildConceptFromDecl(cd, "flipCoherenceProbe")
			if err != nil {
				t.Fatal(err)
			}
			if c.Description != "Concept doc channel." {
				t.Errorf("Concept.Description = %q", c.Description)
			}
			var schema map[string]any
			if err := json.Unmarshal(c.Schemas["definition"], &schema); err != nil {
				t.Fatalf("schema: %v (keys: %v)", err, c.Schemas)
			}
			if d, _ := schema["description"].(string); d != "Concept doc channel." {
				t.Errorf("schema description = %q, disagrees with Concept.Description", d)
			}
			return
		}
	}
	t.Fatal("concept not parsed")
}
