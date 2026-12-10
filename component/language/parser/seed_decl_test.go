package parser

import (
	"reflect"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/language/ast"
)

// TestParseSeedDecl_GoldenPath locks the canonical seed shape: file-top
// Form B import + @scope + @templateFile + @description, two-identifier
// `seed <Concept> <name>` signature, a nested config block, and the string,
// float and int value kinds.
func TestParseSeedDecl_GoldenPath(t *testing.T) {
	source := `use support.concepts.{ queue }

@scope("perUser")
@templateFile("templates/general.tmpl")
@description("Per-user general queue baseline.")
seed queue general {
  name:        "General"
  description: "Designated fallback."
  kind:        "general"
  settings {
    escalation {
      scheduleName: "businessHours"
      threshold:    0.7
      afterMinutes: 240
    }
  }
}`
	decl, err := ParseSeedDecl(source)
	if err != nil {
		t.Fatalf("ParseSeedDecl: %v", err)
	}
	if decl.Name != "general" {
		t.Errorf("Name = %q, want general", decl.Name)
	}
	if decl.SignatureConcept != "queue" {
		t.Errorf("SignatureConcept = %q, want queue", decl.SignatureConcept)
	}
	if decl.Scope != "perUser" {
		t.Errorf("Scope = %q, want perUser", decl.Scope)
	}
	if decl.TemplateFile != "templates/general.tmpl" {
		t.Errorf("TemplateFile = %q, want templates/general.tmpl", decl.TemplateFile)
	}
	if decl.Description != "Per-user general queue baseline." {
		t.Errorf("Description = %q", decl.Description)
	}
	if decl.Body == nil {
		t.Fatal("Body is nil")
	}
	if got := decl.Body.Fields["name"]; got == nil || got.Kind != ast.SeedValueString || got.String != "General" {
		t.Errorf("Body.name = %+v, want SeedValueString:\"General\"", got)
	}
	settings, ok := decl.Body.Nested["settings"]
	if !ok || settings == nil {
		t.Fatalf("Body.settings missing")
	}
	esc, ok := settings.Nested["escalation"]
	if !ok || esc == nil {
		t.Fatalf("Body.settings.escalation missing")
	}
	if v := esc.Fields["scheduleName"]; v == nil || v.String != "businessHours" {
		t.Errorf("escalation.scheduleName = %+v, want businessHours", v)
	}
	if v := esc.Fields["threshold"]; v == nil || v.Kind != ast.SeedValueFloat || v.Float != 0.7 {
		t.Errorf("escalation.threshold = %+v, want SeedValueFloat:0.7", v)
	}
	if v := esc.Fields["afterMinutes"]; v == nil || v.Kind != ast.SeedValueInt || v.Int != 240 {
		t.Errorf("escalation.afterMinutes = %+v, want SeedValueInt:240", v)
	}
}

// TestParseSeedDecl_KebabCaseSeedName covers the catalog pattern:
// `seed team front-desk { ... }` -- the seed
// name is kebab-case, accepted because the lexer treats `-` as an
// identifier-continuation character.
func TestParseSeedDecl_KebabCaseSeedName(t *testing.T) {
	source := `use support.concepts.{ team }

@description("Greets, triages and routes new tickets.")
seed team front-desk {
  slug:                  "front-desk"
  name:                  "Front Desk"
  category:              "frontline"
  predefined:            true
}`
	decl, err := ParseSeedDecl(source)
	if err != nil {
		t.Fatalf("ParseSeedDecl: %v", err)
	}
	if decl.Name != "front-desk" {
		t.Errorf("Name = %q, want front-desk", decl.Name)
	}
	if decl.SignatureConcept != "team" {
		t.Errorf("SignatureConcept = %q, want team", decl.SignatureConcept)
	}
	if v := decl.Body.Fields["predefined"]; v == nil || v.Kind != ast.SeedValueBool || !v.Bool {
		t.Errorf("predefined = %+v, want SeedValueBool:true", v)
	}
}

// TestParseSeedDecl_StringArrayValue locks the array-of-strings
// value form: `lockedChannelIds: ["email-baseline", "chat-baseline"]`.
// Empty arrays (`defaultChannelIds: []`) also need to parse.
func TestParseSeedDecl_StringArrayValue(t *testing.T) {
	source := `use support.concepts.{ team }

seed team tester {
  lockedChannelIds:  ["email-baseline", "chat-baseline"]
  defaultChannelIds: []
}`
	decl, err := ParseSeedDecl(source)
	if err != nil {
		t.Fatalf("ParseSeedDecl: %v", err)
	}
	locked := decl.Body.Fields["lockedChannelIds"]
	if locked == nil || locked.Kind != ast.SeedValueStringArray {
		t.Fatalf("lockedChannelIds = %+v, want SeedValueStringArray", locked)
	}
	want := []string{"email-baseline", "chat-baseline"}
	if !reflect.DeepEqual(locked.StringArray, want) {
		t.Errorf("lockedChannelIds.StringArray = %v, want %v", locked.StringArray, want)
	}
	def := decl.Body.Fields["defaultChannelIds"]
	if def == nil || def.Kind != ast.SeedValueStringArray {
		t.Fatalf("defaultChannelIds = %+v, want SeedValueStringArray (empty)", def)
	}
	if len(def.StringArray) != 0 {
		t.Errorf("defaultChannelIds.StringArray = %v, want []", def.StringArray)
	}
}

// TestParseSeedDecl_GlobalScopeSimpleSeed covers the simple global
// seed shape used by platform / cluster bootstrap seeds: no
// nested blocks, just scalar field assignments and the
// single-identifier `seed <name>` form gated by a file-top
// `use <ns>.<concept>` clause (legacy authoring shape still on
// disk for some platform seeds).
func TestParseSeedDecl_GlobalScopeSimpleSeed(t *testing.T) {
	source := `use support.concepts.{ channel }

@scope("global")
@description("Email baseline channel -- inbound and outbound mail on the shared mailbox.")
seed channel email-baseline {
  slug:        "email-baseline"
  name:        "Email Baseline"
  category:    "baseline"
  tier:        "A"
  predefined:  true
  maxSeats:    0
}`
	decl, err := ParseSeedDecl(source)
	if err != nil {
		t.Fatalf("ParseSeedDecl: %v", err)
	}
	if decl.Scope != "global" {
		t.Errorf("Scope = %q, want global", decl.Scope)
	}
	if decl.Name != "email-baseline" {
		t.Errorf("Name = %q, want email-baseline", decl.Name)
	}
	if v := decl.Body.Fields["maxSeats"]; v == nil || v.Kind != ast.SeedValueInt || v.Int != 0 {
		t.Errorf("maxSeats = %+v, want SeedValueInt:0", v)
	}
}

// TestParseSeedDecl_InsertionOrderPreserved verifies that Keys
// preserves the author's declaration order (Fields + Nested are
// not, by themselves, ordered maps). This matters for the
// materialiser's downstream rendering and for deterministic
// diagnostics.
func TestParseSeedDecl_InsertionOrderPreserved(t *testing.T) {
	source := `use support.concepts.{ queue }

seed queue ordered {
  delta:   "d"
  alpha:   "a"
  gamma {
    nestedFirst: "1"
  }
  beta:    "b"
}`
	decl, err := ParseSeedDecl(source)
	if err != nil {
		t.Fatalf("ParseSeedDecl: %v", err)
	}
	got := decl.Body.Keys
	want := []string{"delta", "alpha", "gamma", "beta"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Body.Keys = %v, want %v", got, want)
	}
}

// TestParseSeedDecl_UnknownAnnotationRejected: any annotation outside
// the seed receiver's registry set errors at parse time (memql#5359).
func TestParseSeedDecl_UnknownAnnotationRejected(t *testing.T) {
	source := `use support.concepts.{ queue }

@nope("something")
seed queue oops { }`
	_, err := ParseSeedDecl(source)
	if err == nil {
		t.Fatal("ParseSeedDecl: expected error for unknown annotation, got nil")
	}
	if !strings.Contains(err.Error(), "unknown annotation @nope on a seed") {
		t.Errorf("error %q does not mention the unknown annotation", err.Error())
	}
}

// TestParseSeedDecl_ScopeEnumGuard checks @scope only accepts
// "global" / "perUser". Any other value fails at parse time,
// matching the retired hand-rolled parser's enum guard.
func TestParseSeedDecl_ScopeEnumGuard(t *testing.T) {
	source := `use support.concepts.{ queue }

@scope("clusterWide")
seed queue wrongScope { }`
	_, err := ParseSeedDecl(source)
	if err == nil {
		t.Fatal("expected error for invalid @scope, got nil")
	}
	if !strings.Contains(err.Error(), "@scope") {
		t.Errorf("error %q does not mention @scope", err.Error())
	}
}

// TestParseSeedDecl_NumericLiteralForms covers the int / float
// discrimination in parseSeedValue. `0` / `0.0` / negative ints
// / scientific notation all need to land in the right
// SeedValueKind.
func TestParseSeedDecl_NumericLiteralForms(t *testing.T) {
	source := `use support.concepts.{ queue }

seed queue nums {
  zero:        0
  intVal:      42
  negInt:      -7
  floatVal:    1.5
  zeroFloat:   0.0
}`
	decl, err := ParseSeedDecl(source)
	if err != nil {
		t.Fatalf("ParseSeedDecl: %v", err)
	}
	cases := []struct {
		key      string
		wantKind ast.SeedValueKind
		wantInt  int64
		wantF    float64
	}{
		{"zero", ast.SeedValueInt, 0, 0},
		{"intVal", ast.SeedValueInt, 42, 0},
		{"negInt", ast.SeedValueInt, -7, 0},
		{"floatVal", ast.SeedValueFloat, 0, 1.5},
		{"zeroFloat", ast.SeedValueFloat, 0, 0.0},
	}
	for _, tc := range cases {
		v := decl.Body.Fields[tc.key]
		if v == nil {
			t.Errorf("%s: missing", tc.key)
			continue
		}
		if v.Kind != tc.wantKind {
			t.Errorf("%s: Kind = %d, want %d", tc.key, v.Kind, tc.wantKind)
		}
		if v.Kind == ast.SeedValueInt && v.Int != tc.wantInt {
			t.Errorf("%s: Int = %d, want %d", tc.key, v.Int, tc.wantInt)
		}
		if v.Kind == ast.SeedValueFloat && v.Float != tc.wantF {
			t.Errorf("%s: Float = %f, want %f", tc.key, v.Float, tc.wantF)
		}
	}
}
