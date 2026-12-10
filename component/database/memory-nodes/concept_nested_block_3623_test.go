package memoryNodes

import (
	"encoding/json"
	"strings"
	"testing"
)

// concept_nested_block_3623_test.go -- memql#3623.
//
// Three defects in concept nested / @variant blocks, all silent. Each half of
// this file drives the REAL emitter (ParseConceptMemQL -> Concept.validate),
// never a hand-written copy of a schema, so a change to what the builder emits
// shows up here rather than drifting away from it.
//
//  1. `!` / `@required` inside a nested object block was never emitted, and
//     neither was `additionalProperties: false` -- so a nested block enforced
//     nothing at all while the identical declaration one level up (and inside a
//     @variant branch) enforced both. The `required` half is fixed here. The
//     closed-object half followed in memql#3641, and
//     TestNestedBlock_UndeclaredKeysAreRefused is where that is pinned.
//  2. An annotation written after a nested / @variant block's closing brace was
//     left unconsumed by parsePropertyDecl and re-read by parseConceptDecl as a
//     PREFIX attribute of the next property -- exactly inverting @secret /
//     @pii / @internal.
//  3. @variant's discriminator was metadata only: `oneOf` asks that the
//     credentials object match exactly one branch, and nothing tied the branch
//     it matched to the sibling field that names it.

// nestedRequiredConcept declares one required and one optional field inside a
// nested block, plus the same pair at the top level as the oracle. The top
// level has always enforced `mustHave`; the nested block is the defect.
func nestedRequiredConcept(t *testing.T) *Concept {
	t.Helper()
	c, err := ParseConceptMemQL([]byte(`
@description("A widget with a nested block.")
concept widget {
  topMustHave  string!  @description("Enforced before memql#3623 and after it.")
  outer {
    mustHave  string!  @description("The same annotation, one level down.")
    optional  string   @description("Not required.")
  }
}
`), "v1/test/widget")
	if err != nil {
		t.Fatalf("ParseConceptMemQL: %v", err)
	}
	return c
}

// Defect 1a: `!` inside a nested block must reach the emitted schema.
func TestNestedBlock_RequiredIsEnforced(t *testing.T) {
	c := nestedRequiredConcept(t)

	// The oracle: the identical annotation at the top level.
	if err := c.validate("definition", map[string]any{
		"outer": map[string]any{"mustHave": "x"},
	}); err == nil {
		t.Fatal("top-level `topMustHave string!` was not enforced -- the oracle this test " +
			"measures the nested case against is itself broken")
	}

	err := c.validate("definition", map[string]any{
		"topMustHave": "x",
		"outer":       map[string]any{"optional": "x"},
	})
	if err == nil {
		t.Fatal("`mustHave string!` inside a nested block was NOT enforced: a payload omitting " +
			"it validated. The annotation is accepted by the parser and then dropped by the " +
			"schema builder, so the author gets no error at load and no error at insert.")
	}
	if !strings.Contains(err.Error(), "mustHave") {
		t.Errorf("rejection does not name the missing nested field: %v", err)
	}

	// The negative control: a complete nested object still validates.
	if err := c.validate("definition", map[string]any{
		"topMustHave": "x",
		"outer":       map[string]any{"mustHave": "x", "optional": "y"},
	}); err != nil {
		t.Errorf("a complete nested object was rejected: %v", err)
	}

	// An ABSENT optional nested block stays absent-legal: `required` inside an
	// object applies only when that object is present.
	if err := c.validate("definition", map[string]any{"topMustHave": "x"}); err != nil {
		t.Errorf("omitting the whole optional nested block was rejected: %v", err)
	}
}

// Defect 1b, FIXED by memql#3641, and this is the record of the sequence.
//
// A nested block used to be OPEN: an undeclared key inside one was accepted,
// while the identical key at the top level was refused. That was the memql#3623
// exposure verbatim -- a typo'd write to v1:identity:user.preferences landed
// beside the real field and the real setting kept its old value.
//
// The one-line emitter change was never the hard part; the tree not surviving
// it was. Seeds and writers that put undeclared keys into nested blocks,
// read-modify-write paths that wrote legacy keys back, and mutations that
// splatted a client's object into a block were each fixed before the flip.
// Those mutations now refuse an undeclared key instead of storing it: the
// stored key was never readable by anything, because nothing that reads the
// row knows it is there.
//
// @open is the per-block escape, for a block whose keys are data rather than
// schema; concept_open_block_3641_test.go covers it. This test is about the
// DEFAULT, which is now closed and matches the top level.
func TestNestedBlock_UndeclaredKeysAreRefused(t *testing.T) {
	c := nestedRequiredConcept(t)

	// The top level, which has always been closed. Kept as the oracle: the
	// nested case is expected to behave the same way now, so a change breaking
	// BOTH would otherwise look like agreement.
	if err := c.validate("definition", map[string]any{
		"topMustHave": "x",
		"typoAtTop":   "x",
		"outer":       map[string]any{"mustHave": "x"},
	}); err == nil {
		t.Fatal("an undeclared TOP-LEVEL key was accepted")
	}

	// The nested case, spelled as the defect memql#3623 named: a near-miss of
	// a real setting's name.
	if err := c.validate("definition", map[string]any{
		"topMustHave": "x",
		"outer":       map[string]any{"mustHave": "x", "notificationsEnabld": true},
	}); err == nil {
		t.Fatal("an undeclared key inside a nested block was ACCEPTED. It stores beside the real " +
			"field, nothing reads it, and the value the author meant to set keeps its old one -- " +
			"which for `preferences.notificationsEnabled` is a setting that stays as it was " +
			"(memql#3623 / memql#3641)")
	}

	// And the fully-declared shape still validates, so the refusal above is the
	// closure rather than the block having stopped working.
	if err := c.validate("definition", map[string]any{
		"topMustHave": "x",
		"outer":       map[string]any{"mustHave": "x", "optional": "y"},
	}); err != nil {
		t.Fatalf("a fully-declared nested block was rejected: %v", err)
	}
}

// The emitted shape, asserted separately from the behaviour so a change that
// alters the schema but not the outcome is still visible.
func TestNestedBlock_EmitsRequired(t *testing.T) {
	raw, err := nestedRequiredConcept(t).DefinitionSchema()
	if err != nil {
		t.Fatalf("DefinitionSchema: %v", err)
	}
	var doc struct {
		Properties map[string]map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	outer := doc.Properties["outer"]
	req, _ := outer["required"].([]any)
	if len(req) != 1 || req[0] != "mustHave" {
		t.Errorf("nested block emits required=%v, want [mustHave]", outer["required"])
	}
}

// Defect 2: an annotation on the same line as the closing brace of a nested or
// @variant block is REFUSED rather than silently re-bound to the next property.
//
// Refusal rather than consumption, because the lexer strips newlines: `} @x`
// and `}` then `@x` on the next line are the same token stream apart from line
// numbers, and the second spelling ALREADY means "prefix attribute of the
// following property". Consuming the annotation onto the block would have made
// a reflow -- a formatter moving `@internal` off the closing-brace line, or
// onto it -- silently change which property is hidden. There is no such thing
// as a safe silent answer here, so the ambiguous spelling gets an error naming
// both intents.
func TestNestedBlock_TrailingAnnotationIsRefused(t *testing.T) {
	for _, tc := range []struct{ name, prop, src string }{
		{
			name: "after a nested block",
			prop: "outer",
			src: `
@description("A widget.")
concept widget {
  outer { a string } @internal
  publicField string
}
`,
		},
		{
			name: "after a nested block, closing brace on its own line",
			prop: "outer",
			src: `
@description("A widget.")
concept widget {
  outer {
    a string
  } @internal
  publicField string
}
`,
		},
		{
			name: "after a @variant block",
			prop: "body",
			src: `
@description("A widget.")
concept widget {
  kind  enum("a", "b")!
  body  object!  @variant(discriminator="kind") {
    a { x string! }
    b { y string! }
  } @internal
  publicField string
}
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConceptMemQL([]byte(tc.src), "v1/test/widget")
			if err == nil {
				t.Fatal("the trailing annotation was accepted. Before memql#3623 it was " +
					"re-read as a PREFIX attribute of `publicField`, so the field the author " +
					"wrote it on stayed exposed and the next one was hidden -- exactly " +
					"inverted, and silent.")
			}
			// The diagnostic has to name the annotation, the property it was
			// written against, and the placement rule -- an author who hits
			// this needs to know which of the two intents to spell out.
			for _, want := range []string{"@internal", tc.prop, "line"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("diagnostic does not mention %q: %v", want, err)
				}
			}
		})
	}
}

// The negative control the refusal must not swallow: an annotation on a LATER
// line is the prefix form, it binds to the property that follows, and the tree
// depends on that reading everywhere a nested block is not involved.
func TestNestedBlock_PrefixAnnotationOnALaterLineStillBindsForward(t *testing.T) {
	c, err := ParseConceptMemQL([]byte(`
@description("A widget.")
concept widget {
  outer {
    a string
  }
  @internal
  publicField string
}
`), "v1/test/widget")
	if err != nil {
		t.Fatalf("the prefix form after a nested block must keep parsing: %v", err)
	}
	raw, err := c.DefinitionSchema()
	if err != nil {
		t.Fatalf("DefinitionSchema: %v", err)
	}
	var doc struct {
		Properties map[string]map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.Properties["publicField"]["x-internal"] != true {
		t.Errorf("@internal on its own line no longer binds to the following property: %v",
			doc.Properties["publicField"])
	}
	if _, ok := doc.Properties["outer"]["x-internal"]; ok {
		t.Errorf("@internal on its own line was consumed by the preceding nested block: %v",
			doc.Properties["outer"])
	}
}
