package memql

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// unparsedConceptTree is a domain with one concept that parses and one that
// does not, the second placed below the first so its line is the file's.
var unparsedConceptTree = fstest.MapFS{
	"catalog/memql.toml": languageLineFile(),
	"catalog/concepts.memql": {Data: []byte(`/// An item, which parses.
@rowAuthz(clusterOwner)
concept item {
  body  string
}

/// An entry whose second field does not parse.
concept entry {
  title   string
  status  string  @@description("x")
}
`)},
}

// TestAConceptThatDoesNotParseIsASkip: a concept whose declaration fails to
// parse is not dropped without a word, or strict boot would boot without it.
// It is a ConceptSkip -- which strict boot refuses -- naming the concept, the
// line of its `concept` keyword, the parser's refusal positioned in the file,
// and concept_unparsed; the concept beside it still builds.
func TestAConceptThatDoesNotParseIsASkip(t *testing.T) {
	concepts, skips, err := BuildUnifiedConcepts(nil, unparsedConceptTree)
	if err != nil {
		t.Fatalf("BuildUnifiedConcepts: %v", err)
	}
	if _, ok := concepts["v1:catalog:item"]; !ok {
		t.Errorf("the concept that parses did not build: %d built", len(concepts))
	}
	if _, ok := concepts["v1:catalog:entry"]; ok {
		t.Error("the concept that does not parse was built")
	}
	if len(skips) != 1 {
		t.Fatalf("want one skip, got %d: %v", len(skips), skips)
	}
	s := skips[0]
	var pe *ConceptParseError
	if s.File != "catalog/concepts.memql" || s.Concept != "entry" || !errors.As(s.Err, &pe) {
		t.Fatalf("skip = %+v, want catalog/concepts.memql / entry / a *ConceptParseError", s)
	}
	if pe.RuleCode() != CodeConceptUnparsed {
		t.Errorf("code = %q, want %q", pe.RuleCode(), CodeConceptUnparsed)
	}
	for _, want := range []string{
		`concept "entry" DROPPED`,
		`line 8: concept "entry" does not parse, so it is not registered`,
		"parse error at line 10",
		"[" + CodeConceptUnparsed + "]",
	} {
		if !strings.Contains(s.String(), want) {
			t.Errorf("the skip does not say %q:\n%s", want, s.String())
		}
	}
}

// TestRowAuthzAboveAMultiLineAnnotationIsDeclared is a security test. A
// preamble walk that stopped at the first line of a multi-line annotation's
// argument list would cut every annotation above it out of the slice -- and a
// @rowAuthz there with them. A concept that states its rule would be refused as
// one that states none, and one from a mounted bundle would admit every reader.
// The tier must be DECLARED, owned by the field it names.
func TestRowAuthzAboveAMultiLineAnnotationIsDeclared(t *testing.T) {
	tree := fstest.MapFS{
		"catalog/memql.toml": languageLineFile(),
		"catalog/concepts.memql": {Data: []byte(`@rowAuthz(owner="ownerUserId")
@description(
  "An entry a person owns."
)
concept entry {
  ownerUserId  string  @required
  title        string
}
`)},
	}
	concepts, skips, err := BuildUnifiedConcepts(nil, tree)
	if err != nil {
		t.Fatalf("BuildUnifiedConcepts: %v", err)
	}
	if len(skips) != 0 {
		t.Fatalf("unexpected skips: %v", skips)
	}
	c, ok := concepts["v1:catalog:entry"]
	if !ok {
		t.Fatalf("the concept did not build: %d built", len(concepts))
	}
	if c.RowAuthz == nil {
		t.Fatal("the concept loaded on the UNDECLARED row-authz tier: the @rowAuthz above its multi-line @description was cut out of the slice")
	}
	if c.RowAuthz.Tier != languageParser.RowAuthzOwned || c.RowAuthz.Owner != "ownerUserId" {
		t.Errorf("row authz = %+v, want the owned tier on ownerUserId", *c.RowAuthz)
	}
	if c.Description != "An entry a person owns." {
		t.Errorf("description = %q, want the multi-line one", c.Description)
	}
}

// unterminatedConceptSource is a concept whose `{` never closes, above one
// that does.
const unterminatedConceptSource = `concept entry {
  title  string

@rowAuthz(clusterOwner)
concept item {
  body  string
}
`

// TestAnUnterminatedConceptIsASkip: a concept whose opening brace never
// closes must not vanish with no error and take every concept below it along
// -- its unclosed `{` would leave the rest of the file inside it, so no later
// header would be top-level. The one that does not close is a
// concept_unparsed skip, which strict boot refuses, and the one below it that
// closes builds.
func TestAnUnterminatedConceptIsASkip(t *testing.T) {
	tree := fstest.MapFS{
		"catalog/memql.toml":     languageLineFile(),
		"catalog/concepts.memql": {Data: []byte(unterminatedConceptSource)},
	}
	concepts, skips, err := BuildUnifiedConcepts(nil, tree)
	if err != nil {
		t.Fatalf("BuildUnifiedConcepts: %v", err)
	}
	if _, ok := concepts["v1:catalog:item"]; !ok {
		t.Errorf("the concept below the unterminated one did not build: %d built", len(concepts))
	}
	if len(skips) != 1 {
		t.Fatalf("want one skip, got %d: %v", len(skips), skips)
	}
	s := skips[0]
	var pe *ConceptParseError
	if s.Concept != "entry" || !errors.As(s.Err, &pe) || pe.RuleCode() != CodeConceptUnparsed {
		t.Fatalf("skip = %+v, want entry as a concept_unparsed *ConceptParseError", s)
	}
	for _, want := range []string{
		`line 1: concept "entry" does not parse, so it is not registered`,
		"is never closed",
		"[" + CodeConceptUnparsed + "]",
	} {
		if !strings.Contains(s.String(), want) {
			t.Errorf("the skip does not say %q:\n%s", want, s.String())
		}
	}
}
