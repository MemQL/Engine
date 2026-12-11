package memql

import (
	"sort"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/language/dslspec"
)

// The runtime names construct kinds in three tables of its own: the keywords
// the duplicate detector extracts, the module files an import may name that
// hold something other than a concept, and the receivers of the procedural
// function header, `func (Kind) name(`. A kind the language does not have is
// an entry nothing written in it can match, and a sign that the table
// describes something other than this engine. Every entry must be a construct
// of the language the engine speaks.
func TestRuntimeConstructTablesNameOnlyTheLanguagesConstructs(t *testing.T) {
	spec := dslspec.Build()
	sorted := func(table map[string]string) []string {
		keys := make([]string, 0, len(table))
		for k := range table {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}
	for _, keyword := range sorted(structFormKeywordGroups) {
		if spec.ConstructByKeyword(keyword) == nil {
			t.Errorf("structFormKeywordGroups names %q, which is not a construct of the language (dslspec)", keyword)
		}
	}
	for _, module := range sorted(nonConceptModules) {
		phrase := nonConceptModules[module]
		keyword := strings.TrimPrefix(strings.TrimPrefix(phrase, "an "), "a ")
		if spec.ConstructByKeyword(keyword) == nil {
			t.Errorf("nonConceptModules names the module %q (%s), which holds no construct of the language (dslspec)", module, phrase)
		}
	}
	header := functionDeclHeader.String()
	const lead = `func[ \t]*\([ \t]*(`
	start := strings.Index(header, lead)
	if start < 0 {
		t.Fatalf("functionDeclHeader has no procedural receiver group: %s", header)
	}
	group := header[start+len(lead):]
	group = group[:strings.Index(group, ")")]
	for _, receiver := range strings.Split(group, "|") {
		if spec.ConstructByKeyword(strings.ToLower(receiver)) == nil {
			t.Errorf("functionDeclHeader takes the receiver %q, which is not a construct of the language (dslspec)", receiver)
		}
	}
}
