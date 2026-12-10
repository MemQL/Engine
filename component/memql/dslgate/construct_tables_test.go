package dslgate

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/language/dslspec"
)

// The gates name construct kinds in tables of their own: the flat kinds the
// import gate is for, the kinds its declaration pass reads, and the
// row-accessing kinds the authorization gates classify. A kind the language
// does not have is an entry nothing written in it can match, and a sign that
// the table describes something other than this engine. Every entry must be a
// construct of the language the engine speaks.
func TestGateConstructTablesNameOnlyTheLanguagesConstructs(t *testing.T) {
	spec := dslspec.Build()
	tables := map[string][]string{
		"flatKinds":         sortedKinds(flatKinds),
		"declLineRe":        keywordAlternatives(t, declLineRe),
		"ConstructHeaderRe": keywordAlternatives(t, ConstructHeaderRe),
	}
	for table, kinds := range tables {
		for _, kind := range kinds {
			if spec.ConstructByKeyword(kind) == nil {
				t.Errorf("%s names %q, which is not a construct of the language (dslspec)", table, kind)
			}
		}
	}
}

// keywordRunRe finds a pattern's group of alternative keywords, `(a|b|c)`.
var keywordRunRe = regexp.MustCompile(`\(((?:[a-z]+\|)+[a-z]+)\)`)

// keywordAlternatives returns the keywords of the first `(a|b|c)` group in re.
func keywordAlternatives(t *testing.T, re *regexp.Regexp) []string {
	t.Helper()
	m := keywordRunRe.FindStringSubmatch(re.String())
	if m == nil {
		t.Fatalf("no group of keyword alternatives in %s", re)
	}
	return strings.Split(m[1], "|")
}

// sortedKinds returns a kind set's members in order, so a failure reads the
// same on every run.
func sortedKinds(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
