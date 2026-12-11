package memql

// executor_language_status_test.go -- the languageStatus builtin:
// the MemQL line this cluster speaks, the forms the language deprecates, and
// where the DSL the answering node loaded still spells one.

import (
	"encoding/json"
	"strings"
	"testing"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/deprecation"
)

// languageStatusRow is the reply as a CLIENT decodes it. Decoded from the
// node's JSON rather than read off the Go struct, so a changed json tag fails
// here exactly as it would in a client.
type languageStatusRow struct {
	Language                string                  `json:"language"`
	Edition                 string                  `json:"edition"`
	Status                  string                  `json:"status"`
	GrammarVersion          string                  `json:"grammarVersion"`
	EditorRelease           string                  `json:"editorRelease"`
	DeprecationWindowMinors int                     `json:"deprecationWindowMinors"`
	Forms                   []languageStatusFormRow `json:"forms"`
}

type languageStatusFormRow struct {
	Rule         string                 `json:"rule"`
	Spelling     string                 `json:"spelling"`
	Replacement  string                 `json:"replacement"`
	Migrator     string                 `json:"migrator"`
	DeprecatedIn string                 `json:"deprecatedIn"`
	RefusedFrom  string                 `json:"refusedFrom"`
	State        string                 `json:"state"`
	Uses         []languageStatusUseRow `json:"uses"`
}

type languageStatusUseRow struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	Text   string `json:"text"`
}

func decodeLanguageStatus(t *testing.T, node memorynodes.MemoryNode) languageStatusRow {
	t.Helper()
	var row languageStatusRow
	if err := json.Unmarshal(node.Payload, &row); err != nil {
		t.Fatalf("payload is not the languageStatus row: %v\n%s", err, node.Payload)
	}
	return row
}

// THE STATE IS DERIVED, at the release the node was cut from, and this is the
// test that says so: nothing in the table is flipped, only the release moves.
// A cluster on 0.25 reports `refused` for a form deprecated in 0.23 with a
// two-minor window, and the same binary on 0.24 reports `deprecated` -- which
// is the promise the window makes, kept by arithmetic rather than by somebody
// remembering to edit a field.
func TestLanguageStatusReadsTheStateAtTheReleaseTheNodeWasCutFrom(t *testing.T) {
	form := deprecation.Forms()[0]
	for _, tc := range []struct {
		release string
		want    string
	}{
		{"", languageFormDeprecated}, // a dev build: unreadable, so fail-open
		{form.DeprecatedIn, languageFormDeprecated},
		{"0.24.0", languageFormDeprecated},
		{form.RefusedFrom() + ".0", languageFormRefused},
		{"1.0.0", languageFormRefused},
	} {
		restore := deprecation.SetCurrent(tc.release)
		nodes, err := (&MemQLEngine{}).evaluateLanguageStatusExpression(asCaller("owner"))
		restore()
		if err != nil {
			t.Fatalf("release %q: %v", tc.release, err)
		}
		row := decodeLanguageStatus(t, nodes[0])
		if row.Forms[0].State != tc.want {
			t.Errorf("at release %q the form reads %q, want %q", tc.release, row.Forms[0].State, tc.want)
		}
		// The window itself never moves with the asking release: the floor is a
		// fact about the form.
		if row.Forms[0].RefusedFrom != form.RefusedFrom() {
			t.Errorf("at release %q refusedFrom = %q, want the form's own %q",
				tc.release, row.Forms[0].RefusedFrom, form.RefusedFrom())
		}
	}
}

// A form is listed from the TABLE, not from the uses: an engine that loaded
// nothing still reports every form and its window, because that is the version
// of the page a person reads BEFORE they write the form. `uses` is then an
// EMPTY LIST rather than a null -- a client reads it as an array, and "no use"
// is an answer rather than a missing field.
func TestLanguageStatusListsAFormNothingUsesWithAnEmptyUseList(t *testing.T) {
	nodes, err := (&MemQLEngine{}).evaluateLanguageStatusExpression(asCaller("owner"))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 {
		t.Fatalf("got %d nodes, want 1", len(nodes))
	}

	var raw struct {
		Forms []map[string]any `json:"forms"`
	}
	if err := json.Unmarshal(nodes[0].Payload, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw.Forms) != len(deprecation.Forms()) {
		t.Fatalf("forms = %v, want one per registered form", raw.Forms)
	}
	var rules []string
	for _, f := range raw.Forms {
		rule, _ := f["rule"].(string)
		rules = append(rules, rule)
		uses, isList := f["uses"].([]any)
		if !isList || len(uses) != 0 {
			t.Errorf("a form with no use carries uses = %#v, want an empty list", f["uses"])
		}
	}
	// The table's own rule order, which Forms sorts -- so two nodes answering
	// the same table list it the same way.
	want := make([]string, 0, len(deprecation.Forms()))
	for _, f := range deprecation.Forms() {
		want = append(want, f.Rule)
	}
	if strings.Join(rules, ",") != strings.Join(want, ",") {
		t.Errorf("forms in order %v, want the table's rule order %v", rules, want)
	}
}
