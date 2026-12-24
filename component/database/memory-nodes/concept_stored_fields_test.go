package memoryNodes

// concept_stored_fields_test.go -- a row outlives the declaration it was stored under.
// What its version before holds and its concept does not declare is stored again as it
// is, in the row and in a block of it (CreateParams.Stored). Nothing else passes that
// way. An erasure writes a version without it (WithoutUndeclared).

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/provenance"
)

// aBookOfBlocks declares a block of every kind there is.
func aBookOfBlocks(t *testing.T) *Concept {
	t.Helper()
	book, err := ParseConceptMemQL([]byte(`
concept book {
  title   string!
  pages   int
  kind    enum("paper", "sound")
  place   { room string!  lock { key string } }
  notes   []object @open { seen { by string } }
  marks   map[string]object @open { spot { at int } }
  medium  object @variant(discriminator="kind") {
    paper { sheets int! }
    sound { hours int  reader string }
  }
  parts   []object @variant(discriminator="kind") {
    leaf  { side string! }
    plate { ink string! }
  }
  about   object
  signs   []object
}
`), "v1/library/book")
	require.NoError(t, err)
	return book
}

func fromJSON(t *testing.T, raw string) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	return out
}

func TestAStoredFieldThatIsNotDeclaredIsNotJudgedAgain(t *testing.T) {
	book := aBookOfBlocks(t)
	for _, tc := range []struct {
		name    string
		stored  string
		payload string
		says    []string // what the refusal says, or nil where there is none
		silent  string   // what it does not say
	}{
		{
			name:    "as it is stored",
			stored:  `{"title":"First","shelf":"top","loans":2.5,"lent":[{"to":"ana"},null],"stand":{"row":3},"gone":null}`,
			payload: `{"title":"Second","shelf":"top","loans":2.5,"lent":[{"to":"ana"},null],"stand":{"row":3},"gone":null}`,
		},
		{
			name:    "in a new row",
			payload: `{"title":"Second","shelf":"top"}`,
			says:    []string{"'shelf' not allowed"},
		},
		{
			name:    "with another value",
			stored:  `{"title":"First","shelf":"top"}`,
			payload: `{"title":"Second","shelf":"low"}`,
			says:    []string{"'shelf' not allowed"},
		},
		{
			name:    "with another value deep in it",
			stored:  `{"title":"First","stand":{"row":3,"at":["a"]}}`,
			payload: `{"title":"Second","stand":{"row":3,"at":["b"]}}`,
			says:    []string{"'stand' not allowed"},
		},
		{
			name:    "beside one that comes new",
			stored:  `{"title":"First","shelf":"top"}`,
			payload: `{"title":"Second","shelf":"top","colour":"red"}`,
			says:    []string{"'colour' not allowed"},
			silent:  "shelf",
		},
		{
			name:    "beside a declared one that is wrong as it is stored",
			stored:  `{"title":"First","pages":"many","shelf":"top"}`,
			payload: `{"title":"Second","pages":"many","shelf":"top"}`,
			says:    []string{"expected integer, but got string"},
			silent:  "shelf",
		},
		{
			name:    "beside a declared one that is missing",
			stored:  `{"shelf":"top"}`,
			payload: `{"shelf":"top"}`,
			says:    []string{"missing properties", "title"},
		},
		{
			name:    "within a block, and in a block of that",
			stored:  `{"title":"First","place":{"room":"a","floor":2,"lock":{"key":"k","spare":["s",null]}}}`,
			payload: `{"title":"Second","place":{"room":"a","floor":2,"lock":{"key":"k","spare":["s",null]}}}`,
		},
		{
			name:    "within the blocks of a list and of a map",
			stored:  `{"title":"First","notes":[{"seen":{"by":"ana"}},{"seen":{"by":"ben","at":"noon"}}],"marks":{"front":{"spot":{"at":1,"ink":"red"}}}}`,
			payload: `{"title":"Second","notes":[{"seen":{"by":"ana"}},{"seen":{"by":"ben","at":"noon"}}],"marks":{"front":{"spot":{"at":1,"ink":"red"}}}}`,
		},
		{
			name:    "within the branch that the row names, where another has it",
			stored:  `{"title":"First","kind":"paper","medium":{"sheets":3,"reader":"ben"}}`,
			payload: `{"title":"Second","kind":"paper","medium":{"sheets":3,"reader":"ben"}}`,
		},
		{
			name:    "within the branch that the row named before this write",
			stored:  `{"title":"First","medium":{"sheets":3}}`,
			payload: `{"title":"First","kind":"sound","medium":{"sheets":3}}`,
			says:    []string{"'sheets' not allowed"},
		},
		{
			name:    "within the branch that the row named before a step of the node",
			stored:  `{"title":"First","kind":"paper","medium":{"sheets":3}}`,
			payload: `{"title":"First","kind":"sound","medium":{"sheets":3}}`,
			says:    []string{"'sheets' not allowed"},
		},
		{
			name:    "within no branch, where the write names another",
			stored:  `{"title":"First","medium":{"hours":3,"glue":true}}`,
			payload: `{"title":"First","kind":"sound","medium":{"hours":3,"glue":true}}`,
		},
		{
			name:    "within a branch that the row does not name",
			stored:  `{"title":"First","medium":{"sheets":3,"glue":true},"parts":[{"ink":"red"},{"side":"left","torn":true}]}`,
			payload: `{"title":"Second","medium":{"sheets":3,"glue":true},"parts":[{"ink":"red"},{"side":"left","torn":true}]}`,
		},
		{
			name:    "within a block of which something else is changed",
			stored:  `{"title":"First","place":{"room":"a","floor":2}}`,
			payload: `{"title":"Second","place":{"room":"b","floor":2}}`,
		},
		{
			name:    "within a block with another value",
			stored:  `{"title":"First","place":{"room":"a","floor":2}}`,
			payload: `{"title":"Second","place":{"room":"a","floor":3}}`,
			says:    []string{"'floor' not allowed"},
		},
		{
			name:    "within a block beside one that comes new",
			stored:  `{"title":"First","place":{"room":"a","floor":2}}`,
			payload: `{"title":"Second","place":{"room":"a","floor":2,"door":"red"}}`,
			says:    []string{"'door' not allowed"},
			silent:  "floor",
		},
		{
			name:    "within another block of a list",
			stored:  `{"title":"First","notes":[{"seen":{"by":"ana","at":"noon"}}]}`,
			payload: `{"title":"Second","notes":[{"seen":{"by":"ben"}},{"seen":{"by":"ana","at":"noon"}}]}`,
			says:    []string{"'at' not allowed"},
		},
		{
			name:    "within a block that the write names",
			stored:  `{"title":"First"}`,
			payload: `{"title":"Second","place":{"room":"a","floor":2}}`,
			says:    []string{"'floor' not allowed"},
		},
		{
			name:    "within a block beside a declared one that is wrong as it is stored",
			stored:  `{"title":"First","place":{"room":7,"floor":2}}`,
			payload: `{"title":"Second","place":{"room":7,"floor":2}}`,
			says:    []string{"expected string, but got number"},
			silent:  "floor",
		},
		{
			name:    "within a block beside a declared one that is missing",
			stored:  `{"title":"First","place":{"floor":2}}`,
			payload: `{"title":"Second","place":{"floor":2}}`,
			says:    []string{"missing properties", "room"},
			silent:  "floor",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stored map[string]any
			if tc.stored != "" {
				stored = fromJSON(t, tc.stored)
			}
			ctx := provenance.ContextWithProvenance(context.Background(), provenance.Direct("test"))
			store := &capturingStore{}
			_, err := book.Create(ctx, store, CreateParams{Actor: "tester", ID: "one", Payload: fromJSON(t, tc.payload), Stored: stored})
			if tc.says != nil {
				for _, says := range tc.says {
					require.ErrorContains(t, err, says)
				}
				if tc.silent != "" {
					require.NotContains(t, err.Error(), tc.silent)
				}
				require.Nil(t, store.written)
				return
			}
			require.NoError(t, err)
			require.JSONEq(t, tc.payload, string(store.written.Payload))
		})
	}
}

// A write that adds to a block or to a list names it, and answers for what it brings. What
// was there it does not name (StoredPart).
func TestAWriteAnswersForWhatItBringsIntoABlock(t *testing.T) {
	book := aBookOfBlocks(t)
	part := func(raw string) StoredPart { return StoredPart{Of: fromJSON(t, `{"of":`+raw+`}`)["of"]} }
	for _, tc := range []struct {
		name    string
		stored  map[string]any
		payload string
		says    string
	}{
		{
			name:    "beside what was there",
			stored:  map[string]any{"title": "First", "place": part(`{"floor":2}`)},
			payload: `{"title":"First","place":{"room":"b","floor":2}}`,
		},
		{
			name:    "beside what was there in a block of that",
			stored:  map[string]any{"title": "First", "place": StoredPart{Of: map[string]any{"room": "a", "floor": 2.0, "lock": part(`{"spare":"s"}`)}}},
			payload: `{"title":"First","place":{"room":"a","floor":2,"lock":{"key":"k","spare":"s"}}}`,
		},
		{
			name:    "as it was there",
			stored:  map[string]any{"title": "First", "place": part(`{"room":"a"}`)},
			payload: `{"title":"First","place":{"room":"a","floor":2}}`,
			says:    "'floor' not allowed",
		},
		{
			name:    "and brings nothing into one that is not declared",
			stored:  map[string]any{"title": "First", "stand": part(`{"row":3}`)},
			payload: `{"title":"First","stand":{"row":3}}`,
			says:    "'stand' not allowed",
		},
		{
			name:    "after the elements that were there",
			stored:  map[string]any{"title": "First", "notes": part(`[{"seen":{"by":"ana","at":"noon"}}]`)},
			payload: `{"title":"First","notes":[{"seen":{"by":"ana","at":"noon"}},{"seen":{"by":"ben"}}]}`,
		},
		{
			name:    "after one that is the same",
			stored:  map[string]any{"title": "First", "notes": part(`[{"seen":{"by":"ana","at":"noon"}}]`)},
			payload: `{"title":"First","notes":[{"seen":{"by":"ana","at":"noon"}},{"seen":{"by":"ana","at":"noon"}}]}`,
			says:    "'at' not allowed",
		},
		{
			name:    "and brings nothing into a list that is not declared",
			stored:  map[string]any{"title": "First", "loans": part(`["ana"]`)},
			payload: `{"title":"First","loans":["ana"]}`,
			says:    "'loans' not allowed",
		},
		{
			name:    "of the branch that the row names, where another has the field",
			stored:  map[string]any{"title": "First", "kind": "paper", "medium": part(`{"reader":"ben"}`)},
			payload: `{"title":"First","kind":"paper","medium":{"sheets":4,"reader":"ben"}}`,
		},
		{
			name:    "of the branch that it names itself, where another has the field",
			stored:  map[string]any{"title": "First", "medium": part(`{"reader":"ben"}`)},
			payload: `{"title":"First","kind":"paper","medium":{"sheets":4,"reader":"ben"}}`,
			says:    "'reader' not allowed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := provenance.ContextWithProvenance(context.Background(), provenance.Direct("test"))
			store := &capturingStore{}
			_, err := book.Create(ctx, store, CreateParams{Actor: "tester", ID: "one", Payload: fromJSON(t, tc.payload), Stored: tc.stored})
			if tc.says != "" {
				require.ErrorContains(t, err, tc.says)
				require.Nil(t, store.written)
				return
			}
			require.NoError(t, err)
			require.JSONEq(t, tc.payload, string(store.written.Payload))
		})
	}
}

func TestWithoutUndeclaredTakesOutWhatNoBlockHasAPlaceFor(t *testing.T) {
	const row = `{
		"title":"First", "shelf":"top", "kind":"paper",
		"place":{"room":"a","floor":2,"lock":{"key":"k","spare":"s"}},
		"notes":[{"text":"x","seen":{"by":"ana","at":"noon"}}],
		"marks":{"front":{"spot":{"at":1,"ink":"red"}}},
		"medium":{"sheets":3,"reader":"ben"},
		"parts":[{"side":"left","torn":true}],
		"about":{"any":{"thing":1}},
		"signs":[{"any":1},{"thing":[2]}]
	}`
	given := fromJSON(t, row)
	require.Equal(t, fromJSON(t, `{
		"title":"First", "kind":"paper",
		"place":{"room":"a","lock":{"key":"k"}},
		"notes":[{"text":"x","seen":{"by":"ana"}}],
		"marks":{"front":{"spot":{"at":1}}},
		"medium":{"sheets":3},
		"parts":[{"side":"left"}],
		"about":{"any":{"thing":1}},
		"signs":[{"any":1},{"thing":[2]}]
	}`), aBookOfBlocks(t).WithoutUndeclared(given))
	require.Equal(t, fromJSON(t, row), given, "the row that is given stays as it is")
}
