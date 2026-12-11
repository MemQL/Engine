package memql

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// TestExecuteStringRefusesTheCommaConnective checks, at the engine's own seam,
// that the string a client sends to Execute cannot spell OR with a comma. The
// refusal reaches the caller as the parser's *RetiredFormError, carrying
// retired_comma_connective -- the code the edition-2026 grammar refuses the
// same comma with in a .memql file -- so a caller keys on one code whichever
// grammar met it. The `||` spelling the refusal points to parses.
func TestExecuteStringRefusesTheCommaConnective(t *testing.T) {
	eng := newParserTestEngine(t)
	for _, tc := range []struct{ comma, pipe string }{
		{"concept==v1:catalog:item, concept==v1:catalog:entry", "concept==v1:catalog:item || concept==v1:catalog:entry"},
		{"concept==v1:catalog:item&&payload.active==true,concept==v1:catalog:entry", "concept==v1:catalog:item&&payload.active==true||concept==v1:catalog:entry"},
		// a comma inside parentheses: read as OR, it would turn the ownership
		// conjunct into a disjunct
		{"concept==v1:test:record && (ownerUserId==actor.userId, visibility==\"public\")", "concept==v1:test:record && (ownerUserId==actor.userId || visibility==\"public\")"},
		{"parentOf(concept==v1:catalog:item, concept==v1:catalog:entry)", "parentOf(concept==v1:catalog:item || concept==v1:catalog:entry)"},
		{"sort(paginate((concept==v1:catalog:item, concept==v1:catalog:entry), 10), \"createdAt\", \"desc\")", "sort(paginate((concept==v1:catalog:item || concept==v1:catalog:entry), 10), \"createdAt\", \"desc\")"},
	} {
		t.Run(tc.comma, func(t *testing.T) {
			_, err := eng.Parse(tc.comma)
			require.Errorf(t, err, "the engine must refuse %q", tc.comma)
			var rf *languageParser.RetiredFormError
			require.Truef(t, errors.As(err, &rf), "%q: got %T (%v), want the parser's *RetiredFormError", tc.comma, err, err)
			require.Equal(t, "retired_comma_connective", rf.RuleCode())
			require.Contains(t, err.Error(), "write ||")

			_, err = eng.Parse(tc.pipe)
			require.NoErrorf(t, err, "the || spelling must parse: %q", tc.pipe)
		})
	}
}
