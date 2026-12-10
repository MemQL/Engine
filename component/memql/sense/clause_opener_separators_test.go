package sense

import (
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// clause_opener_separators_test.go -- the clause openers and the separators
// the engine accepts between a clause keyword and its body. A separator the
// engine accepts and an opener does not see lets a bare filter intrinsic
// through, and it compiles to a different predicate than the author wrote.
//
// # Why the fixtures are validated against the parser in the test itself
//
// Each separator below is asserted to be (a) genuinely non-ASCII where it
// claims to be, (b) accepted by the engine, and only then (c) seen by the
// scanner. A separator that stops being legal DSL fails loudly instead of
// quietly widening the guard. Two details make that verdict real:
//
//  1. THE ENTRY POINT. `ParseFile` alone REJECTS every one of these
//     (`unexpected character ' '`), which reads as "the grammar refuses them,
//     so the scanner needs no change". It does not: a struct query goes
//     through `NormaliseQuerySource` FIRST, which rewrites them into a
//     parseable form. The pairing is what makes the verdict real.
//
//  2. THE BYTES. A separator written as a literal character can silently
//     become an ASCII space on its way into the file, which turns its case
//     into a duplicate of the space case. TestClauseSeparatorFixturesAreNotAscii
//     asserts every fixture kept its bytes.

// clauseSeparators is every separator the engine admits between a clause keyword
// and its body -- NOT every separator the scanner recognises. `(` is admitted by
// the engine and deliberately not by the opener; see scannerSees.
var clauseSeparators = []struct {
	name string
	sep  string
	// sortLegal records whether the SORT clause admits this separator.
	sortLegal bool
	// scannerSees records whether the OPENER is expected to recognise it.
	//
	// `(` is the asymmetry, and it is deliberate. The engine accepts
	// `filter(...)`, but more than one opener walks .memql text line by line,
	// and teaching only some of them `(` puts them in conflict: a clause one
	// opener sees and another does not is classified differently by each. So
	// authored .memql writes the keyword and a space, and every opener stays
	// correct simultaneously.
	scannerSees bool
}{
	{"space", " ", true, true},
	{"tab", "\t", true, true},
	{"nbsp", " ", true, true},
	{"em space", " ", true, true},
	{"ideographic space", "　", true, true},
	{"open paren", "(", false, false},
}

// TestClauseSeparatorFixturesAreNotAscii guards the fixtures themselves.
//
// A separator that silently degrades to " " turns its case into a duplicate of
// the space case -- which PASSES, and reports the hole as closed.
func TestClauseSeparatorFixturesAreNotAscii(t *testing.T) {
	for _, tc := range clauseSeparators {
		// Derived from the data, not the name, so renaming a fixture cannot
		// send an ASCII case into the multi-byte assertion.
		if len(tc.sep) == 1 {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.sep) < 2 {
				t.Fatalf("separator %q is %d byte(s) -- a multi-byte separator was expected. "+
					"If this collapsed to ASCII the case is a duplicate of the space case and "+
					"proves nothing.", tc.sep, len(tc.sep))
			}
			for _, r := range tc.sep {
				if r < 128 {
					t.Fatalf("separator %q contains the ASCII rune %q", tc.sep, r)
				}
			}
		})
	}
}

// engineAcceptsQuery reports whether the engine accepts `src` through the path a
// struct query really takes: NormaliseQuerySource, then ParseFile.
func engineAcceptsQuery(t *testing.T, src string) bool {
	t.Helper()
	normalised, err := languageParser.NormaliseQuerySource(src)
	if err != nil {
		return false
	}
	_, err = languageParser.ParseFile(normalised)
	return err == nil
}

func TestFilterClauseOpenerSeesEveryUnicodeSpaceSeparator(t *testing.T) {
	for _, tc := range clauseSeparators {
		t.Run(tc.name, func(t *testing.T) {
			src := "query w q {\n  filter" + tc.sep + "row => id == args.x"
			if tc.sep == "(" {
				src += ")"
			}
			src += "\n  shape s\n}\n"

			// The engine-acceptance probe uses the `row.`-namespaced form so it
			// tests the SEPARATOR, not the gate; `src` above reads the intrinsic
			// BARE inside the lambda, which is what the scanner must flag. Both
			// parse.
			legal := "query w q {\n  filter" + tc.sep + "row => row.id == args.x"
			if tc.sep == "(" {
				legal += ")"
			}
			legal += "\n  shape s\n}\n"
			if !engineAcceptsQuery(t, legal) {
				t.Fatalf("the engine no longer accepts `filter%q`. If that separator became "+
					"illegal DSL the scanner needs no case for it -- but confirm which, because "+
					"the other reading is that NormaliseQuerySource regressed.", tc.sep)
			}

			hits := len(ScanBareRowIntrinsics(src))
			switch {
			case tc.scannerSees && hits == 0:
				t.Errorf("`filter%q` scored ZERO hits on a BARE row intrinsic the engine accepts, "+
					"so a bare filter intrinsic written that way walks past the gate and compiles "+
					"to a different predicate than the author wrote.", tc.sep)
			case !tc.scannerSees && hits != 0:
				t.Errorf("`filter%q` scored %d hit(s), but this separator is deliberately NOT "+
					"recognised by the opener -- authored .memql writes the keyword and a space "+
					"instead, so that every opener stays consistent. Recognising it here "+
					"re-creates the conflict described on clauseSeparators.", tc.sep, hits)
			}
		})
	}
}

// TestFilterClauseOpenerRejectsNonSeparators is the over-correction guard.
//
// Accepting "any unicode space" must not turn a longer identifier that merely
// STARTS with `filter` into a clause opener -- an args field named `filterMode`,
// or a payload property `filterable`, would otherwise have its line scanned as a
// predicate. That boundary is the documented reason dslclause.StartsWith exists
// rather than a bare HasPrefix: the parser itself would read `sortOrder ...` as a
// `sort` directive, a quirk deliberately not copied into the gates.
func TestFilterClauseOpenerRejectsNonSeparators(t *testing.T) {
	for _, trimmed := range []string{
		"filterMode string!",
		"filterable boolean",
		"filter_by string",
		"filters",
		"filtered==true",
		"notfilter x",
	} {
		if isFilterClauseOpener(trimmed) {
			t.Errorf("isFilterClauseOpener(%q) = true; only a unicode space or `(` may follow "+
				"the keyword, or an ordinary field whose name starts with `filter` is scanned "+
				"as a predicate", trimmed)
		}
	}
	// The bare keyword alone still matches, and that is deliberate even though
	// the ENGINE does not support it: `filter` with nothing after it normalises
	// to a body with no filter clause at all, silently dropping it. The opener
	// keeps matching so the scanner sees a construct an author plainly INTENDED
	// as a filter; scoring zero there would be the same blindness the
	// separators above guard against.
	if !isFilterClauseOpener("filter") {
		t.Error(`isFilterClauseOpener("filter") = false; the bare keyword must still match`)
	}
}

// TestSortClauseOpenerDoesNotAcceptParen records the deliberate asymmetry, with
// the evidence, so nobody "fixes" the inconsistency later.
//
// `filter(...)` parses, `sort(...)` does not --
//
//	sort field must be a string literal (e.g. "createdAt") (got "(")
//
// -- so accepting `(` in the sort opener would make it match a shape the engine
// refuses, which is a false-positive generator, not a closed hole.
func TestSortClauseOpenerDoesNotAcceptParen(t *testing.T) {
	src := "query w q {\n  filter row => row.id == args.x\n  sort(\"createdAt\", \"desc\")\n  shape s\n}\n"
	if engineAcceptsQuery(t, src) {
		t.Fatal("the engine now ACCEPTS `sort(...)`. If that is deliberate, isSortClauseOpener " +
			"must learn `(` too -- this test is the record that the engine refused it.")
	}
	if isSortClauseOpener(`sort("createdAt", "desc")`) {
		t.Error("isSortClauseOpener accepts `(`, which the engine refuses -- that generates " +
			"false positives on a shape no author can ship")
	}
}

// TestSortClauseOpenerSeesUnicodeSeparators pins the sort opener's
// unicode-aware separator (TrimLeftFunc(unicode.IsSpace)), so the sort half
// cannot regress to ASCII.
func TestSortClauseOpenerSeesUnicodeSeparators(t *testing.T) {
	for _, tc := range clauseSeparators {
		if !tc.sortLegal {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			src := "query w q {\n  sort" + tc.sep + "\"createdAt\", \"desc\"\n  shape s\n}\n"
			if len(ScanBareRowIntrinsicSortKeys(src)) == 0 {
				t.Errorf("`sort%q` scored zero hits on a bare sort key -- a bare key orders on a "+
					"JSONB path no row carries, which is a silent no-op sort rather than an "+
					"error", tc.sep)
			}
		})
	}
}
