package sense

import (
	"strings"
	"testing"
)

// TestScanBareRowIntrinsicSortKeys is the ordering half of the rule, the
// sibling of TestScanBareRowIntrinsicsFlagsFilters. The interesting cases are
// the ones the filter scanner never sees: keys live INSIDE string literals,
// and a literal is a key or a direction depending on its position.
func TestScanBareRowIntrinsicSortKeys(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []string // suggested `row.<Name>` replacements, in source order
	}{
		{"bare createdAt", "query widget q {\n  sort \"createdAt\", \"desc\"\n}\n", []string{"createdAt"}},
		{"bare id no direction", "query widget q {\n  sort \"id\"\n}\n", []string{"id"}},
		{"bare concept", "query widget q {\n  sort \"concept\", \"asc\"\n}\n", []string{"concept"}},
		{"case-insensitive", "query widget q {\n  sort \"CreatedAt\", \"desc\"\n}\n", []string{"createdAt"}},

		// Already namespaced -- the canonical form.
		{"row.createdAt", "query widget q {\n  sort \"row.createdAt\", \"desc\"\n}\n", nil},
		{"row.id", "query widget q {\n  sort \"row.id\"\n}\n", nil},

		// Payload properties are legitimately bare and must never flag --
		// dsl/ carries `sort "version", "desc"` today.
		{"payload version", "query widget q {\n  sort \"version\", \"desc\"\n}\n", nil},
		{"payload title", "query widget q {\n  sort \"title\"\n}\n", nil},
		{"payload-prefixed", "query widget q {\n  sort \"payload.title\", \"desc\"\n}\n", nil},
		{"payload prop ending in id", "query widget q {\n  sort \"threadId\", \"desc\"\n}\n", nil},

		// Key-vs-direction classification (mirrors parseSortFunction).
		{"multi-field both bare", "query widget q {\n  sort \"createdAt\", \"asc\", \"id\", \"desc\"\n}\n", []string{"createdAt", "id"}},
		{"direction is not a key", "query widget q {\n  sort \"version\", \"desc\", \"createdAt\", \"asc\"\n}\n", []string{"createdAt"}},
		{"omitted direction still advances", "query widget q {\n  sort \"version\", \"createdAt\"\n}\n", []string{"createdAt"}},

		// Not a sort clause.
		{"filter clause untouched", "query widget q {\n  filter row => row.name == \"createdAt\"\n}\n", nil},
		{"sortOrder does not open a clause", "query widget q {\n  sortOrder \"createdAt\", \"desc\"\n}\n", nil},

		// A construct FIELD named `sort` is an ordinary shape (it lets a
		// caller pick an ordering). Because this scanner reads literal
		// contents, a boundary-only opener check would read its annotation
		// literals as sort keys and point inside an @enum. Requiring the
		// string literal the grammar demands is what excludes it.
		{"args field named sort", "query widget q {\n  args {\n    sort  string  @enum(\"createdAt\", \"title\")\n  }\n  filter row => row.status == \"a\"\n}\n", nil},
		{"concept field named sort", "concept widget {\n  sort  string  @default(\"createdAt\")\n}\n", nil},

		// The rewriter opens the clause with a bare HasPrefix and no boundary,
		// so this IS a sort clause to the engine and must not slip the gate.
		{"no space before the literal", "query widget q {\n  sort\"createdAt\", \"desc\"\n}\n", []string{"createdAt"}},
		{"tab before the literal", "query widget q {\n  sort\t\"createdAt\", \"desc\"\n}\n", []string{"createdAt"}},
		// The rewriter separates keyword from args with unicode TrimSpace, so
		// these rewrite byte-identically to the ASCII-space form and must not
		// bypass the gate.
		{"nbsp before the literal", "query widget q {\n  sort \"createdAt\", \"desc\"\n}\n", []string{"createdAt"}},
		{"ideographic space before the literal", "query widget q {\n  sort　\"createdAt\", \"desc\"\n}\n", []string{"createdAt"}},
		{"narrow nbsp before the literal", "query widget q {\n  sort \"createdAt\", \"desc\"\n}\n", []string{"createdAt"}},

		// Comments are not authored code.
		{"line comment", "query widget q {\n  // sort \"createdAt\", \"desc\"\n}\n", nil},
		{"block comment", "query widget q {\n  /* sort \"createdAt\", \"desc\" */\n}\n", nil},
		{"trailing comment after a real clause", "query widget q {\n  sort \"createdAt\", \"desc\" // newest first\n}\n", []string{"createdAt"}},
		{"url literal does not truncate", "query widget q {\n  sort \"createdAt\", \"desc\" // see http://x\n}\n", []string{"createdAt"}},

		// An unbalanced quote does not parse, so there is no authored key.
		{"unterminated literal", "query widget q {\n  sort \"createdAt\n}\n", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits := ScanBareRowIntrinsicSortKeys(tc.src)
			var got []string
			for _, h := range hits {
				got = append(got, h.Name)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("ScanBareRowIntrinsicSortKeys(%q) = %v, want %v", tc.src, got, tc.want)
			}
		})
	}
}

// TestScanBareRowIntrinsicSortKeysPosition pins the reported position at the
// key text inside the literal, not the quote and not the clause keyword, so a
// diagnostic underlines exactly the word the author must change.
func TestScanBareRowIntrinsicSortKeysPosition(t *testing.T) {
	src := "query widget q {\n  sort \"createdAt\", \"desc\"\n}\n"
	hits := ScanBareRowIntrinsicSortKeys(src)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	// Line 2 is `  sort "createdAt", "desc"`; the key starts at rune column 9.
	if hits[0].Line != 2 || hits[0].Column != 9 {
		t.Errorf("hit at %d:%d, want 2:9", hits[0].Line, hits[0].Column)
	}
	if hits[0].Text != "createdAt" {
		t.Errorf("Text = %q, want %q", hits[0].Text, "createdAt")
	}
}

// TestScanBareRowIntrinsicSortKeysMultibyteColumn locks the rune-column
// contract against a multi-byte rune earlier on the line -- the same hazard
// the filter scanner documents, reachable here through a trailing comment or
// an adjacent key.
func TestScanBareRowIntrinsicSortKeysMultibyteColumn(t *testing.T) {
	// "prioritét" is 9 runes / 10 bytes; the second key must be reported in
	// RUNE columns.
	src := "query widget q {\n  sort \"prioritét\", \"desc\", \"createdAt\", \"desc\"\n}\n"
	hits := ScanBareRowIntrinsicSortKeys(src)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d (%+v)", len(hits), hits)
	}
	line := strings.Split(src, "\n")[1]
	wantCol := len([]rune(line[:strings.Index(line, "createdAt")])) + 1
	if hits[0].Column != wantCol {
		t.Errorf("Column = %d, want %d (rune column of the key)", hits[0].Column, wantCol)
	}
}
