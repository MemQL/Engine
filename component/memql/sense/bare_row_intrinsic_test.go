package sense

import (
	"strings"
	"testing"
)

// TestScanBareRowIntrinsicsFlagsFilters: a filter predicate that names a row
// intrinsic bare is found, with the replacement to suggest. The canonical row.
// form, other namespaces, comments and string literals are not.
func TestScanBareRowIntrinsicsFlagsFilters(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string // the intrinsic that should be flagged, "" for no diagnostic
	}{
		// Edition 2026 reads every field through the lambda parameter, so a bare
		// intrinsic in a filter is `id` written where `row.id` was meant. The
		// load refuses the name; this rule names the fix at the token.
		{"bare id", "query widget q {\n  filter row => id == args.widgetId\n}\n", "id"},
		{"bare id tight", "query widget q {\n  filter row => id==args.widgetId\n}\n", "id"},
		{"bare createdAt", "query widget q {\n  filter row => createdAt < args.before\n}\n", "createdAt"},
		{"inside an optional-argument guard", "query widget q {\n  filter row => args.x == nil || id == args.x\n}\n", "id"},
		{"conjunction", "query widget q {\n  filter row => row.ownerUserId == actor.userId && id == args.x\n}\n", "id"},

		// Read through the parameter -- the canonical form.
		{"row.id", "query widget q {\n  filter row => row.id == args.widgetId\n}\n", ""},
		{"row.createdAt", "query widget q {\n  filter row => row.createdAt < args.before\n}\n", ""},
		// Other namespaces, and names that are not intrinsics, must not flag.
		{"args field", "query widget q {\n  filter row => row.ownerUserId == args.id\n}\n", ""},
		{"actor field", "query widget q {\n  filter row => row.ownerUserId == actor.userId\n}\n", ""},
		{"name ending in id", "query widget q {\n  filter row => threadId == args.threadId\n}\n", ""},
		{"name that is not an intrinsic", "query widget q {\n  filter row => region == args.region\n}\n", ""},
		// A spec or trait body is not a filter clause; this rule does not reach it.
		{"spec body", "spec widget isSeeded = row => createdBy == \"seed\"\n", ""},
		// Commented-out code is not authored code.
		{"comment", "query widget q {\n  // filter row => id == args.x\n  filter row => row.region == args.r\n}\n", ""},
		// Boolean shape must not hide a bare intrinsic, and a string literal
		// must not manufacture one.
		{"or-joined", "query widget q {\n  filter row => row.ownerUserId == actor.userId || id == args.x\n}\n", "id"},
		{"parenthesized", "query widget q {\n  filter row => (id == args.x)\n}\n", "id"},
		{"negated", "query widget q {\n  filter row => !(id == args.x)\n}\n", "id"},
		{"in operator", "query widget q {\n  filter row => id in args.ids\n}\n", "id"},
		{"lowercase intrinsic", "query widget q {\n  filter row => createdat < args.x\n}\n", "createdAt"},
		{"provenance leaf", "query widget q {\n  filter row => provenance.kind == \"automation\"\n}\n", "provenance.kind"},
		// A filter clause SPANS LINES: the normaliser folds a continuation
		// line into the clause, so a bare intrinsic there is flagged.
		{"continuation line is part of the clause", "query widget q {\n  filter row => row.ownerUserId == actor.userId &&\n    id == args.x\n}\n", "id"},
		{"leading-operator continuation", "query widget q {\n  filter row => row.ownerUserId == actor.userId\n             && id == args.x\n}\n", "id"},
		// ...but the clause ends where the normaliser ends it.
		{"clause ends at the next keyword", "query widget q {\n  filter row => row.ownerUserId == actor.userId\n  shape x\n}\n", ""},
		// Edition 2026: a row intrinsic is a member of the parameter, and a
		// name a lambda binds is not the row's.
		{"v1 row member", "query widget q {\n  filter  row => row.id == args.x\n          && row.createdAt > args.since\n}\n", ""},
		{"v1 lambda-bound name", "query widget q {\n  filter  row => row.items.any(id => id == args.x)\n}\n", ""},
		{"v1 bare intrinsic on a wrapped line", "query widget q {\n  filter  row => row.a == 1\n          && id == args.x\n}\n", "id"},
		// Leafless `provenance` has no push-down and `row.provenance` is
		// rejected outright, so flagging it would name a spelling nothing
		// accepts.
		{"leafless provenance is not flagged", "query widget q {\n  filter row => provenance == \"x\"\n}\n", ""},
		// Commented-out code in a block comment is not authored code.
		{"block comment", "query widget q {\n  /* filter row => id == args.x */\n  filter row => row.region == args.r\n}\n", ""},
		{"url literal does not truncate", "query widget q {\n  filter row => row.url == \"http://x\" && id == args.a\n}\n", "id"},
		// A string literal containing what looks like a predicate is not one.
		{"intrinsic inside a string literal", "query widget q {\n  filter row => row.name == \"a id==b\"\n}\n", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanBareRowIntrinsics(tc.src)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("expected no hit, got %d: %+v", len(got), got[0])
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("expected exactly 1 hit, got %d (%+v)", len(got), got)
			}
			if got[0].Name != tc.want {
				t.Errorf("Name = %q, want %q (the replacement is row.%s)", got[0].Name, tc.want, tc.want)
			}
		})
	}
}

// TestScanBareRowIntrinsicsAnchorsOnTheIntrinsic: the hit lands on the
// offending token, not on the line start.
func TestScanBareRowIntrinsicsAnchorsOnTheIntrinsic(t *testing.T) {
	src := "query widget q {\n  filter row => id == args.widgetId\n}\n"
	got := ScanBareRowIntrinsics(src)
	if len(got) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(got))
	}
	if got[0].Line != 2 {
		t.Errorf("Line = %d, want 2", got[0].Line)
	}
	line := strings.Split(src, "\n")[1]
	start := got[0].Column - 1
	if covered := line[start : start+len(got[0].Text)]; covered != "id" {
		t.Errorf("the hit covers %q, want \"id\"", covered)
	}
}
