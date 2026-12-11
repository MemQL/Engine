package memql

import (
	"errors"
	"testing"
)

// representativeRuntimeQueries is the runtime query corpus: a small set
// of shapes that covers every category of query a caller hands
// `engine.Execute(ctx, string)`:
//
//   - `funcName(k: v, ...)` invocations (mutation, query, builtin,
//     logic): a mutation, a no-arg query, and a call with mixed arg
//     types;
//   - hand-written filters such as "concept==v1:cluster:node", alone or
//     joined by `&&`;
//   - actor./args./payload. accessors.
//
// Add a new representative shape here if a caller adopts one this
// corpus doesn't cover.
var representativeRuntimeQueries = []struct {
	name  string
	query string
}{
	{"concept-only filter", `concept==v1:cluster:node`},
	{"compound filter joined by &&", `concept==v1:cluster:node && payload.name=="acme"`},
	{"compound filter joined by &&", `concept==v1:cluster:node && payload.name=="acme"`},
	{"actor accessor in RHS", `id==actor.userId`},
	{"args accessor in RHS", `payload.partitionId==args.partitionId`},
	{"no-arg query invocation", `allRecords()`},
	{"single-arg mutation invocation", `createRecord(recordId: "v1:test:record:abc")`},
	{"mixed-arg builtin invocation",
		`probeSearch(text: "quantum", concept: "v1:catalog:item", domains: ["physics", "chemistry"])`},
	// Bare-parens no-arg invocation.
	{"bare-parens no-arg invocation", `probeActiveRows()`},
	// Single-paren directive calls -- the langparser emits the
	// specialised AST nodes directly.
	{"paginate limit only", `paginate(concept==v1:cluster:node, 10)`},
	{"sort single field default desc", `sort(concept==v1:cluster:node, "createdAt")`},
	{"sort field + explicit desc", `sort(concept==v1:cluster:node, "createdAt", "desc")`},
	{"sort field + explicit asc", `sort(concept==v1:cluster:node, "createdAt", "asc")`},
	{"sort two fields with directions", `sort(concept==v1:cluster:node, "createdAt", "desc", "payload.name", "asc")`},
	// select() is not in this corpus: the langparser parses it but
	// doesn't populate Plan.Fields/Plan.Metadata, so the detector
	// refuses it. That contract lives in
	// selectFallsBackToMemqlQueries below.
	{"asOf latest", `asOf(concept==v1:cluster:node, latest)`},
	{"asOf rfc3339", `asOf(concept==v1:cluster:node, "2026-01-01T00:00:00Z")`},
	{"withDepth", `withDepth(concept==v1:cluster:node, 2)`},
	// shape() is not in this corpus either: the langparser's shape
	// grammar has two gaps (array templates `[...]` fail to parse;
	// nested-object templates parse but execute differently), so
	// `unsupportedQueryShape` refuses shape(). That contract lives in
	// `shapeFallsBackToMemqlQueries` below.
	// Single-paren relationship wrappers.
	{"relationship parentOf", `parentOf(concept==v1:cluster:node)`},
	{"relationship childOf", `childOf(concept==v1:cluster:node)`},
	{"relationship aliasOf", `aliasOf(concept==v1:cluster:node)`},
	{"relationship equals", `equals(concept==v1:cluster:node)`},
	{"relationship interactsWith", `references(concept==v1:cluster:node)`},
	{"relationship contains (single-arg)", `contains(concept==v1:cluster:node)`},
	{"relationship owns", `owns(concept==v1:cluster:node)`},
	{"relationship createdBy", `createdBy(concept==v1:cluster:node)`},
	{"relationship ids", `ids(concept==v1:cluster:node)`},
}

// shapeFallsBackToMemqlQueries covers the runtime shape() usages the
// targeted shape() detector in unsupportedQueryShape refuses. Each entry
// MUST trigger the upfront detector (unsupportedQueryShape returns an
// error -> parseViaLangparser returns ErrUnsupportedQueryShape).
//
// Move entries back into representativeRuntimeQueries (and delete
// here) once langparser shape parity ships -- the corpus then asserts
// the langparser path handles them.
var shapeFallsBackToMemqlQueries = []struct {
	name  string
	query string
}{
	{"shape inline template", `shape(concept==v1:catalog:item&&payload.active==true, {"id": node("id")})`},
	{"shape composite paginate + sort", `shape(paginate(sort(concept==v1:catalog:entry && payload.partitionId=="spc1", "createdAt", "desc"), 1), {"snapshot": node("payload.snapshot")})`},
	// Array-form template (the parse-error failure mode):
	{"shape array template", `shape(concept==v1:test:record&&id=="rec-1",[node("id"),children(node("id")),"done"])`},
	// Nested-object template with relationships (the
	// execute-differently failure mode):
	{"shape nested relations template", `shape(concept==v1:test:record&&id=="rec-1",{"record":node("payload.title","id"),"entries":children(id:node("id"),author:createdBy(node("payload.name")))})`},
}

// selectFallsBackToMemqlQueries covers select() runtime usages.
// See note on shapeFallsBackToMemqlQueries for the contract.
var selectFallsBackToMemqlQueries = []struct {
	name  string
	query string
}{
	{"select single field", `select(concept==v1:cluster:node, "payload.name")`},
	{"select multiple fields", `select(concept==v1:cluster:node, "payload.name", "payload.role")`},
	{"select with metadata wildcard", `select(concept==v1:catalog:item,"meta.*")`},
}

// memqlVersionCompatFallsBackQueries covers the
// `concept==memql:version` compat shape. The langparser produces a
// generic ComparisonExpression for it, not the memqlVersion builtin, so
// the detector refuses it and points at memqlVersion().
var memqlVersionCompatFallsBackQueries = []struct {
	name  string
	query string
}{
	{"concept==memql:version", `concept==memql:version`},
	{"concept == memql:version with space", `concept == memql:version`},
}

// inOperatorFallsBackQueries covers the parenthesised collection-
// form of the `in` operator that langparser doesn't recognise.
var inOperatorFallsBackQueries = []struct {
	name  string
	query string
}{
	{"in with quoted list", `payload.stage in ("new","open")`},
	{"in with space variations", `payload.status  in  ( "active" , "live" )`},
}

// TestLangparserPathFallsBackOnShape pins the shape() refusal: every
// shape() form in shapeFallsBackToMemqlQueries must short-circuit via
// the upfront detector. Catches changes in BOTH directions: if shape()
// comes to flow through the langparser cleanly, this test fails + the
// entry moves back into the corpus.
func TestLangparserPathFallsBackOnShape(t *testing.T) {
	for _, tc := range shapeFallsBackToMemqlQueries {
		t.Run(tc.name, func(t *testing.T) {
			if unsupportedQueryShape(tc.query) == nil {
				t.Errorf("unsupportedQueryShape(%q) returned nil; shape() should short-circuit until parity ships", tc.query)
			}
			// And the public entry must return the sentinel
			// (not a stray parser error that would propagate).
			_, err := parseViaLangparser(tc.query)
			if !errors.Is(err, ErrUnsupportedQueryShape) {
				t.Errorf("parseViaLangparser(%q) -> %v; want ErrUnsupportedQueryShape", tc.query, err)
			}
		})
	}
}

// TestLangparserPathFallsBackOnSelect mirrors the shape test for
// select() -- pins the detector + sentinel for every select()
// entry in selectFallsBackToMemqlQueries.
func TestLangparserPathFallsBackOnSelect(t *testing.T) {
	for _, tc := range selectFallsBackToMemqlQueries {
		t.Run(tc.name, func(t *testing.T) {
			if unsupportedQueryShape(tc.query) == nil {
				t.Errorf("unsupportedQueryShape(%q) returned nil; select() should short-circuit until Plan.Fields parity ships", tc.query)
			}
			_, err := parseViaLangparser(tc.query)
			if !errors.Is(err, ErrUnsupportedQueryShape) {
				t.Errorf("parseViaLangparser(%q) -> %v; want ErrUnsupportedQueryShape", tc.query, err)
			}
		})
	}
}

// TestLangparserPathFallsBackOnMemqlVersionCompat pins the
// `concept==memql:version` compat shape fallback.
func TestLangparserPathFallsBackOnMemqlVersionCompat(t *testing.T) {
	for _, tc := range memqlVersionCompatFallsBackQueries {
		t.Run(tc.name, func(t *testing.T) {
			if unsupportedQueryShape(tc.query) == nil {
				t.Errorf("unsupportedQueryShape(%q) returned nil; concept==memql:version compat should short-circuit", tc.query)
			}
			_, err := parseViaLangparser(tc.query)
			if !errors.Is(err, ErrUnsupportedQueryShape) {
				t.Errorf("parseViaLangparser(%q) -> %v; want ErrUnsupportedQueryShape", tc.query, err)
			}
		})
	}
}

// TestLangparserPathFallsBackOnInOperator pins the `<expr> in (...)`
// collection-operator fallback.
func TestLangparserPathFallsBackOnInOperator(t *testing.T) {
	for _, tc := range inOperatorFallsBackQueries {
		t.Run(tc.name, func(t *testing.T) {
			if unsupportedQueryShape(tc.query) == nil {
				t.Errorf("unsupportedQueryShape(%q) returned nil; in (...) collection operator should short-circuit", tc.query)
			}
			_, err := parseViaLangparser(tc.query)
			if !errors.Is(err, ErrUnsupportedQueryShape) {
				t.Errorf("parseViaLangparser(%q) -> %v; want ErrUnsupportedQueryShape", tc.query, err)
			}
		})
	}
}

// TestContainsConceptMemqlVersionRightBoundary pins that a literal
// `memql:version` must end at a true word boundary, so
// `concept==memql:versionfoo` does NOT trigger the targeted refusal: the
// langparser handles it as a generic ComparisonExpression.
func TestContainsConceptMemqlVersionRightBoundary(t *testing.T) {
	cases := []struct {
		name   string
		query  string
		expect bool
	}{
		{"exact match", `concept==memql:version`, true},
		{"trailing whitespace", `concept==memql:version `, true},
		{"followed by close paren", `paginate(concept==memql:version, 1)`, true},
		{"followed by semicolon (compound)", `concept==memql:version&&payload.x==1`, true},
		{"trailing ident chars must NOT match", `concept==memql:versionfoo`, false},
		{"trailing digit must NOT match", `concept==memql:version2`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := containsConceptMemqlVersionShape(c.query)
			if got != c.expect {
				t.Errorf("containsConceptMemqlVersionShape(%q) = %v; want %v", c.query, got, c.expect)
			}
		})
	}
}

// TestContainsRuntimeCallBoundary pins the word-boundary semantics
// of the containsRuntimeCall helper -- a substring match would
// false-positive on `payload.shapeId` / `myShape(` / a quoted
// "shape(" string and silently force fallback for queries the
// langparser handles fine.
func TestContainsRuntimeCallBoundary(t *testing.T) {
	cases := []struct {
		name   string
		query  string
		fn     string
		expect bool
	}{
		{"bare call matches", `shape(x, y)`, "shape", true},
		{"prefix-bounded matches", `; shape(x, y)`, "shape", true},
		{"identifier suffix does not match", `payload.shapeId == "abc"`, "shape", false},
		{"identifier prefix does not match", `myShape(x)`, "shape", false},
		{"inside quoted string does not match", `payload.title=="shape(foo)"`, "shape", false},
		{"no occurrence", `concept==v1:cluster:node`, "shape", false},
		{"end-of-string without paren does not match", `payload.shape`, "shape", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := containsRuntimeCall(c.query, c.fn)
			if got != c.expect {
				t.Errorf("containsRuntimeCall(%q, %q) = %v; want %v", c.query, c.fn, got, c.expect)
			}
		})
	}
}

// TestParseViaLangparser_CoversCorpus asserts the langparser path parses
// every shape in the representative corpus without erroring.
func TestParseViaLangparser_CoversCorpus(t *testing.T) {
	for _, tc := range representativeRuntimeQueries {
		t.Run(tc.name, func(t *testing.T) {
			res, err := parseViaLangparser(tc.query)
			if err != nil {
				t.Fatalf("parseViaLangparser(%q): %v", tc.query, err)
			}
			if res == nil {
				t.Fatalf("parseViaLangparser(%q): returned nil node + nil error", tc.query)
			}
		})
	}
}

// TestParseViaLangparser_RejectsTimestampSuffix asserts the upfront
// unsupportedQueryShape detector catches the `@latest` / `@"..."`
// suffix shape and returns the sentinel error. Without this guard the
// langparser path would surface a confusing "unexpected token after
// expression" instead.
func TestParseViaLangparser_RejectsTimestampSuffix(t *testing.T) {
	for _, src := range []string{
		`concept==v1:cluster:node @latest`,
		`concept==v1:cluster:node @"2026-01-01T00:00:00Z"`,
	} {
		t.Run(src, func(t *testing.T) {
			_, err := parseViaLangparser(src)
			if !errors.Is(err, ErrUnsupportedQueryShape) {
				t.Errorf("got %v, want ErrUnsupportedQueryShape", err)
			}
		})
	}
}

// TestParseViaLangparser_RejectsInlineSpec asserts inline-spec
// definitions (`name := expr`) are refused too.
func TestParseViaLangparser_RejectsInlineSpec(t *testing.T) {
	src := `myFilter := concept==v1:cluster:node`
	_, err := parseViaLangparser(src)
	if !errors.Is(err, ErrUnsupportedQueryShape) {
		t.Errorf("got %v, want ErrUnsupportedQueryShape", err)
	}
}

// TestLangparserPathDirectivesNotFlagged confirms the upfront detector
// does not reject single-paren directive calls: the langparser produces
// the specialised AST types directly.
func TestLangparserPathDirectivesNotFlagged(t *testing.T) {
	for _, src := range []string{
		`paginate(concept==v1:cluster:node, 10)`,
		`sort(concept==v1:cluster:node, "createdAt", "desc")`,
		// select( and shape( are intentionally NOT in this list
		// -- they're in the fallback bucket
		// (shapeFallsBackToMemqlQueries / selectFallsBackToMemqlQueries)
		// until langparser parity reaches the Plan.Fields population
		// + shape grammar gaps.
		`asOf(concept==v1:cluster:node, latest)`,
		`withDepth(concept==v1:cluster:node, 2)`,
		`mutationPaginateFoo(id: "x")`,
		`payload.shape=="cylinder"`,
		// Identifiers and function-call args that contain the
		// substring `in` must NOT trip the in-operator detector
		// (would force unnecessary fallback). Pin the boundary.
		`payload.inside == true`,
		`integerField == 5`,
	} {
		t.Run(src, func(t *testing.T) {
			if unsupportedQueryShape(src) != nil {
				t.Errorf("detector flagged %q; directive calls must not be flagged", src)
			}
		})
	}
}

// TestLangparserPathUnsupported_QuoteAware confirms the upfront
// detector skips `@` and `:=` inside string literals so a query
// like `... payload.title=="@latest"` doesn't trigger a spurious
// fallback. Only structural occurrences of the trailing-feature
// tokens should fall back.
func TestLangparserPathUnsupported_QuoteAware(t *testing.T) {
	for _, src := range []string{
		`payload.title=="@latest"`,
		`payload.title=="x := y"`,
	} {
		t.Run(src, func(t *testing.T) {
			if unsupportedQueryShape(src) != nil {
				t.Errorf("detector flagged %q (quoted content) as unsupported", src)
			}
		})
	}
}

// TestParseViaLangparser_PropagatesParseErrors pins that genuine
// langparser parse errors propagate RAW: the langparser is canonical and
// its errors reach the caller verbatim.
func TestParseViaLangparser_PropagatesParseErrors(t *testing.T) {
	_, err := parseViaLangparser(`concept==`)
	if err == nil {
		t.Fatal("expected raw parse error, got nil")
	}
	if errors.Is(err, ErrUnsupportedQueryShape) {
		t.Errorf("parse error must NOT wrap ErrUnsupportedQueryShape, got %v", err)
	}
}
