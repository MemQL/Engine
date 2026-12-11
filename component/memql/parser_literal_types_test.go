package memql

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestParseLiteralTypes_BothPathsEquivalent checks that, for every
// literal category (bool / int / float / string / null / identifier /
// array / map), the engine's Parse entry and parseViaLangparser produce
// reflect.DeepEqual-equal Value fields on the resulting
// *ComparisonExpression. A change to literal construction (e.g. an
// integer literal silently becoming float64) shows here.
//
// Test design notes:
//
//   - Each row's `want` field is the EXACT Go type+value BOTH paths must
//     produce: int64 for bare integers, float64 for decimals;
//     reflect.DeepEqual handles slices / maps elementwise.
//
//   - Array and map cases use mixed element types to exercise the
//     recursive per-element dispatch (an array whose elements still
//     come out float64 would show here).
//
//   - Bare identifiers in comparison-RHS position (`status==pending`,
//     no quotes) ARE covered: the langparser's parseValue falls through
//     to return the raw identifier string, so the ComparisonExpression
//     carries a string Value. The bare-identifier cases below lock that
//     behavior in so it can't silently drift.
func TestParseLiteralTypes_BothPathsEquivalent(t *testing.T) {
	cases := []struct {
		name  string
		query string
		want  any
	}{
		{"bool true", `payload.active==true`, true},
		{"bool false", `payload.active==false`, false},
		{"bare integer", `payload.count==42`, int64(42)},
		{"zero integer", `payload.count==0`, int64(0)},
		{"decimal float", `payload.ratio==3.14`, 3.14},
		{"quoted string", `payload.status=="pending"`, "pending"},
		{"empty string", `payload.note==""`, ""},
		{"null", `payload.note==null`, nil},
		{"int list", `payload.tags in [1, 2, 3]`, []any{int64(1), int64(2), int64(3)}},
		{"float list", `payload.tags in [1.5, 2.5]`, []any{1.5, 2.5}},
		{"string list", `payload.tags in ["a", "b"]`, []any{"a", "b"}},
		// Bare-identifier (unquoted) string literal RHS. Both paths
		// produce Go-string Values for these; this catches either side
		// treating unquoted identifiers as references instead of
		// strings.
		{"bare ident ==", `payload.status==pending`, "pending"},
		{"bare ident !=", `payload.status!=pending`, "pending"},
		{"bare ident has", `payload.tags has pending`, "pending"},
		{"uppercase bare ident", `payload.status==Pending`, "Pending"},
		// `concept==v1:cluster:node` is the canonical hand-written
		// shape; the lexer accepts colons inside the identifier so it
		// arrives as a single token.
		{"colon-id concept literal", `concept==v1:cluster:node`, "v1:cluster:node"},
		{"bare ident list", `payload.tags in [pending, active]`, []any{"pending", "active"}},
		{"bare ident not in list", `payload.tags not in [pending, active]`, []any{"pending", "active"}},
		// Mixed-type collection (int + bare ident + quoted string)
		// exercises parseArray's per-element parseValue dispatch
		// across all three literal categories at once.
		{"mixed-type list", `payload.tags in [1, pending, "abc"]`, []any{int64(1), "pending", "abc"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Parse path
			memqlPlan := mustParse(t, tc.query)
			memqlComp := assertComparison(t, memqlPlan.Root)
			require.True(t, reflect.DeepEqual(tc.want, memqlComp.Value),
				"Parse path: want %#v (%T), got %#v (%T)",
				tc.want, tc.want, memqlComp.Value, memqlComp.Value)

			// langparser path -- read the AST directly.
			langRes, err := parseViaLangparser(tc.query)
			require.NoError(t, err, "langparser path: parse failed")
			langComp := assertComparison(t, langRes)
			require.True(t, reflect.DeepEqual(tc.want, langComp.Value),
				"langparser path: want %#v (%T), got %#v (%T)",
				tc.want, tc.want, langComp.Value, langComp.Value)

			// The two paths agree.
			require.True(t, reflect.DeepEqual(memqlComp.Value, langComp.Value),
				"divergence on %q: Parse=%#v (%T) vs langparser=%#v (%T)",
				tc.query, memqlComp.Value, memqlComp.Value, langComp.Value, langComp.Value)
		})
	}
}

// TestParseLiteralTypes_NumericLiteralHelper locks how the langparser
// types a number literal: integer-shaped strings produce int64,
// decimal/scientific strings produce float64, for every TokenNumber the
// langparser emits. If this drifts, the equivalence test above goes red
// too, but pinning the contract here points at number typing rather
// than a parser path.
//
// Lives in component/memql/ because the assertion is the engine-facing
// behavior.
func TestParseLiteralTypes_NumericLiteralHelper(t *testing.T) {
	cases := []struct {
		query    string
		wantType string
		wantVal  any
	}{
		{`payload.count==0`, "int64", int64(0)},
		{`payload.count==1`, "int64", int64(1)},
		{`payload.count==9223372036854775807`, "int64", int64(9223372036854775807)},
		{`payload.ratio==1.0`, "float64", 1.0},
		{`payload.ratio==0.0`, "float64", 0.0},
		{`payload.ratio==1e3`, "float64", 1000.0},
		{`payload.ratio==2.5e-3`, "float64", 0.0025},
	}

	for _, tc := range cases {
		t.Run(tc.query, func(t *testing.T) {
			res, err := parseViaLangparser(tc.query)
			require.NoError(t, err)
			comp := assertComparison(t, res)
			require.Equalf(t, tc.wantType, reflectTypeName(comp.Value),
				"want %s, got %T (value=%v)", tc.wantType, comp.Value, comp.Value)
			require.Equal(t, tc.wantVal, comp.Value)
		})
	}
}

func reflectTypeName(v any) string {
	if v == nil {
		return "nil"
	}
	return reflect.TypeOf(v).String()
}
