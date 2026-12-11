package client

import (
	"strings"
	"testing"

	langparser "github.com/MemQL/Engine/component/language/parser"
)

// mustParseCall asserts a generated builder's output is a syntactically
// valid MemQL call expression -- the engine-side contract that
// memql#1319 broke (dangling comma -> parse error at the engine).
func mustParseCall(t *testing.T, call string) {
	t.Helper()
	if _, err := langparser.ParseExpression(call); err != nil {
		t.Fatalf("generated call does not parse: %v\ncall: %s", err, call)
	}
}

// A deliberate zero differs from omission: a rank of zero must not leave the
// previous rank in place, and a page limit of zero must not become the default.
// Existing nonzero callers keep their behavior without setting the new flag.
func TestGeneratedBuilder_OptionalNumbersPreserveExplicitZero(t *testing.T) {
	for _, tc := range []struct{ call, want string }{
		{RoleUpdateBuild(RoleUpdateArgs{Slug: "support", RankSet: true}), `builtin roleUpdate(slug: "support", rank: 0)`},
		{RoleUpdateBuild(RoleUpdateArgs{Slug: "support", Rank: 40}), `builtin roleUpdate(slug: "support", rank: 40)`},
		{RoleUpdateBuild(RoleUpdateArgs{Slug: "support"}), `builtin roleUpdate(slug: "support")`},
		{AccountExportsBuild(AccountExportsArgs{AccountId: "acc-1", LimitSet: true}), `builtin accountExports(accountId: "acc-1", limit: 0)`},
		{AccountExportsBuild(AccountExportsArgs{AccountId: "acc-1", Limit: 5}), `builtin accountExports(accountId: "acc-1", limit: 5)`},
		{AccountExportsBuild(AccountExportsArgs{AccountId: "acc-1"}), `builtin accountExports(accountId: "acc-1")`},
	} {
		if tc.call != tc.want {
			t.Errorf("call = %q, want %q", tc.call, tc.want)
		}
		mustParseCall(t, tc.call)
	}
}

// TestGeneratedBuilder_OmittedLeadingOptionalHasNoDanglingComma pins
// memql#1319 against the REAL generated builder: omitting the leading
// optional arg of a long-named mutation must not emit a dangling comma
// after the prefix `<kind> name(`. Pre-fix the separator guard was the
// hardcoded `b.Len() > 17`, always true for a name this long, producing
// `... updateMyPreferences(, ...)`.
//
// The builder emits the kind-prefixed, named-args invocation form (#2335),
// not the legacy object-literal wrapper.
//
// What the probe needs is any mutation whose name is longer than 17
// characters and whose FIRST declared arg is optional.
func TestGeneratedBuilder_OmittedLeadingOptionalHasNoDanglingComma(t *testing.T) {
	got := UpdateMyPreferencesBuild(UpdateMyPreferencesArgs{
		// Language intentionally omitted -- the leading optional field.
		Timezone: "America/Phoenix",
	})

	if strings.Contains(got, "(,") {
		t.Fatalf("dangling comma after prefix (memql#1319 regression): %s", got)
	}
	wantPrefix := `mutation updateMyPreferences(timezone: `
	if !strings.HasPrefix(got, wantPrefix) {
		t.Fatalf("call = %q, want prefix %q", got, wantPrefix)
	}
	mustParseCall(t, got)
}

// TestGeneratedBuilder_NilObjectArgsAreOmitted pins memql#1321 against
// the REAL generated builder: optional object args left nil must be
// omitted entirely, not rendered as `{}` (which the engine treats as a
// real empty value and runs through concept validation). With a real
// map the field must render. This is what makes a multi-object mutation
// callable from the Go SDK both
// with the optional objects omitted and with a real object.
//
// The fixture follows whichever client-reachable mutation carries optional
// object and array args, which is the shape under test: createNode has an
// optional object (labels) and an optional array (capabilities).
func TestGeneratedBuilder_NilObjectArgsAreOmitted(t *testing.T) {
	// All optional objects nil -> none of them appear.
	got := CreateNodeBuild(CreateNodeArgs{
		Id:       "node-1",
		NodeType: "bff",
	})
	// nodeType is REQUIRED on this mutation, so it renders either way
	// and is not part of the property under test.
	for _, absent := range []string{"labels", "capabilities"} {
		if strings.Contains(got, absent) {
			t.Errorf("nil optional object %q must be omitted, got: %s", absent, got)
		}
	}
	if strings.Contains(got, "(,") || strings.Contains(got, ", )") {
		t.Fatalf("malformed separators: %s", got)
	}
	mustParseCall(t, got)

	// Real object -> the field renders with its content.
	got = CreateNodeBuild(CreateNodeArgs{
		Id:       "node-1",
		NodeType: "bff",
		Labels:   map[string]any{"os": "linux"},
	})
	if !strings.Contains(got, `labels: {os: "linux"}`) {
		t.Errorf("real labels object must render, got: %s", got)
	}
	mustParseCall(t, got)
}
