package memql

import (
	"strings"
	"testing"
)

// The call an automation step actually makes, end to end.
//
// # What breaks without it
//
// The language lowers every call to `name(a: 1)` and the parser refuses the
// `name({a: 1})` wrapper. An `object` argument profile that read only a
// leading `{` would leave an `object`-profile builtin callable only in a
// spelling the language refuses, and every automation step that passes
// arguments to one would be refused at parse:
//
//	function "someBuiltin" execution failed:
//	invalid argument: someBuiltin() requires a JSON object argument
//
// with the arguments plainly present in the call. Such a step fails only when
// the automation FIRES, on somebody else's request, which is why a green suite
// would say nothing about it.
//
// # Why the strings below are written the way they are
//
// They are what the automation step renderer emits, not a plausible-looking
// hand-written call. It stores a step's named arguments as a single positional
// object and renders it by stripping the braces off the rendered object, whose
// keys are QUOTED -- so the text that reaches the parser starts with `"`, not
// with an identifier. A fix matched against the bare-key spelling alone would
// repair the shape nobody sends, and a test written in that spelling would
// agree with it.
//
// The parenthesised form is asserted through tryParseMetaCommand rather than
// parseMetaCommandArgs so the registry entry, the profile inference and the
// arg contract are the real ones.

func TestAnAutomationStepsRenderedCallReachesItsBuiltin(t *testing.T) {
	e := newParserTestEngine(t)

	cases := []struct {
		what  string
		query string
		want  map[string]string
	}{
		{
			// dsl/rbac/builtins.memql: a declared @args(profile="object") with
			// one required field.
			what:  "one quoted key under a declared object profile",
			query: `grantRevoke("grantId": "grant-1")`,
			want:  map[string]string{"grantId": "grant-1"},
		},
		{
			// dsl/accounts/automations.memql, automation ensureAccountGroup:
			// the object profile inferred from the builtin's body, one
			// required field.
			what:  "the automation that ensures an account's group",
			query: `groupEnsureForAccount("accountId": "acct-2")`,
			want:  map[string]string{"accountId": "acct-2"},
		},
		{
			// dsl/rbac/builtins.memql: SEVERAL quoted keys, comma-separated, a
			// required field and an optional one.
			what:  "several quoted keys",
			query: `roleUpdate("slug": "role-1", "name": "Role One")`,
			want:  map[string]string{"slug": "role-1", "name": "Role One"},
		},
	}

	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			expr, matched, err := e.tryParseMetaCommand(c.query)
			if err != nil {
				t.Fatalf("refused: %v\n\nThe step's own arguments are in the call "+
					"and the profile cannot read them.", err)
			}
			if !matched || expr == nil {
				t.Fatalf("the call did not resolve to a builtin at all")
			}
			for k, want := range c.want {
				if got, _ := expr.Args[k].(string); got != want {
					t.Errorf("args[%q] = %q, want %q (all args: %v)", k, got, want, expr.Args)
				}
			}
		})
	}
}

// The bare-key spelling a person writes by hand must work too -- it is what
// every `builtin X (a: 1)` step reads as in the DSL source.
func TestTheHandWrittenBareKeyCallIsAcceptedAsWell(t *testing.T) {
	e := newParserTestEngine(t)
	expr, _, err := e.tryParseMetaCommand(`groupEnsureForAccount(accountId: "acct-3")`)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if got, _ := expr.Args["accountId"].(string); got != "acct-3" {
		t.Errorf("args = %v", expr.Args)
	}
}

// The braced form is accepted as well, because it is what an HTTP or SDK
// caller sends and what previewInsert and its neighbours are documented as.
func TestTheBracedCallStillWorks(t *testing.T) {
	e := newParserTestEngine(t)
	expr, _, err := e.tryParseMetaCommand(`groupEnsureForAccount({accountId: "acct-4"})`)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if got, _ := expr.Args["accountId"].(string); got != "acct-4" {
		t.Errorf("args = %v", expr.Args)
	}
}

// THE CONTROLS. Reading a named-args body must not widen the profile to read
// anything at all -- each of these is a call that says nothing an object could
// be built from, and each must still be refused with the profile's own
// sentence rather than a decoder error about a body this should never have
// assembled.
func TestWhatTheObjectProfileMustStillRefuse(t *testing.T) {
	e := newParserTestEngine(t)
	for _, q := range []string{
		`groupEnsureForAccount()`,
		`groupEnsureForAccount("just a string")`,
		`groupEnsureForAccount("v1:accounts:account:abc")`,
		`groupEnsureForAccount(42)`,
		`groupEnsureForAccount([1, 2])`,
	} {
		_, _, err := e.tryParseMetaCommand(q)
		if err == nil {
			t.Errorf("%s: accepted, want refused", q)
			continue
		}
		if !strings.Contains(err.Error(), "requires a JSON object argument") {
			t.Errorf("%s: refused with %q, want the profile's own sentence -- a decoder "+
				"error here means a body was assembled from something that is not one", q, err)
		}
	}
}
