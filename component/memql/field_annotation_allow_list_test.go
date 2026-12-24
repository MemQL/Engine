package memql

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// TestBuiltinFieldRefusesUnknownAnnotation is the builtin half. The field
// loop kept @required off the typed field and dropped every other annotation
// without a word, so a @description on a builtin field vanished from the
// schema both SDKs generate.
func TestBuiltinFieldRefusesUnknownAnnotation(t *testing.T) {
	decl := &languageParser.BuiltinDecl{
		Name: "workbenchDispatchHost",
		Attributes: []*languageParser.Attribute{
			{Name: "executor", Value: "integration.workbench.dispatchHost"},
		},
		Fields: []*languageParser.BuiltinField{{
			Name:       "runId",
			Type:       "string",
			Attributes: []*languageParser.Attribute{{Name: "bogusFieldAnno"}},
		}},
	}
	_, err := builtinDeclToFunction(decl, "dsl/workbench/builtins.memql")
	if err == nil {
		t.Fatal("an unknown builtin field annotation should be refused")
	}
	if !strings.Contains(err.Error(), "bogusFieldAnno") {
		t.Errorf("refusal should name the offending annotation, got: %v", err)
	}
}

// TestBuiltinFieldKeepsItsSchemaAnnotations is the over-rejection guard for
// the builtin body, which is the one this could plausibly break: @required
// was the ONLY annotation it read before, so every other name in the
// allow-list is newly accepted here rather than newly refused.
func TestBuiltinFieldKeepsItsSchemaAnnotations(t *testing.T) {
	decl := &languageParser.BuiltinDecl{
		Name: "workbenchDispatchHost",
		Attributes: []*languageParser.Attribute{
			{Name: "executor", Value: "integration.workbench.dispatchHost"},
		},
		Fields: []*languageParser.BuiltinField{{
			Name:     "action",
			Type:     "string",
			Required: true,
			Attributes: []*languageParser.Attribute{
				{Name: "required"},
				{Name: "description", Value: "exec / fs_read / fs_write"},
				{Name: "enum", Value: "exec"},
			},
		}},
	}
	if _, err := builtinDeclToFunction(decl, "dsl/workbench/builtins.memql"); err != nil {
		t.Fatalf("the schema annotations must be accepted on a builtin field: %v", err)
	}
}

// TestABuiltinFieldSaysWhichValuesItTakes: whoever is told of a builtin's
// arguments is told the values that one may have, in whichever of the two forms
// the field declares them. The builtin itself answers a call with another value,
// so the call reaches it.
func TestABuiltinFieldSaysWhichValuesItTakes(t *testing.T) {
	decl, err := languageParser.ParseBuiltinDecl(`
@executor("integration.workbench.dispatchHost")
builtin workbenchDispatchHost {
  action  enum("exec", "read")!
  mode    string @enum("quiet", "loud")
  only    enum("one")
  runId   string
}`)
	require.NoError(t, err)
	fn, err := builtinDeclToFunction(decl, "dsl/workbench/builtins.memql")
	require.NoError(t, err)
	takes := map[string][]any{}
	for _, field := range fn.clone().BuiltinArgs.Fields {
		require.Equal(t, "string", field.Type, field.Name)
		takes[field.Name] = field.Enum
	}
	require.Equal(t, map[string][]any{"action": {"exec", "read"}, "mode": {"quiet", "loud"}, "only": {"one"}, "runId": nil}, takes)
	require.NoError(t, validateBuiltinCallArgs(fn.Name, map[string]any{"action": "write"}, fn.BuiltinArgs))
}
