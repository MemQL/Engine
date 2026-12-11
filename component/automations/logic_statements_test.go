package automations

import (
	"testing"

	"github.com/MemQL/Engine/component/language/compiler"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// logic_statements_test.go -- compiling a statement-body logic for the
// sequence runner (epic memql#5370, task memql#5372).

// compiledLogic parses and compiles one statement-form logic the way the
// function loader does.
func compiledLogic(t *testing.T, src string) (string, []map[string]any) {
	t.Helper()
	norm, err := languageParser.NormaliseAll(src)
	if err != nil {
		t.Fatal(err)
	}
	file, err := languageParser.ParseFile(norm)
	if err != nil {
		t.Fatal(err)
	}
	fn := file.Definitions[0].(*languageParser.FunctionDef)
	var args []string
	if fn.ArgsSchema != nil {
		for _, f := range fn.ArgsSchema.Fields {
			args = append(args, f.Name)
		}
	}
	body := fn.Body.(*languageParser.AutomationDef).Body
	steps, problems := compiler.CompileBody("logic", fn.Name, args, body)
	if len(problems) > 0 {
		t.Fatalf("compile: %v", problems)
	}
	return fn.Name, steps
}
