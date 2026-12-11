package automations

import (
	"testing"

	"github.com/MemQL/Engine/component/language/compiler"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// A statement does NOT shadow an ambient root. `actor` is the one root
// security gates are written against, so it is the worst name for a
// statement to capture. The string evaluator once let a step named `actor`
// hijack the root at some sites and not others -- `actor.first().id` returned
// the leftover accessor text "().id", a TRUTHY string. A statement body
// cannot get there: a statement named after a reserved root is refused at
// load (body_reserved_name), so every `actor` a body reads is the actor.
func TestLogicStepDoesNotShadowAmbientRoot(t *testing.T) {
	src := `@description("statement named after an ambient root")
logic stepShadowsActor {
  args {
    id string @required
  }
  actor := query queryThing(id: args.id)
  picked := actor.first().id ?? "FALLBACK"
  return picked
}
`
	norm, err := languageParser.NormaliseAll(src)
	if err != nil {
		t.Fatal(err)
	}
	file, err := languageParser.ParseFile(norm)
	if err != nil {
		t.Fatal(err)
	}
	fn := file.Definitions[0].(*languageParser.FunctionDef)
	_, problems := compiler.CompileBody("logic", fn.Name, []string{"id"}, fn.Body.(*languageParser.AutomationDef).Body)
	var reserved bool
	for _, p := range problems {
		reserved = reserved || p.Code == "body_reserved_name"
	}
	if !reserved {
		t.Fatalf("a statement named `actor` must be refused at load (body_reserved_name), got %v", problems)
	}
}
