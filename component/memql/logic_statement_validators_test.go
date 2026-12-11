package memql

import (
	"testing"

	"github.com/stretchr/testify/require"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// logic_statement_validators_test.go -- the load-time validators that read a
// logic's body as text reach a statement body.
//
// They find the body with extractFunctionBody, which knew one header: the
// receiver form the rewriter emits for every construct it rewrites. The
// rewriter leaves a statement-body logic as written, so each of them read "no
// body" and skipped its check, and a logic that read the actor without
// `@actor`, an undeclared argument or an event field outside its
// `@eventField` loaded.

// statementReturnExpr is a statement-body logic's returned value, parsed as
// the LogicRunner parses it before evaluating it with EvalExpr over the
// call's arguments.
func statementReturnExpr(t *testing.T, fn *Function) languageParser.ExpressionNode {
	t.Helper()
	require.NotNil(t, fn.LogicBody, "%s must load as a statement body", fn.Name)
	var src string
	for _, st := range fn.LogicBody {
		if st["type"] == "return" {
			ret, _ := st["return"].(map[string]any)
			src, _ = ret["value"].(string)
		}
	}
	require.NotEmptyf(t, src, "%s's compiled body returns no value: %v", fn.Name, fn.LogicBody)
	ret, err := languageParser.ParseV1Expression(src)
	require.NoErrorf(t, err, "%s's returned value %q must parse", fn.Name, src)
	return ret
}

// TestExtractFunctionBodyFindsAStatementBody: the statements after the args
// block, with braces in a comment and in a string left out of the matching.
func TestExtractFunctionBodyFindsAStatementBody(t *testing.T) {
	src := "/// A doc comment with a brace: {\n@actor\nlogic probe {\n  args {\n    a  string\n  }\n" +
		"  x := query q(v: \"}\")\n  return x\n}\n"
	require.Equal(t, "\n  x := query q(v: \"}\")\n  return x\n", extractFunctionBody(src))

	// No args block: the whole body.
	require.Equal(t, "\n  return 1\n", extractFunctionBody("logic probe {\n  return 1\n}\n"))

	// The receiver form still wins where it is present.
	require.Equal(t, " return 1 ", extractFunctionBody("func (Logic) probe(_ any) any { return 1 }"))
}
