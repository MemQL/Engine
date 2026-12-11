package memql

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The write rule of the platform's configuration rows, held without a
// database: who writes a variable's row (platform_variable_write_guard.go).
// This holds the rule's own table to the tree, so a concept the resolvers
// start reading later is decided the day they do.

// A ROW THE RESOLVERS READ BY NAME IS WRITTEN BY THE DEPLOYMENT'S AUDIENCE.
//
// engine_variables.go resolves a name to the first row carrying it, ahead of
// the environment, for every node. So each concept it reads must have its
// writers decided: a variable concept by the variable write rule, a secret
// concept by the cluster-owner tier. The concepts are read off the resolver's
// own source, so one it starts reading tomorrow is held to this then.
func TestEveryConceptAResolverReadsHasItsWritersDecided(t *testing.T) {
	loadedConceptRegistry(t)

	file, err := parser.ParseFile(token.NewFileSet(), "engine_variables.go", nil, 0)
	if err != nil {
		t.Fatalf("parse engine_variables.go: %v", err)
	}
	read := map[string][]string{} // reader -> the concepts it is called with
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "readVariable" && sel.Sel.Name != "readSecret") {
			return true
		}
		lit, ok := call.Args[1].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			t.Errorf("%s is called with a concept that is not a string literal; this gate reads the literal", sel.Sel.Name)
			return true
		}
		conceptName, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Errorf("%s: unreadable concept literal %s", sel.Sel.Name, lit.Value)
			return true
		}
		read[sel.Sel.Name] = append(read[sel.Sel.Name], conceptName)
		return true
	})

	// POSITIVE CONTROL: both readers were found, with the concepts this file
	// was written against. Fewer means the scan matched nothing.
	if len(read["readVariable"]) < 2 || len(read["readSecret"]) < 2 {
		t.Fatalf("found %d readVariable and %d readSecret calls in engine_variables.go; this gate would measure nothing",
			len(read["readVariable"]), len(read["readSecret"]))
	}

	for _, conceptName := range read["readVariable"] {
		if !platformVariableConcepts[conceptName] {
			t.Errorf("the variable resolver reads %s by name, and platformVariableConcepts does not name it: "+
				"its rows would be written by anyone the data plane admits. Add it to the variable write rule "+
				"(platform_variable_write_guard.go)", conceptName)
		}
		c, err := memoryNodes.Get(conceptName)
		if err != nil || c == nil {
			t.Errorf("%s is not in the loaded registry: %v", conceptName, err)
			continue
		}
		// The rule is write-only on purpose. A tier here would decide reads as
		// well, and these rows are read by callers below every rung of the
		// ladder; whoever adds one must also re-decide every reader.
		if c.RowAuthz != nil {
			t.Errorf("%s declares %s. Its write rule is platform_variable_write_guard.go's and its reads are "+
				"open by design; a tier decides both, so adding one is a decision about every reader of the row",
				conceptName, rowAuthzTierDescription(c.RowAuthz))
		}
	}
	for _, conceptName := range read["readSecret"] {
		c, err := memoryNodes.Get(conceptName)
		if err != nil || c == nil {
			t.Errorf("%s is not in the loaded registry: %v", conceptName, err)
			continue
		}
		if c.RowAuthz == nil || c.RowAuthz.Tier != langparser.RowAuthzClusterOwner {
			t.Errorf("the secret resolver reads %s by name, and it does not declare @rowAuthz(clusterOwner)", conceptName)
		}
	}
}
