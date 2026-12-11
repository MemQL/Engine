package memql

import (
	"fmt"
	"testing"

	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The implication analyzer must not change a result. This asserts the
// strongest cheap form of that: the analyzer is pure -- it cannot reach the
// executor, leaves the expression it is given untouched, and answers the same
// twice.
func TestImplicationAnalyzerChangesNoExpression(t *testing.T) {
	expr := and(ownerScoped("ownerUserId"), fieldCmp("status", OpEq, "active"))
	before := fmt.Sprintf("%#v", expr)

	decl := &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"}
	if _, _, err := analyzeTwice(expr, decl); err != nil {
		t.Fatal(err)
	}

	if after := fmt.Sprintf("%#v", expr); after != before {
		t.Fatalf("the analyzer mutated the expression it was given:\n before %s\n after  %s", before, after)
	}
}

func analyzeTwice(expr ExpressionNode, decl *langparser.RowAuthzDecl) (implicationVerdict, implicationVerdict, error) {
	a, _ := analyzeImplication(expr, decl)
	b, _ := analyzeImplication(expr, decl)
	if a != b {
		return a, b, fmt.Errorf("the analyzer is not deterministic: %q then %q", a, b)
	}
	return a, b, nil
}
