package memql

import (
	"strings"
	"testing"

	parser "github.com/MemQL/Engine/component/language/parser"
)

// arithmetic_test.go covers the in-memory arithmetic surface end to end
// through the engine: lambda-body arithmetic via the collection
// evaluator, int vs float result typing, division/modulo by zero errors, and
// the load-time scope gate (admitted in logic/collection lambdas, rejected in
// specs / query filters).

func TestArithmeticRejectedInSpecsAndQueryFilters(t *testing.T) {
	// The DEFAULT converter (what specs + query filters use) must reject an
	// ArithmeticExpr at load with the scope error.
	pexpr, err := parser.ParseExpression("qty * price")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	_, err = NewASTConverter().ConvertExpression(pexpr)
	if err == nil {
		t.Fatal("default converter accepted arithmetic; expected scope rejection")
	}
	if !strings.Contains(err.Error(), "in-memory") || !strings.Contains(err.Error(), "query filters") {
		t.Fatalf("scope error = %q, want the in-memory scope message", err.Error())
	}
}
