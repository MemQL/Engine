package memql

import (
	"strings"
	"testing"

	parser "github.com/MemQL/Engine/component/language/parser"
)

// binary_comparison_test.go pins that an EXPRESSION-LED
// comparison (`r.count - 10 > 0`, `0 < r.count`) must convert under the
// logic/collection scope and evaluate in-memory, and must be REJECTED by the
// default converter (specs / query filters) so it never reaches SQL.

// TestBinaryComparisonRejectedInQueryFilterScope pins the in-memory-only gate:
// the default converter (specs / query filters) rejects the expression-led
// comparison at load, exactly like arithmetic and collection methods -- it
// never reaches SQL compilation.
func TestBinaryComparisonRejectedInQueryFilterScope(t *testing.T) {
	for _, src := range []string{`count - 10 > 0`, `0 < count`} {
		pexpr, err := parser.ParseExpression(src)
		if err != nil {
			t.Fatalf("parse %q: %v", src, err)
		}
		_, err = NewASTConverter().ConvertExpression(pexpr)
		if err == nil {
			t.Fatalf("default converter must reject an expression-led comparison %q", src)
		}
		if !strings.Contains(err.Error(), "only available in logic") {
			t.Errorf("%q: unexpected error %q; want the scope rejection", src, err.Error())
		}
	}
}

// TestBinaryComparisonCloneRoundTrips pins that cloneExpressionNode deep-copies
// the node (exhaustive coverage also guards this, but this asserts the operands
// survive the copy).
func TestBinaryComparisonCloneRoundTrips(t *testing.T) {
	orig := &BinaryComparisonExpression{
		Left:     &ArithmeticExpression{Op: "-", Left: &SpecReferenceExpression{Name: "r.count"}, Right: &LiteralValueNode{Value: int64(10)}},
		Operator: OpGt,
		Right:    &LiteralValueNode{Value: int64(0)},
	}
	cloned, ok := cloneExpressionNode(orig).(*BinaryComparisonExpression)
	if !ok {
		t.Fatalf("clone = %T, want *BinaryComparisonExpression", cloneExpressionNode(orig))
	}
	if cloned == orig {
		t.Fatal("clone returned the same pointer, want a copy")
	}
	if cloned.Operator != OpGt {
		t.Errorf("clone operator = %q, want >", cloned.Operator)
	}
	if _, ok := cloned.Left.(*ArithmeticExpression); !ok {
		t.Errorf("clone left = %T, want *ArithmeticExpression", cloned.Left)
	}
}
