package memql

import (
	"testing"

	parser "github.com/MemQL/Engine/component/language/parser"
)

// cond_projection_test.go covers arithmetic in a groupBy-projection
// object-literal value at the in-memory evaluator altitude (evalCollScalar),
// the shared surface the logic runner and the engine single-return path both
// bottom out in.

// The projection object-literal + arithmetic surface is gated: the DEFAULT
// converter (specs / query filters) rejects the whole chain at load, so the
// arithmetic-in-projection never reaches SQL compilation (it stays
// in-memory only).
func TestProjectionArithmetic_DefaultConverterRejects(t *testing.T) {
	src := `data.groupBy(s => s.kind).select(g => {acc: g.a.count() / g.b.count()})`
	pexpr, err := parser.ParseExpression(src)
	if err != nil {
		t.Fatalf("parse %q: %v", src, err)
	}
	if _, err := NewASTConverter().ConvertExpression(pexpr); err == nil {
		t.Fatalf("default converter accepted %q; collection projections must stay in-memory only", src)
	}
}
