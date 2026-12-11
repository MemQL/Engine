package memql

import (
	"github.com/MemQL/Engine/component/language/ast"
)

// expr_ir_walkers_test.go -- THE CHECKLIST for an IR node.
//
// The executor's IR is walked by dozens of functions that each type-switch
// over node types, and a node a walker does not know falls into its default
// arm -- which is usually "leave it alone", and usually silently wrong: an
// actor reference left unresolved under a negation fails the read, a spec
// reference left unexpanded inside an element predicate fails the post-filter,
// a negated `concept == X` taken as the concept context composes ids against
// the wrong concept. None of those is a compile error.
//
// So every walker that learned NotExpression, ArrayPredicateExpression or
// PlanConstExpression has a row here, named `function (file)`, asserting what
// it does with them. ADDING AN IR NODE? Walk this table: each row is a walker
// your node must reach (or a reasoned refusal), and the grep that found them
// is `grep -n "case \*LogicalExpression" component/memql/*.go | grep -v _test`.
// literal_value_node_test.go's allExpressionNodeImplementers is the other half
// (cloneExpressionNode must know every node).

func irNot(target ExpressionNode) *NotExpression { return &NotExpression{Target: target} }

func irConceptEq(concept string) *ComparisonExpression {
	return &ComparisonExpression{Field: FieldReference{Raw: "concept", Parts: []string{"concept"}}, Operator: OpEq, Value: concept}
}

func irPlanConstReading(root string) *PlanConstExpression {
	return &PlanConstExpression{Expr: &ast.MemberExpr{Object: &ast.IdentExpr{Name: root}, Field: "x"}}
}
