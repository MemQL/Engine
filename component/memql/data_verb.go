package memql

// data_verb.go -- CLASSIFICATION ONLY. It answers "what would executing this
// query string do to the data plane", so a caller that IS an enforcement point
// can name the right RBAC verb. It enforces nothing itself, and nothing on the
// Execute path calls it.
//
// That separation is the memql#3179 ruling, not an accident of layering. The
// coarse data-resource capability check was wired at the gRPC HANDLER layer
// rather than at the executor chokepoint, because handlers see only user
// requests: in-process callers (node bootstrap, Engine.Execute on a
// context.Background() with no AccessContext, among them) reach the engine
// directly and never send an ExecuteQueryMsg. Putting the decision at the
// executor would have needed an enumerated system-bypass list for exactly
// those callers; putting it at the handler needs none. The accepted cost is that the check is PARTIAL BY
// CONSTRUCTION -- a DSL-callable surface not reached through a handler is not
// covered.

import (
	"context"
	"strings"

	"github.com/MemQL/Engine/component/auth"
)

// DataVerbFor reports which RBAC data-plane verb executing `query` under `ctx`
// would require: auth.VerbCreate when the query WRITES, auth.VerbRead
// otherwise.
//
// The parse here is byte-for-byte the parse executeWith performs -- same
// function registry, same nil spec overlay, same allowInline=false, and the
// same call origin and ambient envelope read off the SAME context. That is
// deliberate: a classifier that parsed differently from the executor could
// disagree with it, and a disagreement in the read direction is a write
// admitted by mistake. Pass the context the query will actually execute under.
//
// The write verbs (create / update / delete) are not discriminated. The
// consolidated model grants all three on `data` to exactly the same roles
// (component/auth/rbac_model.go: owner / developer / admin / writer hold the
// set, reader holds none), so splitting them would add a distinction with no
// decision behind it. Any write reports auth.VerbCreate.
//
// An unparseable or empty query reports auth.VerbRead. That is deliberate and
// is not a hole: such a query cannot execute either, and Execute is about to
// return the parse error. Reporting a write here would replace a precise
// syntax error with a misleading permission error. A caller that has to know
// asks DataVerb.
//
// What it recognises, all four of the plan shapes the executor dispatches as
// writes (see executeWith + resolvePlanFunctionsWithAmbient):
//   - a top-level mutation function call (plan.MutationCall) -- including the
//     F.6 shape where a logic function's `return` is a mutation call;
//   - a multi-step logic call (plan.LogicCall), which exists to sequence
//     effects and is treated as a write;
//   - an insert() / update() literal (plan.Mutations);
//   - a mutation/action call surviving anywhere in the query expression
//     (findImpureCall), the engine's own purity predicate.
//
// What it does NOT recognise: a Go-backed builtin whose integration writes as
// a side effect. Builtins declare no verb anywhere in the model, so there is
// nothing to classify them by. Stated rather than papered over.
func (e *MemQLEngine) DataVerbFor(ctx context.Context, query string) string {
	verb, err := e.DataVerb(ctx, query)
	if err != nil {
		return auth.VerbRead
	}
	return verb
}

// DataVerb is DataVerbFor for a caller that answers a query it cannot read
// itself. The error is the one Execute would return for it, and nothing has run:
// ErrFunctionNotFound when it names no function, ErrEngineNotInitialized when
// there is no engine to read it, and otherwise what is wrong as it is written.
func (e *MemQLEngine) DataVerb(ctx context.Context, query string) (string, error) {
	if e == nil {
		return "", ErrEngineNotInitialized
	}
	plan, err := e.parseWithFunctionsAmbient(
		query,
		e.functions,
		auth.OriginFromContext(ctx),
		buildAmbientEnvelope(ctx, e),
	)
	if err != nil {
		return "", err
	}
	return planDataVerb(plan, e.functions), nil
}

// planDataVerb is DataVerbFor over an already-parsed plan.
func planDataVerb(plan *QueryPlan, functions *FunctionRegistry) string {
	if plan == nil {
		return auth.VerbRead
	}
	if plan.MutationCall != nil || plan.LogicCall != nil || len(plan.Mutations) > 0 {
		return auth.VerbCreate
	}
	var snapshot map[string]*Function
	if functions != nil {
		snapshot = functions.LookupIndex()
	}
	if findImpureCall(plan.Root, snapshot) != "" {
		return auth.VerbCreate
	}
	return auth.VerbRead
}

// findImpureCall returns the name of the first mutation/action call found
// anywhere in expr, or "" when the body is pure.
func findImpureCall(expr ExpressionNode, functions map[string]*Function) string {
	switch node := expr.(type) {
	case nil:
		return ""
	case *FunctionCallExpression:
		if isMutationOrActionName(node.Name, functions) {
			return node.Name
		}
		return ""
	case *BuiltinFunctionExpression:
		if isMutationOrActionName(node.Name, functions) {
			return node.Name
		}
		return ""
	case *LogicalExpression:
		if bad := findImpureCall(node.Left, functions); bad != "" {
			return bad
		}
		return findImpureCall(node.Right, functions)
	case *NotExpression:
		return findImpureCall(node.Target, functions)
	case *ArrayPredicateExpression:
		return findImpureCall(node.Pred, functions)
	case *CollectionMethodExpression:
		if bad := findImpureCall(node.Receiver, functions); bad != "" {
			return bad
		}
		for _, a := range node.Args {
			if bad := findImpureCall(a, functions); bad != "" {
				return bad
			}
		}
		return ""
	case *DotAccessExpression:
		return findImpureCall(node.Object, functions)
	case *LambdaExpression:
		return findImpureCall(node.Body, functions)
	case *ArithmeticExpression:
		if bad := findImpureCall(node.Left, functions); bad != "" {
			return bad
		}
		return findImpureCall(node.Right, functions)
	case *BinaryComparisonExpression:
		if bad := findImpureCall(node.Left, functions); bad != "" {
			return bad
		}
		return findImpureCall(node.Right, functions)
	case *ComparisonExpression:
		if v, ok := node.Value.(ExpressionNode); ok {
			return findImpureCall(v, functions)
		}
		return ""
	}
	return ""
}

// isMutationOrActionName reports whether a call name resolves to a mutation
// or action -- either by registry classification or by the conventional
// `mutation` name prefix (a backstop for names not yet in the passed
// registry).
func isMutationOrActionName(name string, functions map[string]*Function) bool {
	key := strings.TrimSpace(name)
	if fn, ok := functions[key]; ok && fn != nil {
		kind := strings.ToLower(strings.TrimSpace(fn.FunctionKind))
		if kind == "mutation" || kind == "action" {
			return true
		}
	}
	return strings.HasPrefix(strings.ToLower(key), "mutation")
}
