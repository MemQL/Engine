package memql

import (
	"context"
	"strings"
)

// expression_evaluator.go holds the in-process expression evaluator
// that backs context-spec evaluation (engine.EvaluateSpec). It walks
// the engine ExpressionNode AST and produces a plain Go value,
// resolving payload / actor / args field references against the
// effective ctx envelope buildSpecCtx assembles.
//
// It is the minimal predicate evaluator a context-spec needs: the
// shared expression-walk + truthiness + partition helpers the spec
// evaluator depends on, and nothing more.

// currentPartitionFromContext resolves the active partition for the
// spec ctx envelope. There is no partition dimension, so this is a
// stable empty string; it stays a single seam in case a future caller
// threads the active partition through call options.
func currentPartitionFromContext(ctx context.Context) string {
	_ = ctx
	return ""
}

// walkValuePath descends parts segments into a value (root may be a
// map; intermediate steps must also be maps). Returns nil on a miss.
func walkValuePath(root any, parts []string) any {
	var current = root
	for _, p := range parts {
		seg := strings.TrimSpace(p)
		if seg == "" {
			return nil
		}
		m, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = m[seg]
	}
	return current
}
