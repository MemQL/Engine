package automations

// run_state.go -- an automation run's state (epic memql#5363, memql#5367).
//
// Evaluator holds what a run has bound: the triggering event and every other
// seeded root, the names its statements bound (statement_scope.go), and the
// resolvers behind var() / secret() and canonicalId(). It evaluates nothing
// itself. Every expression of a run -- a step condition, a trigger filter, a
// precondition, an argument, a `for` source -- is parsed once at load
// (PrepareExpressions) and evaluated by memql.EvalExpr over RunScope, which
// reads this state (run_scope.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
)

// VariableResolver resolves a variable name to its value: var("NAME"),
// systemVar("NAME"), secret("NAME"), systemSecret("NAME").
type VariableResolver func(ctx context.Context, name string) (string, error)

// CanonicalIdResolver normalizes an id-shaped value to canonical
// form for the named concept (`<partition>:<conceptType>:<bareSlug>`).
// Wired by the engine boot path so automation steps can call
// canonicalId(value, "<conceptType>") and get the same answer as
// mutations / queries. When unset, callers should fall back to the
// raw value (degraded but safe).
type CanonicalIdResolver func(ctx context.Context, value, conceptType string) (string, error)

// Evaluator is an automation run's state (see the file comment).
type Evaluator struct {
	// custom holds the seeded roots (event, args, actor, config, partition)
	// and the run clock (now).
	custom map[string]any

	// variableResolver resolves var("NAME") to
	// v1:platform:partitionVariable, falling back to
	// v1:platform:globalVariable.
	variableResolver VariableResolver

	// systemVariableResolver resolves systemVar("NAME") to
	// v1:platform:globalVariable (global plaintext). No fallback.
	systemVariableResolver VariableResolver

	// secretResolver resolves secret("NAME") to v1:platform:partitionSecret
	// (partition-scoped encrypted), falling back to v1:platform:globalSecret.
	// Returns the decrypted plaintext.
	secretResolver VariableResolver

	// systemSecretResolver resolves systemSecret("NAME") to
	// v1:platform:globalSecret (global encrypted). Returns decrypted plaintext.
	systemSecretResolver VariableResolver

	// canonicalIdResolver normalizes an id-shaped value to canonical form for
	// a named concept: canonicalId(value, "<conceptType>").
	canonicalIdResolver CanonicalIdResolver

	// logger for warnings.
	logger *slog.Logger

	// names is the name frame of a run's statements (statement_scope.go,
	// epic memql#5370), nil before the first statement. A Clone shares it; a
	// loop iteration or a parallel branch opens a child frame of its own
	// (childFrame).
	names *nameFrame
}

// CanonicalIdResolver returns the wired resolver (may be nil).
func (e *Evaluator) CanonicalIdResolver() CanonicalIdResolver {
	if e == nil {
		return nil
	}
	return e.canonicalIdResolver
}

// NewEvaluator creates an empty run state.
func NewEvaluator() *Evaluator {
	return &Evaluator{
		custom: make(map[string]any),
	}
}

// SetCustom seeds a root.
func (e *Evaluator) SetCustom(name string, value any) {
	e.custom[name] = value
}

// Clone creates a copy of the run state for a nested context (a loop
// iteration, a parallel branch).
//
// Every resolver travels with the copy, the canonicalId one included. It used
// to be left behind, so a canonicalId() inside a loop or a parallel branch
// silently fell back to the raw value while the same call one level up
// canonicalised it (memql#5367).
func (e *Evaluator) Clone() *Evaluator {
	clone := &Evaluator{
		custom:                 make(map[string]any),
		variableResolver:       e.variableResolver,
		systemVariableResolver: e.systemVariableResolver,
		secretResolver:         e.secretResolver,
		systemSecretResolver:   e.systemSecretResolver,
		canonicalIdResolver:    e.canonicalIdResolver,
		logger:                 e.logger,
		names:                  e.names,
	}
	for k, v := range e.custom {
		clone.custom[k] = v
	}
	return clone
}

// SetLogger sets the logger for warning messages.
func (e *Evaluator) SetLogger(logger *slog.Logger) {
	e.logger = logger
}

// FormatValue renders a value as text: a string is itself, a scalar its
// canonical spelling, anything else its JSON.
func FormatValue(v any) string {
	if v == nil {
		return ""
	}
	switch val := v.(type) {
	case string:
		return val
	case bool:
		return strconv.FormatBool(val)
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case json.Number:
		return val.String()
	default:
		data, err := json.Marshal(val)
		if err != nil {
			return fmt.Sprintf("%v", val)
		}
		return string(data)
	}
}

// ToSlice reads a value as a list: a list is itself, and a query result is
// its bundle's nodes.
func ToSlice(v any) ([]any, error) {
	if v == nil {
		return nil, nil
	}
	switch val := v.(type) {
	case []any:
		return val, nil
	case []map[string]any:
		result := make([]any, len(val))
		for i, item := range val {
			result[i] = item
		}
		return result, nil
	default:
		data, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("cannot convert %T to slice", v)
		}
		var arr []any
		if err := json.Unmarshal(data, &arr); err == nil {
			return arr, nil
		}
		// A MemQL ExecuteResult: {"Bundle":{"nodes":[...],...}}.
		var obj map[string]any
		if err := json.Unmarshal(data, &obj); err == nil {
			if bundle, ok := obj["Bundle"].(map[string]any); ok {
				if nodes, ok := bundle["nodes"].([]any); ok {
					return nodes, nil
				}
			}
		}
		return nil, fmt.Errorf("cannot convert %T to slice", v)
	}
}
