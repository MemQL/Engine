package memql

import (
	"fmt"
	"strings"
	"time"

	"github.com/MemQL/Engine/core/id"
)

// RuntimeContext provides the context for evaluating accessor expressions.
// This is used during automation execution and mutation function evaluation.
type RuntimeContext struct {
	// Engine is the MemQL engine for executing queries and resolving variables.
	Engine *MemQLEngine

	// Args contains function arguments (for ctx.name resolution).
	Args map[string]any

	// Event is the trigger event (for event() resolution).
	Event map[string]any

	// Error is the current error message (for error() resolution).
	Error string
}

// RuntimeEvaluator evaluates accessor expressions at runtime.
type RuntimeEvaluator struct {
	ctx *RuntimeContext
}

// NewRuntimeEvaluator creates a new runtime evaluator with the given context.
func NewRuntimeEvaluator(ctx *RuntimeContext) *RuntimeEvaluator {
	return &RuntimeEvaluator{ctx: ctx}
}

// EvaluateShortId resolves shortId(value) to the bare short id by
// stripping any `<concept>:` prefix. The inverse of EvaluateCanonicalId.
// An already-bare value passes through unchanged; empty / nil input
// yields "". NOT idempotent in general -- it strips ONE prefix, so
// "v1:a:b:v2:c:d:e" -> "v2:c:d:e" -> "e". Mirrors the
// mutation-template builtin so automations + queries normalize ids to
// one short form.
//
// NOTE: the no-engine fallback below re-implements the structural split
// inline rather than calling BareShortId. The two agree today because
// both strip exactly once; if the primitive is ever changed to loop to a
// fixpoint, THIS is the path that silently keeps stripping once.
func (e *RuntimeEvaluator) EvaluateShortId(value any) string {
	if value == nil {
		return ""
	}
	v := strings.TrimSpace(fmt.Sprintf("%v", value))
	if v == "" {
		return ""
	}
	if e.ctx != nil && e.ctx.Engine != nil {
		return e.ctx.Engine.shortIdValue(v)
	}
	// No engine wired: do the structural split inline so the builtin
	// still works in evaluation contexts without a full engine.
	_, short, err := id.ParseNodeId(v)
	if err != nil || short == "" {
		return v
	}
	return short
}

// EvaluateDaysBetween resolves a daysBetween(date1, date2) expression.
// Returns the number of days between two dates (date2 - date1).
func (e *RuntimeEvaluator) EvaluateDaysBetween(date1, date2 string) (int, error) {
	t1, err := parseDate(date1)
	if err != nil {
		return 0, fmt.Errorf("invalid date1 %q: %w", date1, err)
	}

	t2, err := parseDate(date2)
	if err != nil {
		return 0, fmt.Errorf("invalid date2 %q: %w", date2, err)
	}

	// Calculate difference in days
	hours := t2.Sub(t1).Hours()
	return int(hours / 24), nil
}

// runtimeCompareValues compares two values and returns:
// -1 if a < b, 0 if a == b, 1 if a > b
func runtimeCompareValues(a, b any) int {
	// Handle nil cases
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}

	// Convert to float64 for numeric comparison
	fa, aIsNum := runtimeToFloat64(a)
	fb, bIsNum := runtimeToFloat64(b)

	if aIsNum && bIsNum {
		if fa < fb {
			return -1
		}
		if fa > fb {
			return 1
		}
		return 0
	}

	// String comparison
	sa := fmt.Sprintf("%v", a)
	sb := fmt.Sprintf("%v", b)
	if sa < sb {
		return -1
	}
	if sa > sb {
		return 1
	}
	return 0
}

// runtimeToFloat64 attempts to convert a value to float64.
func runtimeToFloat64(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case float32:
		return float64(val), true
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	case int32:
		return float64(val), true
	case uint:
		return float64(val), true
	case uint64:
		return float64(val), true
	case uint32:
		return float64(val), true
	default:
		return 0, false
	}
}

// parseDate parses a date string in various formats.
func parseDate(s string) (time.Time, error) {
	formats := []string{
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, format := range formats {
		if t, err := time.Parse(format, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized date format")
}

// parseISO8601Duration parses an ISO 8601 duration string (e.g., "PT24H", "P1D", "PT30M").
func parseISO8601Duration(s string) (time.Duration, error) {
	// A leading sign negates the whole duration (ISO-8601 "-P1D"). This is
	// the documented subtractTimestamps replacement: addDuration
	// with a negative duration subtracts.
	negative := false
	if len(s) > 0 && s[0] == '-' {
		negative = true
		s = s[1:]
	}
	if len(s) < 2 || s[0] != 'P' {
		return 0, fmt.Errorf("duration must start with P (optionally -P for a negative duration)")
	}

	var d time.Duration
	s = s[1:] // Remove 'P'

	// Handle days before 'T'
	if idx := strings.Index(s, "D"); idx != -1 {
		days := 0
		if _, err := fmt.Sscanf(s[:idx], "%d", &days); err == nil {
			d += time.Duration(days) * 24 * time.Hour
		}
		s = s[idx+1:]
	}

	// Handle time components after 'T'
	if len(s) > 0 && s[0] == 'T' {
		s = s[1:]

		// Hours
		if idx := strings.Index(s, "H"); idx != -1 {
			hours := 0
			if _, err := fmt.Sscanf(s[:idx], "%d", &hours); err == nil {
				d += time.Duration(hours) * time.Hour
			}
			s = s[idx+1:]
		}

		// Minutes
		if idx := strings.Index(s, "M"); idx != -1 {
			minutes := 0
			if _, err := fmt.Sscanf(s[:idx], "%d", &minutes); err == nil {
				d += time.Duration(minutes) * time.Minute
			}
			s = s[idx+1:]
		}

		// Seconds
		if idx := strings.Index(s, "S"); idx != -1 {
			seconds := 0
			if _, err := fmt.Sscanf(s[:idx], "%d", &seconds); err == nil {
				d += time.Duration(seconds) * time.Second
			}
		}
	}

	if negative {
		d = -d
	}
	return d, nil
}

// IsTruthy is THE truthiness rule for the language: one implementation, used
// by every path that has to decide whether a value counts as true. Two rules
// would give the same authored source different answers depending on the
// shape of the body it sits in.
//
// The rule is STRICT: a string is truthy only when it is non-empty and is
// neither "false" nor "0". Two reasons point the same way.
//
// The safety one: on a gate the permissive rule is the one that fails OPEN.
// `return cond(args.allowed, true, false)` handed the string "false" --
// exactly what a JSON or HTTP caller sends for a boolean it stringified --
// would open the gate. When one reading fails open, the closed one wins.
//
// The plain one: an author who writes `"false"` means false. Reading it as true
// because the string is non-empty is a Go type-switch artifact, not a language
// decision anyone made.
//
// The cost is stated rather than hidden: a string value of literally "false" or
// "0" is falsy everywhere this is consulted -- `.any()`, `.all()`, `&&`,
// `||`, `!`, the mutation-template conditionals -- not only in cond. That is
// the point of having one rule, and it is the direction that surprises fewer
// people.
func IsTruthy(v any) bool {
	if v == nil {
		return false
	}
	switch val := v.(type) {
	case bool:
		return val
	case string:
		return val != "" && val != "false" && val != "0"
	case int:
		return val != 0
	case int64:
		return val != 0
	case float64:
		return val != 0
	case []any:
		return len(val) > 0
	case map[string]any:
		return len(val) > 0
	default:
		return true
	}
}
