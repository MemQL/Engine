package accounts

// args.go -- what every half of the plug-in shares: the one engine method the
// audit writes need, the audit vocabulary, and the readers of a call's
// arguments.

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/num"
)

// The audit vocabulary. `data` is the category an account's rows are audited
// under.
const (
	auditCategoryData = "data"

	// auditWriteTimeout bounds an audit write that outlives its request.
	auditWriteTimeout = 5 * time.Second
)

// Executor is the one engine method the audit writes need: they go through
// the engine's ordinary mutation.
type Executor interface {
	Execute(ctx context.Context, query string) (*memql.ExecuteResult, error)
}

func stringArg(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func boolArg(args map[string]any, key string) bool {
	v, _ := args[key].(bool)
	return v
}

// intArg reads a whole-number argument, or def when the call does not carry it.
//
// narrowing: SATURATE -- its callers read a page size and bound it themselves
// (a size above the page's maximum is the maximum; one below 1 is a refusal).
// A number too large for an int has to stay "too large" for those bounds to
// see, and must never come back negative.
func intArg(args map[string]any, key string, def int) (int, error) {
	switch v := args[key].(type) {
	case nil:
		return def, nil
	case int:
		return v, nil
	case int32:
		return int(v), nil
	case int64:
		return num.ClampInt64(v), nil
	case float64:
		// NaN is not equal to its own truncation, so it is refused here too.
		if v != math.Trunc(v) {
			return 0, fmt.Errorf("%s must be a whole number", key)
		}
		return num.ClampFloat64(v), nil
	default:
		return 0, fmt.Errorf("%s must be a number", key)
	}
}
