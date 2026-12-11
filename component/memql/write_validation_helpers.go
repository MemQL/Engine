package memql

import (
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
)

// Helpers shared across this package: reading a decoded payload value as a
// string, and telling the engine's own writes from a person's.

// stringFromAny renders a decoded payload value as a string. A nil reads as
// empty; a non-string is formatted rather than dropped, so a validator
// comparing against a literal sees what was actually written.
func stringFromAny(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// isSystemActor reports whether a write is the engine acting on its own
// behalf -- the seed materializer, an automation's system actor, a
// maintenance sweep -- rather than a person. Either the resolved role is
// "system", or the actor string carries the "system:" prefix the internal
// call sites stamp.
func isSystemActor(identity auth.UserIdentity, actor string) bool {
	if strings.EqualFold(strings.TrimSpace(identity.Role), "system") {
		return true
	}
	return strings.HasPrefix(strings.TrimSpace(actor), "system:")
}
