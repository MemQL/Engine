package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// myAccounts AND accountSwitch, as the stream calls them
// (account_switch_builtin.go). Real engines over a real Postgres.

// signedIn is a person's own session with a sign-in session id, plus extra
// claims, on engine e.
func signedIn(t *testing.T, e *MemQLEngine, user string, role auth.Role, sid string, extra map[string]any) context.Context {
	t.Helper()
	ctx := ownSessionContext(t, context.Background(), user, role)
	claims := map[string]any{}
	if existing, ok := auth.ClaimsFromContext(ctx); ok {
		for k, v := range existing {
			claims[k] = v
		}
	}
	if sid != "" {
		claims["sid"] = sid
	}
	for k, v := range extra {
		claims[k] = v
	}
	return contextWithAccountScopeMemo(auth.ContextWithClaims(ctx, claims), e)
}
