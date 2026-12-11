package memql

import (
	"context"

	"github.com/MemQL/Engine/component/auth"
)

// Row-authz enforcement, end to end against a real store.
//
// Postgres-gated like its neighbours -- sharedReadMergeEngine skips when
// no DB is reachable. CI's db-tests lane runs this package with
// MEMQL_REQUIRE_DB=1, so a skip there is a failure rather than a green.
//
// The two claims that can only be made here: that an enforced read
// actually returns a NARROWED set, and that two callers issuing the
// identical query string inside the cache TTL never see each other's
// rows.

// rowAuthzCallerCtx is a caller as the request path builds one: an
// AccessContext (which is what actor.userId resolves from) plus a
// TokenInfo (which is what the mutation executor attributes writes to).
func rowAuthzCallerCtx(userId string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.Role("writer"),
	})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}
