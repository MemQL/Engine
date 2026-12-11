package memql

import (
	"context"

	"github.com/MemQL/Engine/component/auth"
)

// THE RANK RULES, END TO END AGAINST A REAL ENGINE AND DATABASE.
//
// A green single-actor unit test is the false signal this area produces. The
// unit tests beside this one prove rankAdmitsRow answers correctly for a scope
// handed to it. Only these prove that the scope is RESOLVED from the real
// principal table, that the SQL half and the row gate agree about the same
// row, and that a page of peer-owned rows does not read as exhaustion.
//
// Postgres-gated like its neighbours; CI's db-tests lane sets
// MEMQL_REQUIRE_DB=1, so a skip there is a failure rather than a green.
//
// THE SUBJECT IS v1:accounts:account, which declares the rank tier for real
// (`rankVisible`, `unowned="admin"`). A fixture concept would have been
// easier and would have measured the gate rather than the feature: the
// accounts constructs also carry `@requiresRank`, and the interaction between
// a construct floor and a row tier is exactly where a plausible-looking
// implementation goes wrong.

// rankActorCtx builds a caller the request path would build: an AccessContext
// carrying the role, plus the TokenInfo the mutation executor attributes
// writes to.
func rankActorCtx(userId string, role auth.Role) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   role,
	})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}
