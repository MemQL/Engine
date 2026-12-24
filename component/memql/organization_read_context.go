package memql

import (
	"context"

	"github.com/MemQL/Engine/component/auth"
)

// OrganizationReadContext gives a side-table reader fresh authorization
// evidence and a holder for failed authorization reads. Unlike ContextForPerson
// it does not replace the actor: borrowed, forwarded and synthetic authority
// must retain exactly the identity and restrictions on the original context.
// Both memos are fresh so that a read that failed earlier in the request is made
// again: a memo keeps the failure, and would tell it to this holder too.
func (e *MemQLEngine) OrganizationReadContext(ctx context.Context) (context.Context, *auth.ReadFailures) {
	ctx, failures := auth.ContextWithReadFailures(ctx)
	return context.WithValue(ctx, accountScopeMemoKey{}, &accountScopeMemo{engine: e}), failures
}
