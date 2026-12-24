package identity

import (
	"context"
	"time"
)

// finishLimit ends what the end of its request no longer ends (ContextToItsEnd). One
// sign-in, approval or ending is over long before that, unless what it waits for does
// not answer. Signing out everywhere may not be: it ends one session after the other,
// and each has a limit of its own (sessionEndingLimit). When the minute is over it does
// not say that all have ended.
const finishLimit = time.Minute

// ContextToItsEnd is ctx for what is left to do once a code is being made or used up, or
// a session written or ended. Whoever asked for it can no longer break that off, with a
// connection that is lost or a page that is closed. So what was begun is whole, it is on
// the audit trail, and the person is told, whether or not anybody still waits for the
// answer. It has a limit of its own.
func ContextToItsEnd(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), finishLimit)
}
