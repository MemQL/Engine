package app

import (
	"context"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// sweepApprovalLinks deletes the links that nobody read when the time of their request was
// over, once now and then every minute. A link lets its holder in, so it stays no longer
// than its page can show it (identity.ApprovalServesAfter).
//
// A job of every sign-in node, as sweepApprovalRequests is, and one too often to say each
// time that there was nothing to delete.
func (a *App) sweepApprovalLinks(ctx context.Context, store *identity.Store) {
	for next := time.Tick(time.Minute); ; <-next {
		if deleted, err := store.SweepApprovalLinks(ctx, time.Now()); err != nil {
			a.Logger.Warn("identity: approval link sweep failed", "error", err, "component", identity.ComponentName)
		} else if deleted > 0 {
			a.Logger.Info("identity: approval link sweep", "deleted", deleted, "component", identity.ComponentName)
		}
	}
}
