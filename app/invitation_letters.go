package app

import (
	"context"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// sendInvitationLetters emails the invitations that other nodes left for this one, once now
// and then every two seconds. A job of every sign-in node that sends email: each letter is
// one node's. Where none does, sweepApprovalLinks deletes the letters, and the page of the
// approval has the link.
//
// A letter is sent once and never again: whoever approved it has the link too.
func (a *App) sendInvitationLetters(ctx context.Context, store *identity.Store, send func(context.Context, identity.InvitationLetter) error) {
	for next := time.Tick(2 * time.Second); ; <-next {
		letters, err := store.TakeInvitationLetters(ctx)
		if err != nil {
			a.Logger.Warn("identity: an invitation could not be read to email it", "error", err, "component", identity.ComponentName)
		}
		for _, letter := range letters {
			a.sendInvitationLetter(ctx, store, send, letter)
		}
	}
}

func (a *App) sendInvitationLetter(ctx context.Context, store *identity.Store, send func(context.Context, identity.InvitationLetter) error, letter identity.InvitationLetter) {
	// It may have been called off since.
	invitation, err := store.LookupInvitationById(ctx, letter.Invitation)
	if err == nil && (invitation == nil || !invitation.Active) {
		return
	}
	if err == nil {
		err = send(ctx, letter)
	}
	if err != nil {
		a.Logger.Warn("identity: an invitation was not emailed", "invitationId", letter.Invitation, "error", err, "component", identity.ComponentName)
	}
	if err := store.RecordInvitationMailed(ctx, letter.Invitation, err == nil); err != nil {
		a.Logger.Warn("identity: what became of an invitation's email was not recorded", "invitationId", letter.Invitation, "error", err, "component", identity.ComponentName)
	}
}
