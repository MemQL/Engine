package adminops

import (
	"context"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// CancelUserDeletion calls off the deletion of a person's account while it is
// still pending. It takes nothing from anybody: the account stays as it is,
// and its person may ask again.
//
// Only the person asks for the deletion (mutation scheduleMyAccountDeletion),
// so there is no operation here that does. It answers to the rank tree like
// every other write here that names a person. Whether they are suspended makes
// no difference: a request they made before is still on their row, and the
// sweep acts on it once they are let back in.
func (s *Service) CancelUserDeletion(ctx context.Context, userID string) Result {
	const action = "user_deletion_cancelled_admin"
	userID = strings.TrimSpace(userID)
	detail := map[string]any{"userId": userID}
	act, refusal, allowed := s.authorizeChange(ctx, "calling off the deletion of an account", detail)
	if !allowed {
		return refusal
	}
	if userID == "" {
		return s.refuse(ctx, CodeInvalidArgument, action, act, "", "", detail,
			identity.AuditOutcomeFailure, "missing_user_id",
			"identity admin: userId is required")
	}

	user, err := s.userByIdIncludingInactive(ctx, userID)
	if err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, action, act, userID, "", detail, "", err)
	}
	if user == nil {
		return s.refuse(ctx, CodeNotFound, action, act, userID, "", detail,
			identity.AuditOutcomeFailure, "user_not_found",
			"identity admin: no such user: "+userID)
	}
	if refusal, refused := s.refuseOutrankedTarget(ctx, action, act, user, detail); refused {
		return refusal
	}
	// The sweep that deletes an account leaves the request on its row. A person
	// who is neither active nor suspended is past it.
	if user.DeletionScheduledAt == "" || !user.Active && user.SuspendedAt == "" {
		return s.refuse(ctx, CodeFailedPrecondition, action, act, user.ID, user.PrimaryEmail, detail,
			identity.AuditOutcomeFailure, "no_deletion_pending",
			"identity admin: no deletion of this account is pending")
	}
	detail["deletionScheduledAt"] = user.DeletionScheduledAt

	// Over the row that was read, or not at all: the sweep may delete the
	// account in between.
	writeCtx := memqlengine.ContextWithRowVersionFence(ctx, "v1:identity:user", user.ID, user.CreatedAt)
	_, err = s.Engine.Execute(auth.ContextWithInternalOrigin(writeCtx),
		fmt.Sprintf(`mutation cancelScheduledDeletion(userId: %s)`, quote(user.ID)))
	if memqlengine.IsRowVersionChanged(err) {
		return s.refuse(ctx, CodeFailedPrecondition, action, act, user.ID, user.PrimaryEmail, detail,
			identity.AuditOutcomeFailure, "user_version_changed",
			"identity admin: the user changed, so read the current user and try again")
	}
	return s.finish(ctx, identity.AuditCategoryAdmin, action, act, user.ID, user.PrimaryEmail,
		detail, "Deletion called off.", err)
}
