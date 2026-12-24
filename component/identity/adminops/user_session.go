package adminops

import (
	"context"
	"strings"

	"github.com/MemQL/Engine/component/identity"
)

// RevokeUserSession ends one sign-in session of a person: the ending beside the
// administrators' list of a person's sessions (sessionsForSubjectAdmin).
//
// A session row is written by the server alone, so the write is the store's and
// comes after the gate. It answers to the rank tree like every other write here
// that names a person. Somebody ending a session of their own needs neither:
// they do it over the stream (component/grpc/auth_session_handlers.go).
func (s *Service) RevokeUserSession(ctx context.Context, sessionID string) Result {
	const action = "session_revoked_admin"
	sessionID = strings.TrimSpace(sessionID)
	detail := map[string]any{"sessionId": sessionID}
	act, refusal, allowed := s.authorizeChange(ctx, "ending a session", detail)
	if !allowed {
		return refusal
	}
	if sessionID == "" {
		return s.refuse(ctx, CodeInvalidArgument, action, act, "", "", detail,
			identity.AuditOutcomeFailure, "missing_session_id",
			"identity admin: sessionId is required")
	}

	store := &identity.Store{Engine: s.Engine, Logger: s.Logger}
	session, err := store.LookupAuthSessionById(ctx, sessionID)
	if err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, action, act, "", "", detail, "", err)
	}
	if session == nil {
		return s.refuse(ctx, CodeNotFound, action, act, "", "", detail,
			identity.AuditOutcomeFailure, "session_not_found",
			"identity admin: no such session: "+sessionID)
	}
	detail["sessionId"] = session.ID

	user, refusal, refused := s.signInHolder(ctx, action, act, session.Person(), detail)
	if refused {
		return refusal
	}

	ended, err := store.RevokeAuthSession(ctx, session.ID, "admin")
	if ended || err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, action, act, user.ID, user.PrimaryEmail,
			detail, "Session ended.", err)
	}

	// A session that has ended is what the caller asked for, also when somebody else
	// ended it only since it was read. Nothing is written, so its row goes on saying
	// when it ended and why.
	detail["alreadyEnded"] = true
	if row, err := store.LookupAuthSessionById(ctx, session.ID); err == nil && row != nil {
		detail["revokedReason"] = row.RevokedReason
	}
	result := s.finish(ctx, identity.AuditCategoryAdmin, action, act, user.ID, user.PrimaryEmail,
		detail, "That session had ended already.", nil)
	result.Unchanged = true
	return result
}
