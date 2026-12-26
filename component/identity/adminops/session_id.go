package adminops

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/memql"
)

// THE SESSION AN ADMIN ACTION IS ASKED FROM.
//
// The access context says who asks, and not from which of their sessions. What gives
// somebody another way into their own account goes by the session (refuseStaleSignIn).
//
// The transport puts the id on the context beside the address (source_ip.go), once,
// from the credential it verified. It is never taken from a message, where a caller
// could name whichever session they liked. A credential that has no session, as a
// personal access token, leaves it empty.

type sessionIdKey struct{}

// ContextWithSessionId returns ctx carrying the id of the session that asks for an
// admin action.
func ContextWithSessionId(ctx context.Context, sessionId string) context.Context {
	return context.WithValue(ctx, sessionIdKey{}, strings.TrimSpace(sessionId))
}

// sessionIdFrom is the id ContextWithSessionId put on ctx, or "".
func sessionIdFrom(ctx context.Context) string {
	sessionId, _ := ctx.Value(sessionIdKey{}).(string)
	return sessionId
}

// refuseStaleSignIn answers for what gives the caller another way into their OWN account: a
// link that adds a passkey, and a recovery key, which registers one a day later at the most
// (component/memql, recovery_key_use.go). It is given out as a passkey is added: whoever has
// one asks right after signing in with it or with a sign-in letter
// (identity.MayAddAnotherPasskey). For somebody else's account it says nothing.
func (s *Service) refuseStaleSignIn(ctx context.Context, action string, act actor, user *userRow, detail map[string]any) (Result, bool) {
	if !samePerson(user.ID, act.userID) {
		return Result{}, false
	}
	if user.AddressNotShown {
		// Whoever came by the link of an invitation gets none yet, however they signed in
		// (component/memql, address_not_shown.go). They read that, and not to sign in again.
		return s.finish(ctx, identity.AuditCategoryAdmin, action, act, user.ID, user.PrimaryEmail, detail, "", memql.ErrOwnAddressNotShown), true
	}
	err := (&identity.Store{Engine: s.Engine, Logger: s.Logger}).MayAddAnotherPasskey(ctx, user.ID, sessionIdFrom(ctx), s.Now(), 0)
	if err == nil {
		return Result{}, false
	}
	if errors.Is(err, identity.ErrFreshSignInRequired) {
		return s.refuse(ctx, CodePermissionDenied, action, act, user.ID, user.PrimaryEmail, detail,
			identity.AuditOutcomeBlocked, identity.FreshSignInRequiredCode, "identity admin: "+err.Error()), true
	}
	if s.Logger != nil {
		s.Logger.Warn("identity admin: the caller's session could not be checked; they were given no way into their account",
			slog.String("action", action), slog.String("target", user.ID), slog.String("error", err.Error()))
	}
	return s.refuse(ctx, CodeUnavailable, action, act, user.ID, user.PrimaryEmail, detail,
		identity.AuditOutcomeFailure, "session_check_unavailable",
		"identity admin: the session could not be checked just now; try again"), true
}
