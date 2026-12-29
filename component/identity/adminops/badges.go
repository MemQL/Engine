package adminops

import (
	"context"
	"errors"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/badge"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// badges.go -- registering and ending an operator badge.
//
// A badge signs in as the person it names (POST /auth/badge/grant), so these
// two decide who may give whom one. A person registers and ends their own.
// Somebody else's takes the owner or admin role (authorizeBadgeOfAnother),
// the rank over them (refuseOutrankedTarget) and, to register one for a
// client account's person, that account's manager (refuseClientPerson), as an
// enrolment link does: either is a way in as them.
//
// The number on the badge goes no further than its hash, and the hash no
// further than the row.

// BadgeRegistration is a badge to register.
type BadgeRegistration struct {
	// BadgeId is the number on the card or device.
	BadgeId string
	Label   string
	// OwnerUserId is the person the badge signs in. Empty is the caller.
	OwnerUserId string
}

// RegisteredBadge is the row RegisterBadge wrote, and the person it signs in.
type RegisteredBadge struct {
	IdentityId  string
	OwnerUserId string
}

// RegisterBadge registers a badge for the caller or for somebody they manage.
func (s *Service) RegisterBadge(ctx context.Context, in BadgeRegistration) (RegisteredBadge, Result) {
	const action = "badge_registered"
	owner, label := strings.TrimSpace(in.OwnerUserId), strings.TrimSpace(in.Label)
	detail := map[string]any{"userId": owner, "label": label}

	act, refusal, known := s.signedInCaller(ctx, action, detail)
	if !known {
		return RegisteredBadge{}, refusal
	}
	// Ending a badge asks nothing of this: whoever has no place ends their own (EndBadge).
	switch err := memqlengine.AskForAPlace(ctx); {
	case errors.Is(err, memqlengine.ErrNoPlace):
		return RegisteredBadge{}, s.finish(ctx, identity.AuditCategoryIdentity, action, act, owner, "", detail, "", err)
	case err != nil:
		return RegisteredBadge{}, fail(CodeUnavailable, s.emit(ctx, identity.AuditCategoryIdentity, action,
			act, owner, "", detail, identity.AuditOutcomeFailure, err.Error()), "identity admin: "+err.Error())
	}
	own := owner == "" || samePerson(owner, act.userID)
	if !own {
		if refusal, allowed := s.authorizeBadgeOfAnother(ctx, detail); !allowed {
			return RegisteredBadge{}, refusal
		}
	}
	keyHash := badge.HashBadgeId(in.BadgeId)
	if keyHash == "" || label == "" {
		reason, message := "missing_badge_id", "identity admin: badgeId is required"
		if keyHash != "" {
			reason, message = "missing_label", "identity admin: a label is required"
		}
		return RegisteredBadge{}, fail(CodeInvalidArgument, s.emit(ctx, identity.AuditCategoryIdentity, action,
			act, owner, "", detail, identity.AuditOutcomeFailure, reason), message)
	}

	email := act.email
	if own {
		owner = act.userID
	} else {
		user, err := s.userById(ctx, owner)
		if err != nil || user == nil {
			return RegisteredBadge{}, s.notFound(ctx, action, act, owner, detail, err)
		}
		if refusal, refused := s.refuseOutrankedTarget(ctx, action, act, user, detail); refused {
			return RegisteredBadge{}, refusal
		}
		if refusal, refused := s.refuseClientPerson(ctx, action, act, user, detail); refused {
			return RegisteredBadge{}, refusal
		}
		owner, email = user.ID, user.PrimaryEmail
		switch err := memqlengine.PersonHasAPlace(ctx, owner); {
		case errors.Is(err, memqlengine.ErrNoPlace):
			return RegisteredBadge{}, s.finish(ctx, identity.AuditCategoryIdentity, action, act, owner, email, detail, "", err)
		case err != nil:
			return RegisteredBadge{}, fail(CodeUnavailable, s.emit(ctx, identity.AuditCategoryIdentity, action,
				act, owner, email, detail, identity.AuditOutcomeFailure, err.Error()), "identity admin: "+err.Error())
		}
	}
	detail["userId"] = owner

	store := &badge.Store{Engine: s.Engine, Logger: s.Logger}
	// A badge row is a machine credential, which the engine takes from a
	// system actor only (validateIdentityCredentialActorScope). Who asked is in
	// the audit event and in the row's registeredBy.
	writeCtx := identity.ContextWithSystemCredentialActor(wayInFence(ctx, act, owner))

	// One number is one person's: the exchange reads a single row by it.
	existing, err := store.LookupByKeyHash(writeCtx, keyHash)
	if err != nil {
		return RegisteredBadge{}, s.badgesUnreadable(ctx, action, act, owner, email, detail, err)
	}
	if existing != nil {
		return RegisteredBadge{}, fail(CodeAlreadyExists, s.emit(ctx, identity.AuditCategoryIdentity, action,
			act, owner, email, detail, identity.AuditOutcomeFailure, "badge_already_registered"),
			"identity admin: a badge with this number is already registered")
	}
	newId, err := badge.NewId()
	if err == nil {
		detail["identityId"] = badge.CanonicalId(newId)
		err = store.Create(writeCtx, newId, owner, label, keyHash, act.userID)
	}
	res := s.finish(ctx, identity.AuditCategoryIdentity, action, act, owner, email, detail, "Badge registered.", err)
	if !res.OK {
		return RegisteredBadge{}, res
	}
	return RegisteredBadge{IdentityId: badge.CanonicalId(newId), OwnerUserId: owner}, res
}

// EndBadge ends a badge of the caller's, or of somebody they manage. Sign-ins
// already made with it end by themselves, minutes later.
func (s *Service) EndBadge(ctx context.Context, identityId string) Result {
	const action = "badge_revoked"
	target := strings.TrimSpace(identityId)
	detail := map[string]any{"identityId": target}

	act, refusal, known := s.signedInCaller(ctx, action, detail)
	if !known {
		return refusal
	}
	if target == "" {
		return fail(CodeInvalidArgument, s.emit(ctx, identity.AuditCategoryIdentity, action,
			act, "", "", detail, identity.AuditOutcomeFailure, "missing_identity_id"),
			"identity admin: identityId is required")
	}

	store := &badge.Store{Engine: s.Engine, Logger: s.Logger}
	row, err := store.LookupById(ctx, target)
	if err != nil {
		return s.badgesUnreadable(ctx, action, act, "", "", detail, err)
	}
	owner, email := act.userID, act.email
	if row == nil || !samePerson(row.UserId, act.userID) {
		// Asked before saying whether there is such a badge, so that somebody
		// who may end nobody else's learns nothing about the id.
		if refusal, allowed := s.authorizeBadgeOfAnother(ctx, detail); !allowed {
			return refusal
		}
		if row == nil {
			return fail(CodeNotFound, s.emit(ctx, identity.AuditCategoryIdentity, action,
				act, "", "", detail, identity.AuditOutcomeFailure, "badge_not_found"),
				"identity admin: no such badge: "+target)
		}
		user, refusal, refused := s.signInHolder(ctx, action, act, row.UserId, detail)
		if refused {
			return refusal
		}
		owner, email = user.ID, user.PrimaryEmail
	}
	detail["label"] = row.Label

	return s.finish(ctx, identity.AuditCategoryIdentity, action, act, owner, email, detail, "Badge ended.",
		store.Revoke(identity.ContextWithSystemCredentialActor(ctx), target))
}

// badgesUnreadable answers for a badge that had to be read first and could not
// be. As with the person's client accounts (refuseClientPerson), nothing is
// changed on a missing answer, and the caller is told that it is missing.
func (s *Service) badgesUnreadable(ctx context.Context, action string, act actor, targetID, targetEmail string, detail map[string]any, err error) Result {
	return fail(CodeFailedPrecondition, s.emit(ctx, identity.AuditCategoryIdentity, action,
		act, targetID, targetEmail, detail, identity.AuditOutcomeFailure, err.Error()),
		"identity admin: the registered badges could not be read, so nothing was changed: "+err.Error())
}

// authorizeBadgeOfAnother asks for the owner or admin role, who run the shared
// terminals. A developer lets people in with an enrolment link. Where places
// decide it is the Owner's and a Manager's.
func (s *Service) authorizeBadgeOfAnother(ctx context.Context, detail map[string]any) (Result, bool) {
	_, refusal, allowed := s.authorizeWith(ctx, "managing somebody else's badge", detail,
		func(caller auth.UserContext) bool {
			if auth.PlacesDecide() {
				return auth.IsClusterOperator(caller.Role)
			}
			return auth.IsOwner(caller) || auth.IsAdmin(caller)
		},
		"the owner or admin role", "role_not_admin")
	return refusal, allowed
}

// signedInCaller resolves who is calling, for an operation a person may do for
// themselves whatever their role is, and answers the refusal to return when
// nobody is.
func (s *Service) signedInCaller(ctx context.Context, action string, detail map[string]any) (actor, Result, bool) {
	act, resolved := resolveActor(ctx)
	if act.userID = strings.TrimSpace(act.userID); resolved && act.userID != "" {
		return act, Result{}, true
	}
	return actor{}, fail(CodeUnauthenticated, s.emit(ctx, identity.AuditCategoryIdentity, action,
		actor{}, "", "", detail, identity.AuditOutcomeBlocked, "no_authenticated_actor"),
		"identity: no authenticated caller on this connection"), false
}

// samePerson compares two user ids, either of which may be the bare one.
func samePerson(a, b string) bool {
	a, b = memqlengine.BareShortId(strings.TrimSpace(a)), memqlengine.BareShortId(strings.TrimSpace(b))
	return a != "" && a == b
}
