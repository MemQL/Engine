package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// fresh_sign_in.go -- whoever has a passkey adds another one right after signing in.
//
// # Why being signed in is not enough
//
// A passkey is a way into the account that outlives the session it was added from:
// ending the session does not end the passkey. So a person who has one adds the next
// only when they have just proved who they are, with a touch of a passkey they have or
// with a sign-in letter. A person without a passkey has nothing to touch, and adds the
// first one from any session that stands.
//
// # What says how somebody signed in
//
// The row of their session: identityId names the passkey or the letter it was opened
// with, and firstAuthenticatedAt says when. Both are written once, at the sign-in. A
// renewal leaves them alone, so a session that has gone on for weeks is as old as its
// sign-in. A sign-in through a company's directory or on a device names neither of the
// two, and a personal access token has no session.
//
// # Who asks
//
// Whatever leads to a passkey from being signed in: the registration routes
// (requirePasskeyEnroller, component/identity/http), and an enrolment link or a recovery
// key for oneself as it is made (refuseStaleSignIn, component/identity/adminops). Using
// one of the two does not ask, and neither does the setup of the first owner. Each of them
// is itself what the one passkey it adds is allowed by, for somebody who may have no
// session at all.

// FreshSignInWindow is how long after signing in a person who has a passkey may add
// another one.
const FreshSignInWindow = 5 * time.Minute

// signInClockDifference is how far a sign-in may lie ahead of the clock of the node that
// is asked. Two nodes' clocks are never quite the same.
const signInClockDifference = 30 * time.Second

// FreshSignInRequiredCode is what the refusal is called in an answer and on the audit
// trail.
const FreshSignInRequiredCode = "fresh_sign_in_required"

// ErrFreshSignInRequired is the one refusal of MayAddAnotherPasskey. It reads as what to
// do about it.
var ErrFreshSignInRequired = errors.New("sign in again with a passkey you have, or with a sign-in letter, and try this again within five minutes")

// MayAddAnotherPasskey says whether a person may add a passkey now, from the session
// with this id. It answers nil or ErrFreshSignInRequired.
//
// It is nil when the person has no active passkey. It is nil as well when the session is
// theirs and has not ended, when it began no longer than FreshSignInWindow and slack ago,
// and when it began with a passkey or a sign-in letter of theirs that is still active. An
// assistant's session is none that a person signed in to.
//
// userId and sessionId are what a verified credential says, in either form of an id, and
// sessionId is empty for one that has no session. slack is for a ceremony that began in
// time and has as long to end as its challenge lives.
//
// A READ THAT FAILED IS NO ANSWER. It comes back as an error of its own, and the caller
// neither goes ahead nor refuses: it says that it could not be checked just now.
func (s *Store) MayAddAnotherPasskey(ctx context.Context, userId, sessionId string, now time.Time, slack time.Duration) error {
	person := memqlengine.BareShortId(userId)
	if person == "" {
		return ErrFreshSignInRequired // nobody has no passkey either, and must not pass for somebody without one
	}
	waysIn, passkeys, err := s.waysInOf(ctx, userId)
	if err != nil {
		return fmt.Errorf("identity.store: may add another passkey: %w", err)
	}
	if passkeys == 0 {
		return nil
	}

	session, err := s.LookupAuthSessionById(ctx, sessionId)
	if err != nil {
		return fmt.Errorf("identity.store: may add another passkey: %w", err)
	}
	if session == nil || !session.RevokedAt.IsZero() || session.IsAssistant() || memqlengine.BareShortId(session.Person()) != person {
		return ErrFreshSignInRequired
	}
	if session.IdentityId == "" || !waysIn[memqlengine.BareShortId(session.IdentityId)] {
		return ErrFreshSignInRequired
	}
	if age := now.Sub(session.FirstAuthAt); age > FreshSignInWindow+slack || age < -signInClockDifference {
		return ErrFreshSignInRequired
	}
	return nil
}

// waysInOf is the bare ids of a person's active passkeys and of the letters that they sign in
// with, and how many of them are passkeys.
func (s *Store) waysInOf(ctx context.Context, userId string) (waysIn map[string]bool, passkeys int, err error) {
	nodes, err := s.executeAndExtractEveryPage(auth.ContextWithInternalOrigin(ctx),
		fmt.Sprintf(`query signInIdentitiesForUser(userId: %s)`, dslJSONString(userId)))
	if err != nil {
		return nil, 0, err
	}
	waysIn = map[string]bool{}
	for _, node := range nodes {
		fields := newFieldGetter(node)
		switch fields.str("identityType") {
		case "passkey":
			passkeys++
		case "magic_link":
		default:
			continue
		}
		waysIn[memqlengine.BareShortId(firstNonEmpty(fields.str("id"), node.GetId()))] = true
	}
	return waysIn, passkeys, nil
}

// HasPasskey says whether a person has an active passkey.
func (s *Store) HasPasskey(ctx context.Context, userId string) (bool, error) {
	_, passkeys, err := s.waysInOf(ctx, userId)
	if err != nil {
		return false, fmt.Errorf("identity.store: has a passkey: %w", err)
	}
	return passkeys > 0, nil
}
