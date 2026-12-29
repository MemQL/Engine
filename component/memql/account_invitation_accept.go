package memql

// account_invitation_accept.go -- ACCEPTING AN INVITATION THAT NAMES A ROLE IN
// AN ACCOUNT.
//
// An invitation may name an account and the role its invitee takes there
// (accountId, accountRole), checked at issue by component/identity/adminops
// (account_role_invitation.go): below the inviter's own role in that account,
// and Owner only from the primary owner, for a client account.
// The identity node spends it (component/identity/invitation: Accept on the
// invitation's page, and the confirmed accept the magic-link verifier uses
// when a link issued under it completes, an owner or admin invitation's
// step-up among them) and asks the engine twice, through the two seams the
// node wires in (app/groups_placement.go):
//
//   - BEFORE it writes anything, AccountInvitationAcceptable. An error refuses
//     the accept: no user row, nothing placed, and the invitation stays
//     pending, so there is nothing to undo.
//   - AFTER the user row and the accepted stamp, AcceptAccountInvitation, which
//     places the person. It cannot fail the accept (the person's account and
//     the spent invitation already exist); the seam logs its error.
//
// Where roles decide an invitation that names no account role is answered nil by
// both, and its groups are placed by the groups placer.
//
// # The engine decides, from its own rows
//
// Both read the invitation row themselves (authorityRow), never the identity
// node's struct: account authority is decided here, and the identity node
// only asks. Every answer is read from rows per call, never from memory a node
// holds, so a change made on another replica is seen on the next call
// (TestAnAcceptedOwnerInvitationIsSeenOnAnotherReplica).
//
// # Acceptable
//
// The account must still be active, and for Owner its inviter must still be
// the primary owner (primaryOwnerOf) and the account still a client account.
// Otherwise ErrAccountInvitationLapsed: an owner invitation whose inviter is
// no longer the primary owner is refused with nothing written, and stays
// pending until it is withdrawn (its cost: the person must be invited again).
//
// For every other role its inviter must still be one who may invite to it, by the
// rule of the issue (mayInvite, which an app reads as `invites` before it asks),
// from the rows as they are now: active, in the account, with a role there above
// the one that it gives, and in the primary account one who admits people to the
// instance. It stays pending too, and is good again when they are.
// The redemption rule (issuerMayPlace) is asked once more when the person is
// placed, for a change between the two.
//
// Where places decide an invitation is for a member. One from before that names a title, or
// that does not say which place it is for, has lapsed, whoever sent it: a new one is asked
// for (invitesAMember).
//
// An invitation that placed somebody whom the account has taken out since is over too: the
// link of one goes on until its person can sign in (component/identity/invitation, page.go).
//
// # Placing
//
// One transaction under accountAuthorityLock, through accountAccessWriter,
// whose actor is the inviter: the place is recorded as theirs (addedBy), and
// an owner change made by them (applyOwnerChange requires it). The invitation
// must be stamped accepted and name this person as its invitee; otherwise
// nothing is written.
//
//   - A role other than Owner: a membership of the account's own group at that
//     role, of origin invitation. On the primary account the user row already
//     carries the cluster role the invitation named (Accept wrote it), so the
//     place only records the account role that role means.
//   - The redemption rule, asked again (issuerMayPlace): the store asks it of
//     a lifecycle writer's invitation membership, and this writer carries
//     accountAuthorityMutationKey, which the store reads as account access
//     management having decided, so it would not. When the rule says no,
//     nothing is placed and account_invitation_lapsed is audited.
//   - Owner, while the inviter is still the primary owner of an active client
//     account: a Developer place of origin invitation, then applyOwnerChange,
//     which asks ownerChangeRefusal itself, writes the previous owner's
//     Developer place, the owner reference, the access revision, the
//     audit row naming the invitation and the notices. The invitee is not one
//     of the account's people until that first place is written, and the rule
//     asks for one, which is why the place comes first. The rule is asked here
//     too, before applyOwnerChange: a refusal (a person the rule does not
//     accept, which only rows written around the engine produce) rolls the
//     whole transaction back, and the lapsed path below runs in a fresh one,
//     so no version records a Developer place that never stood.
//   - Owner otherwise (the inviter stopped being the primary owner between the
//     identity node's question and this transaction, or the rule refused): no
//     owner change. The invitee gets the Viewer place an invitation into a
//     client's group gives when the inviter may still place people there
//     (issuerMayPlace: the primary owner's authority was to replace the
//     owner, not to add people, so a Viewer place rests on the inviter being
//     one of the account's managers), and nothing otherwise;
//     account_owner_invitation_lapsed is audited either way.
//
// A place advances the account's access revision, because its people changed
// (applyOwnerChange advances it itself); a lapse that placed nobody does not.
// The writes are announced after the commit (announceAccountAccessWrites).
//
// A place also makes the account the person's last account (account
// switching), so their first sign-in afterwards preselects the account they
// were just invited into. It is written in the same transaction under a
// savepoint, and a
// failure to write it is logged and never fails or undoes the acceptance
// (rememberInvitedAccount, session_account.go). A lapse that placed nobody
// writes none.
//
// An account that is no longer active (archived after the identity node
// asked) places nobody and records nothing: the error says so, the seam logs
// it, and the person is in no account. An account that names no owner is
// refused, as account access management refuses every change of such an
// account's people: appending its row for the new revision would let the
// store fill the owner with the one owner-role person, on the side.
//
// # Settled once
//
// A place this invitation made, or a lapse it recorded, ends what it can do:
// a later call writes nothing, whatever the account has done with the person
// since (removed them, changed their role, made them its owner and moved on).
// The evidence is in rows. A version of the person's membership of the
// account's own group written at or after the accepted stamp says a place was
// made: no place of theirs can come earlier, because the user row was made by
// this acceptance. A lapse's audit row takes an id derived from the
// invitation, so it is found again by id.
//
// # Limits
//
//   - Between the question and the placing only the redemption rule is asked
//     (issuerMayPlace), which judges primary staff alone. An inviter of the
//     client's own who loses their role in that moment still places somebody.
//   - The invitee who opens a lapsed invitation is told it can no longer be
//     accepted (component/identity/web, identity.ErrInvitationLapsed re-exports
//     ErrAccountInvitationLapsed so the page tells it from a failed read); the
//     invitation stays pending on the inviter's screen.
//
// Regression tests: account_invitation_accept_db_test.go; the last account in
// session_account_db_test.go (TestAcceptingAnInvitationMakesItsAccountTheLastAccount);
// the seam's order in component/identity/invitation
// (accept_account_db_test.go); the wiring in app/groups_placement_test.go.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// ErrAccountInvitationLapsed is the answer for an invitation that names a role
// in an account and can no longer be accepted.
var ErrAccountInvitationLapsed = errors.New("account_invitation_lapsed: this invitation can no longer be accepted; ask for a new one")

var (
	errAccountInvitationUnavailable = errors.New("account_invitation_unavailable: this node has no database")
	errAccountInvitationUnknown     = errors.New("account_invitation_unknown: the engine holds no such invitation")
	errAccountInvitationNotAccepted = errors.New("account_invitation_not_accepted: the invitation is not accepted by this person, so it places nobody")
	errAccountInvitationNoOwner     = errors.New("account_owner_required: this account has no unambiguous owner")
)

const conceptIdentityInvitation = "v1:identity:invitation"

// membershipOriginInvitation is the origin of an accepted invitation's place
// (v1:identity:groupMembership.origin), the value the groups placer writes too.
const membershipOriginInvitation = "invitation"

// The audit actions of an accepted invitation that placed nobody at its role.
const (
	auditAccountInvitationLapsed      = "account_invitation_lapsed"
	auditAccountOwnerInvitationLapsed = "account_owner_invitation_lapsed"
)

// ownerInvitationRefused carries ownerChangeRefusal's answer out of the
// transaction it rolls back (the file header, Placing).
type ownerInvitationRefused struct{ refusal error }

func (r ownerInvitationRefused) Error() string { return r.refusal.Error() }

// AccountInvitationAcceptable answers, before anything is written, whether an
// invitation may still be accepted for the account role it names: nil for one
// that names none, where roles decide, ErrAccountInvitationLapsed for one that can no longer be
// accepted (the file header, Acceptable), and any other error for a read that
// failed, which refuses too: the invitee can try again, while an accept made
// on a guess cannot be taken back.
func (e *MemQLEngine) AccountInvitationAcceptable(ctx context.Context, invitationID string) error {
	db := e.database()
	if db == nil {
		return errAccountInvitationUnavailable
	}
	row, found, err := authorityRow(ctx, db, conceptIdentityInvitation, invitationID)
	if err != nil {
		return fmt.Errorf("account_invitation_unreadable: %w", err)
	}
	if !found {
		return errAccountInvitationUnknown
	}
	inv := accountRowPayload(row)
	role := auth.AccountRole(stringFromAny(inv["accountRole"]))
	if auth.PlacesDecide() && (!InvitesToTheOrganization(stringFromAny(inv["accountId"]), accessStrings(inv["groupIds"])) || !invitesAMember(inv)) {
		return ErrAccountInvitationLapsed
	}
	if auth.PlacesDecide() && inv["status"] == "pending" {
		team, err := e.readTeam(ctx)
		if err != nil {
			return fmt.Errorf("account_invitation_unreadable: %w", err)
		}
		if brings, err := team.broughtBy(inv); err != nil {
			return fmt.Errorf("account_invitation_unreadable: %w", err)
		} else if len(brings) == 0 {
			return ErrInvitationWithoutRole
		}
	}
	if role == "" {
		return nil
	}
	accountID, inviter := BareShortId(stringFromAny(inv["accountId"])), BareShortId(stringFromAny(inv["inviterId"]))
	s, err := loadAccountAccess(ctx, db, accountID)
	if errors.Is(err, errAccountUnavailable) {
		return ErrAccountInvitationLapsed
	}
	if err != nil {
		return fmt.Errorf("account_invitation_unreadable: %w", err)
	}
	if place, made := invitationPlace(s, row, BareShortId(stringFromAny(inv["inviteeId"]))); made && stringFromAny(accountRowPayload(place)["status"]) != "active" {
		return ErrAccountInvitationLapsed
	}
	if role != auth.AccountOwner {
		if !s.mayInvite(inviter, role) {
			return ErrAccountInvitationLapsed
		}
		return nil
	}
	if accountID == primaryAccountBareId() {
		return ErrAccountInvitationLapsed
	}
	primary, err := primaryOwnerOf(ctx, db)
	if err != nil {
		return fmt.Errorf("account_invitation_unreadable: %w", err)
	}
	if primary == "" || inviter != primary {
		return ErrAccountInvitationLapsed
	}
	return nil
}

// invitesAMember reports whether an invitation is for a member, where places decide: it says
// so of the place, and names no title for the person besides.
func invitesAMember(inv map[string]any) bool {
	place := auth.AccountRole(stringFromAny(inv["accountRole"]))
	return (place == auth.AccountMember || place == auth.AccountViewer) && auth.ArrivesAsAMember(stringFromAny(inv["inviteeRole"]))
}

// AcceptAccountInvitation places the person userID an accepted invitation
// made, in the account it names, at the role it names (the file header,
// Placing). Called after the user row and the accepted stamp; a second call
// writes nothing. An invitation that names no account role is answered nil
// from one read, before the lock every authority change serializes on is
// taken: that is every ordinary invitation, and its groups are not the
// engine's to place. An invitation's account role never changes after issue,
// so the transaction's own read cannot disagree.
func (e *MemQLEngine) AcceptAccountInvitation(ctx context.Context, invitationID, userID string) error {
	db := e.database()
	if db == nil {
		return errAccountInvitationUnavailable
	}
	row, found, err := authorityRow(ctx, db, conceptIdentityInvitation, invitationID)
	if err != nil {
		return err
	}
	if !found {
		return errAccountInvitationUnknown
	}
	if stringFromAny(accountRowPayload(row)["accountRole"]) == "" {
		return nil
	}
	err = e.placeAcceptedInvitation(ctx, db, invitationID, userID, nil)
	var refused ownerInvitationRefused
	if errors.As(err, &refused) {
		err = e.placeAcceptedInvitation(ctx, db, invitationID, userID, refused.refusal)
	}
	return err
}

// placeAcceptedInvitation is one transaction of AcceptAccountInvitation.
// ownerRefusal is nil on the first attempt; when the rule refused an owner
// change in that attempt, it is the refusal, and the owner path is closed.
func (e *MemQLEngine) placeAcceptedInvitation(ctx context.Context, db *bun.DB, invitationID, userID string, ownerRefusal error) error {
	invitationID, userID = BareShortId(strings.TrimSpace(invitationID)), BareShortId(strings.TrimSpace(userID))
	txCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var written []memorynodes.Node
	var writer string
	err := db.RunInTx(txCtx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		row, found, err := authorityRow(ctx, tx, conceptIdentityInvitation, invitationID)
		if err != nil {
			return err
		}
		if !found {
			return errAccountInvitationUnknown
		}
		inv := accountRowPayload(row)
		role := auth.AccountRole(stringFromAny(inv["accountRole"]))
		if role == "" {
			return nil
		}
		if userID == "" || stringFromAny(inv["status"]) != "accepted" || BareShortId(stringFromAny(inv["inviteeId"])) != userID {
			return errAccountInvitationNotAccepted
		}
		accountID := BareShortId(stringFromAny(inv["accountId"]))
		s, err := loadAccountAccess(ctx, tx, accountID)
		if errors.Is(err, errAccountUnavailable) {
			return fmt.Errorf("%w (the account is not active)", ErrAccountInvitationLapsed)
		}
		if err != nil {
			return err
		}
		if settled, err := invitationSettled(ctx, tx, s, row, invitationID, userID); err != nil || settled {
			return err
		}
		if s.owner() == "" {
			return errAccountInvitationNoOwner
		}
		inviter := BareShortId(stringFromAny(inv["inviterId"]))
		client := accountID != primaryAccountBareId()
		primary := ""
		if role == auth.AccountOwner && client {
			if primary, err = primaryOwnerInTx(ctx, tx, s); err != nil {
				return err
			}
		}
		writer = inviter
		wctx, w := e.newAccountAccessWriter(ctx, tx, s, inviter, accountAuthorityMutation{}, "invitationAccept")
		group := "acct-" + accountID
		lapse := func(action, reason string, placed auth.AccountRole) error {
			return w.appendRow(wctx, conceptIdentityAuditEvent, invitationLapseAuditID(invitationID),
				s.invitationLapseAudit(action, reason, ownerRefusal, inv, invitationID, userID, placed))
		}
		switch {
		case auth.PlacesDecide() && client:
			if err := lapse(auditAccountInvitationLapsed, "one_organization", ""); err != nil {
				return err
			}
			written = w.written
			return nil
		case role == auth.AccountOwner && ownerRefusal == nil && client && primary != "" && inviter == primary:
			if err := w.writeMember(wctx, group, userID, auth.AccountDeveloper, false, nil, membershipOriginInvitation); err != nil {
				return err
			}
			if refusal := s.ownerChangeRefusal(primary, inviter, userID); refusal != nil {
				return ownerInvitationRefused{refusal}
			}
			if err := e.applyOwnerChange(wctx, tx, w, s, primary, ownerChange{accountID: accountID, previous: s.owner(), next: userID, by: inviter, invitation: invitationID}); err != nil {
				return err
			}
			// applyOwnerChange appended the account's row, with the owner
			// moved and the revision advanced, so it is not appended again.
			written = w.written
			return e.rememberInvitedAccount(ctx, tx, userID, accountID)
		case role == auth.AccountOwner:
			reason := "inviter_not_primary_owner"
			switch {
			case ownerRefusal != nil:
				reason = "owner_change_refused"
			case !client:
				reason = "not_a_client_account"
			}
			placed := auth.AccountRole("")
			if issuerMayPlace(s, inviter) {
				if err := w.writeMember(wctx, group, userID, auth.AccountViewer, false, nil, membershipOriginInvitation); err != nil {
					return err
				}
				placed = auth.AccountViewer
			}
			if err := lapse(auditAccountOwnerInvitationLapsed, reason, placed); err != nil {
				return err
			}
			if placed == "" {
				written = w.written
				return nil
			}
		case !issuerMayPlace(s, inviter):
			if err := lapse(auditAccountInvitationLapsed, "inviter_not_a_manager", ""); err != nil {
				return err
			}
			written = w.written
			return nil
		default:
			if auth.PlacesDecide() {
				role = auth.AccountRole(auth.ArrivalRole("")) // as everybody new, whatever an older one names
			}
			if err := w.writeMember(wctx, group, userID, role, false, nil, membershipOriginInvitation); err != nil {
				return err
			}
		}
		account := accountRowPayload(s.account)
		account["accessRevision"] = id.NewShortId()
		if err := w.appendRow(wctx, conceptAccount, accountID, account); err != nil {
			return err
		}
		written = w.written
		// Every branch that placed nobody returned above, so the person is in
		// the account now.
		return e.rememberInvitedAccount(ctx, tx, userID, accountID)
	})
	if err != nil {
		return err
	}
	e.announceAccountAccessWrites(ctx, writer, written)
	return nil
}

// invitationPlace is the place in the account that an accepted invitation made for its person,
// as the account has it now, or none while there is none (the file header, Settled once).
func invitationPlace(s *accountAccessState, invitation memorynodes.MemoryNode, userID string) (memorynodes.MemoryNode, bool) {
	place, found := s.members["acct-"+BareShortId(s.account.ID)+"-"+userID]
	return place, found && !place.CreatedAt.Before(invitation.CreatedAt)
}

// invitationSettled reports whether this invitation already made its place or
// recorded its lapse (the file header, Settled once). invitation is the
// invitation's newest row, its accepted stamp.
func invitationSettled(ctx context.Context, tx bun.IDB, s *accountAccessState, invitation memorynodes.MemoryNode, invitationID, userID string) (bool, error) {
	if _, made := invitationPlace(s, invitation, userID); made {
		return true, nil
	}
	_, found, err := authorityRow(ctx, tx, conceptIdentityAuditEvent, invitationLapseAuditID(invitationID))
	return found, err
}

// invitationLapseAuditID is the id of the one audit row an invitation's lapse
// writes, derived from the invitation so that a later call finds it by id.
func invitationLapseAuditID(invitationID string) string {
	return BareShortId(invitationID) + "-lapsed"
}

// invitationLapseAudit is the audit row of an accepted invitation that placed
// nobody at its role: the account is its target, as for every change of an
// account's people, and the inviter its actor, whose authority the place
// would have rested on (the membership's addedBy). detail says which
// invitation, who, what was placed instead ("viewer", or "" for nothing) and
// why.
func (s *accountAccessState) invitationLapseAudit(action, reason string, ownerRefusal error, inv map[string]any, invitationID, userID string, placed auth.AccountRole) map[string]any {
	inviter := BareShortId(stringFromAny(inv["inviterId"]))
	by := accountRowPayload(s.users[inviter])
	detail := map[string]any{
		"invitationId": invitationID, "userId": userID, "accountRole": stringFromAny(inv["accountRole"]),
		"placedAs": string(placed), "reason": reason,
	}
	if ownerRefusal != nil {
		detail["refusal"] = ownerRefusal.Error()
	}
	return map[string]any{
		"occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "category": "admin", "action": action,
		"actorUserId": conceptIdentityUser + ":" + inviter, "actorEmail": stringFromAny(by["primaryEmail"]), "actorRole": stringFromAny(by["role"]),
		"actorIdentityId": "", "targetType": "account", "targetId": BareShortId(s.account.ID),
		"targetEmail": strings.TrimSpace(stringFromAny(inv["inviteeEmail"])), "detail": detail,
		"sourceIP": "", "userAgent": "", "correlationId": "", "outcome": "success", "failureReason": "", "prevEventHash": "",
	}
}
