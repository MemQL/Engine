package memql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// let_in.go -- how somebody new comes in, where places decide.
//
// A member has at least one role, from the first moment on. So the person, their place, their
// roles, who brought them in and the invitation that they accepted are stored together, in one
// transaction under the lock of all authority, or nothing is. It is judged by the rows as they
// are then: whoever invited must still be allowed to, and of the roles that they chose, those
// count that there still are, as they are by now.
//
// Every way in comes here, but for whoever owns the organization from their first moment by a
// handover (ownership.go), who is stored with that, and whoever is added by hand
// (let_in_by_hand.go). let_in_ways_test.go lists them all.

// ErrInvitationNotRedeemable is the answer for an invitation that nobody can accept: used,
// withdrawn, over, or of another address.
var ErrInvitationNotRedeemable = errors.New("identity: invitation is not redeemable")

// ErrInvitationWithoutRole is the answer for an invitation that brings no role which there
// still is. Whoever invited chooses again. It is an ErrAccountInvitationLapsed.
var ErrInvitationWithoutRole = fmt.Errorf("%w: it brings no role that is still here", ErrAccountInvitationLapsed)

// ErrPersonSuspended is the answer to somebody new whose address somebody suspended has.
var ErrPersonSuspended = errors.New("identity: the account with this address is suspended, and an administrator can let its person in again")

// ErrPersonRemoved is the answer to somebody new whose address somebody has who was taken off
// the team and whose data is not erased yet.
var ErrPersonRemoved = errors.New("identity: the address is of somebody who was removed, and who can be brought back")

// ErrAddressInUse is the answer to somebody new whose address somebody has.
var ErrAddressInUse = errors.New("identity: there is an account with this address already, and an administrator can help its person sign in")

// ErrNobodyLetsThemIn is the answer for somebody new who has neither an invitation nor the
// whole instance to claim.
var ErrNobodyLetsThemIn = errors.New("identity: somebody new comes in by an invitation, which says their roles")

// Arrival is somebody new.
type Arrival struct {
	UserID, DisplayName, Email                              string
	FirstName, LastName, Phone, JobTitle, Gender, Birthdate string
	Internal, SharedMailbox                                 bool

	Invitation string // the one that they accept
	ByLink     bool   // its link lets them in, so nobody has shown the address to be theirs
	FirstOwner bool   // they claim an instance that nobody owns, and have no invitation
}

// row is the person as they are stored.
func (a Arrival) row(role auth.Role) map[string]any {
	person := map[string]any{
		"displayName": a.DisplayName, "firstName": a.FirstName, "lastName": a.LastName, "primaryEmail": a.Email,
		"phone": a.Phone, "primaryRole": a.JobTitle, "gender": a.Gender, "birthdate": a.Birthdate,
		"role": string(role), "preferences": map[string]any{}, "active": true, "internal": a.Internal,
		"sharedMailbox": a.SharedMailbox, "signInPolicy": "any", "letInBy": "", "legalAcceptance": []any{},
	}
	if a.ByLink {
		person["letInBy"] = BareShortId(a.Invitation)
	}
	return person
}

// LetIn stores somebody new, with all that they have from the first moment. A refusal is one of
// the errors above or an ErrAccountInvitationLapsed. After any other error nothing is stored
// either, and they can try again.
func (e *MemQLEngine) LetIn(caller context.Context, who Arrival) error {
	if !auth.PlacesDecide() {
		return ErrNoPermissionsHere
	}
	who.UserID = BareShortId(who.UserID)
	var by string
	written, err := e.writeUnderAuthority(caller, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		if refusal := team.refusedAddress(who.Email); refusal != nil {
			return nil, refusal, nil
		}
		if _, there := team.people[who.UserID]; there || who.UserID == "" {
			return nil, nil, errors.New("somebody new needs an id of their own")
		}
		if who.FirstOwner {
			written, refused, err = e.letTheFirstOwnerIn(ctx, tx, team, who)
			return written, refused, err
		}
		by, written, refused, err = e.letAMemberIn(ctx, tx, team, who)
		return written, refused, err
	})
	if err != nil {
		return err
	}
	e.announceAccountAccessWrites(caller, by, written)
	return nil
}

// refusedAddress is why nobody new gets this address, or nil.
func (t *wholeTeam) refusedAddress(address string) error {
	people := make([]memorynodes.MemoryNode, 0, len(t.rows))
	for _, rows := range t.rows {
		people = append(people, rows.user)
	}
	return addressTaken(people, address)
}

func addressTaken(people []memorynodes.MemoryNode, address string) error {
	var refusal error
	for _, row := range people {
		person := accountRowPayload(row)
		if !strings.EqualFold(strings.TrimSpace(stringFromAny(person["primaryEmail"])), strings.TrimSpace(address)) {
			continue
		}
		if person["active"] == true {
			return ErrAddressInUse
		}
		switch {
		case stringFromAny(person["suspendedAt"]) != "":
			refusal = ErrPersonSuspended
		case stringFromAny(person["removedAt"]) != "" && refusal == nil:
			refusal = ErrPersonRemoved
		}
	}
	return refusal
}

// putNewcomer is somebody new among the people whom a handover knows, whom it stores as the
// Owner. They sign in with the passkey that they accept it with.
func (s *accountAccessState) putNewcomer(who Arrival, userID, by string) error {
	if _, there := s.users[userID]; there || userID == "" || BareShortId(who.UserID) != userID || who.Invitation != "" || who.ByLink {
		return errOwnership
	}
	if err := addressTaken(slices.Collect(maps.Values(s.users)), who.Email); err != nil {
		return err
	}
	person := who.row(auth.Role(auth.ArrivalRole("")))
	person["signInPolicy"], person["broughtInBy"] = "passkey_only", BareShortId(by)
	stored, err := json.Marshal(person)
	s.users[userID] = memorynodes.MemoryNode{ID: conceptIdentityUser + ":" + userID, Concept: conceptIdentityUser, Payload: stored}
	return err
}

func (e *MemQLEngine) letTheFirstOwnerIn(ctx context.Context, tx bun.Tx, team *wholeTeam, who Arrival) (written []memorynodes.Node, refused, err error) {
	if who.Invitation != "" || who.ByLink {
		return nil, ErrNobodyLetsThemIn, nil
	}
	ctx, w := e.newAccountAccessWriter(ctx, tx, team.state(), "", accountAuthorityMutation{}, "letIn")
	w.newcomer = who.UserID
	err = w.appendRow(ctx, conceptIdentityUser, who.UserID, who.row(auth.RoleOwner)) // the store refuses a second one
	return w.written, nil, err
}

func (e *MemQLEngine) letAMemberIn(ctx context.Context, tx bun.Tx, team *wholeTeam, who Arrival) (by string, written []memorynodes.Node, refused, err error) {
	if who.Invitation == "" {
		return "", nil, ErrNobodyLetsThemIn, nil
	}
	row, found, err := authorityRow(ctx, tx, conceptIdentityInvitation, who.Invitation)
	if err != nil {
		return "", nil, nil, err
	}
	invitation := accountRowPayload(row)
	if !found || invitation["kind"] != "user" || invitation["active"] != true || invitation["status"] != "pending" || runsOut(invitation) ||
		!strings.EqualFold(strings.TrimSpace(stringFromAny(invitation["inviteeEmail"])), strings.TrimSpace(who.Email)) {
		return "", nil, ErrInvitationNotRedeemable, nil
	}
	s, err := loadAccountAccess(ctx, tx, primaryAccountBareId())
	if err != nil {
		return "", nil, nil, err
	}
	s.invitations = map[string]memorynodes.MemoryNode{}
	brings, refusal := team.acceptable(s, invitation)
	if refusal != nil { // or a role that this node does not know, for which they try again
		return "", nil, refusal, nil
	}
	by = BareShortId(stringFromAny(invitation["inviterId"]))
	ctx, w := e.newAccountAccessWriter(ctx, tx, s, by, accountAuthorityMutation{}, "letIn")

	w.newcomer = who.UserID
	person := who.row(auth.Role(auth.ArrivalRole("")))
	person["place"], person["broughtInBy"] = string(auth.PlaceMember), by
	if err := w.appendRow(ctx, conceptIdentityUser, who.UserID, person); err != nil {
		return by, nil, nil, err
	}
	invitation["status"], invitation["inviteeId"] = "accepted", conceptIdentityUser+":"+who.UserID
	invitation["respondedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
	if err := w.appendRow(ctx, conceptIdentityInvitation, who.Invitation, invitation); err != nil {
		return by, nil, nil, err
	}
	if err := w.writeMember(ctx, "acct-"+primaryAccountBareId(), who.UserID, auth.AccountViewer, false, nil, membershipOriginInvitation); err != nil {
		return by, nil, nil, err
	}
	account := accountRowPayload(s.account)
	account["accessRevision"] = id.NewShortId()
	if err := w.appendRow(ctx, conceptAccount, primaryAccountBareId(), account); err != nil {
		return by, nil, nil, err
	}
	if err := w.letHave(ctx, team.person(by).Place, who.UserID, brings); err != nil {
		return by, nil, nil, err
	}
	return by, w.written, nil, e.rememberInvitedAccount(ctx, tx, who.UserID, primaryAccountBareId())
}

// acceptable is the roles that an open invitation brings now, or why nobody can accept it.
func (t *wholeTeam) acceptable(s *accountAccessState, invitation map[string]any) ([]TeamRole, error) {
	if !InvitesToTheOrganization(stringFromAny(invitation["accountId"]), accessStrings(invitation["groupIds"])) || !invitesAMember(invitation) ||
		!s.mayInvite(BareShortId(stringFromAny(invitation["inviterId"])), auth.AccountRole(stringFromAny(invitation["accountRole"]))) {
		return nil, ErrAccountInvitationLapsed
	}
	brings, err := t.broughtBy(invitation)
	if err == nil && len(brings) == 0 {
		err = ErrInvitationWithoutRole
	}
	return brings, err
}
