package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
	"github.com/uptrace/bun"
)

// The user with the cluster owner role operates the instance. The primary
// account's ownerUserId controls its business. A blank assignment is meaningful.
//
// THE INSTANCE OWNER STANDS OVER THE ORGANIZATION. Where it has an owner of its own,
// whoever owns the instance counts there as its owner too, whatever place they were
// given in it, if any. standsOverOrganization says who does, for whatever a caller may
// do there. Their place stays what the organization gave them (accountAccessState.role):
// it is what the list of its people shows. It ends when they hand the instance on.
//
// WHERE PLACES DECIDE THERE IS ONE OWNER, whom the cluster role alone names (one_place.go). They
// hand on all there is at once, whatever the primary account's row says of two roles, and that
// row then names the new Owner too.
func (s *accountAccessState) split() bool {
	return !auth.PlacesDecide() && s.rolesAreApart()
}

// standsOverOrganization reports whether somebody counts as the owner of an organization that
// has one of its own: whom the primary account names, or whoever owns the instance. account and
// user are the two rows as they are stored. Whether the person is active is the caller's to ask.
func standsOverOrganization(account, user map[string]any, userID string) bool {
	return separateOwnership(account) &&
		(sameRowAuthzOwner(stringFromAny(account["ownerUserId"]), userID) || auth.StoredRoleInAnyState(user) == auth.RoleOwner)
}

// rolesOfTheCluster is whether the roles that the account's people have are those they
// have on the cluster: on the primary account while its ownership is not separate.
func (s *accountAccessState) rolesOfTheCluster() bool {
	return BareShortId(s.account.ID) == "self" && !s.split()
}

func (s *accountAccessState) instanceOwner() string {
	var who string
	for uid := range s.users {
		if s.clusterOwner(uid) {
			if who != "" {
				return ""
			}
			who = uid
		}
	}
	return who
}

// Automatic placement of technical staff in acct-self is never a
// business grant. Only governed membership actions set clientApprovedBy.
func approvedPrimaryRole(p map[string]any, user string) auth.AccountRole {
	approver := BareShortId(stringFromAny(p["clientApprovedBy"]))
	if p["status"] != "active" || approver == "" || approver == BareShortId(user) {
		return ""
	}
	return membershipAccountRole(p)
}

// writtenPrimaryRole is the place in the organization that somebody's own membership of it gives
// them, whoever wrote it: the one it names, and where it names none the one that their role on the
// instance stands for. Whoever is in it by nothing but a role has none (cameWithARole).
//
// It is for people who are no operators of the instance. What counts for an operator is what was
// approved (approvedPrimaryRole), and their role stands for no place there. So of somebody who became
// one, and whose session is still what it was, no more is left than a Viewer's place, if none is named.
func writtenPrimaryRole(account, membership map[string]any, user string, role auth.Role) auth.AccountRole {
	if membership["status"] != "active" || cameWithARole(account, membership, user) {
		return ""
	}
	if named := auth.AccountRole(stringFromAny(membership["organizationRole"])); auth.ValidAccountRole(named) && named != auth.AccountOwner {
		return named
	}
	if auth.IsClusterOperator(role) {
		return auth.AccountViewer
	}
	return accountRoleForClusterRole(string(role))
}

// cameWithARole reports whether somebody is in the organization by nothing but a
// role on the instance, going by the primary account's row and their own active
// membership of it: one the instance wrote by itself, which names nobody else as
// who added them, or one that names an operator's place there, Admin or Developer,
// and that nobody approved. With separate ownership that is no place: neither while
// they have the role (approvedPrimaryRole) nor when they have it no more. The
// organization's owner is in it by owning it.
func cameWithARole(account, membership map[string]any, user string) bool {
	if !boolFromAny(account["separateOwnership"]) || sameRowAuthzOwner(stringFromAny(account["ownerUserId"]), user) ||
		membership["status"] != "active" || approvedPrimaryRole(membership, user) != "" {
		return false
	}
	addedBy := BareShortId(stringFromAny(membership["addedBy"]))
	return membership["origin"] == "added" && (addedBy == "" || addedBy == BareShortId(user)) ||
		auth.AccountRoleRank(membershipAccountRole(membership)) >= auth.AccountRoleRank(auth.AccountAdmin)
}

// IsSeparateOrganizationOwner reports whether a person owns the organization while the
// two owner roles are separate. Their role on the instance can be any, and
// MayManageClientPerson speaks of client accounts alone, so whoever is about to act on
// somebody's account asks this as well.
func (e *MemQLEngine) IsSeparateOrganizationOwner(ctx context.Context, userID string) (bool, error) {
	owner, err := e.SeparateOrganizationOwner(ctx)
	return err == nil && sameRowAuthzOwner(owner, userID), err
}

// SeparateOrganizationOwner is the bare id of whoever owns the organization while the two
// owner roles are separate, and "" while one person has both, or nobody owns it yet.
//
// It says what the primary account's row says as it stands, whoever asks, and of
// somebody who is suspended too. A read that failed is an error, as is a row that cannot
// be read and no database to ask: none of them says that there is no such owner.
func (e *MemQLEngine) SeparateOrganizationOwner(ctx context.Context) (string, error) {
	db := e.authorityReader(ctx)
	if db == nil {
		return "", errors.New("the primary account is not available")
	}
	row, found, err := authorityRow(ctx, db, conceptAccount, primaryAccountBareId())
	if err != nil || !found {
		return "", err
	}
	account := accountRowPayload(row)
	if account == nil {
		return "", errors.New("the primary account's row cannot be read")
	}
	if !separateOwnership(account) {
		return "", nil
	}
	return BareShortId(strings.TrimSpace(stringFromAny(account["ownerUserId"]))), nil
}

// MayManageOrganizationPerson reports whether the caller may decide about a person as
// somebody who looks after the organization's people: give them a right by name, or deny
// them one.
//
// While one person has both owner roles it is true for everybody, and the rules that bind
// the caller already decide. While they are separate:
//
//   - whoever owns the instance, by the role on the call, decides about anybody, and about
//     the organization's owner nobody else does;
//   - somebody with no place in the organization is not one of its people: true;
//   - about one of its people whoever the boundary judges needs a place there of Admin or
//     above, and strictly above theirs, as in a client account (MayManageClientPerson). To
//     anybody else it is true, as above.
//
// Of the caller it is the place that counts on the call (callerAccountRoles), of the person
// the one that is written down for them (primaryAccess), also while they are suspended.
//
// A FAILED READ ANSWERS FALSE WITH THE ERROR, as MayManageClientPerson does, and so does a
// blank id without one.
func (e *MemQLEngine) MayManageOrganizationPerson(ctx context.Context, userID string) (bool, error) {
	ac, _ := auth.AccessFromContext(ctx)
	if ac.IsClusterOwner() {
		return true, nil
	}
	userID = BareShortId(strings.TrimSpace(userID))
	if userID == "" {
		return false, nil
	}
	if owns, err := e.IsSeparateOrganizationOwner(ctx, userID); err != nil || owns {
		return false, err
	}
	asking, failures := auth.ContextHearingReadFailures(ctx)
	judged := e.humanContentOperator(asking)
	if err := failures.Err(); err != nil || !judged {
		return err == nil, err
	}
	var theirs primaryAccess
	if _, err := e.readAccountRoles(ctx, userID, &theirs, true); err != nil || theirs.written == "" {
		return err == nil, err
	}
	_, mine, err := e.callerAccountRoles(ctx)
	own := auth.AccountRoleRank(mine.role)
	return err == nil && own >= auth.AccountRoleRank(auth.AccountAdmin) && own > auth.AccountRoleRank(theirs.written), err
}

// organizationRecordRefusal refuses a change of the organization's own record, which has its
// name, its addresses and its contact, to whoever helps run the instance and does not manage
// the organization (MayManageClientAccount). Whoever owns the instance is not asked.
func (e *MemQLEngine) organizationRecordRefusal(ctx context.Context, concept, id string) error {
	if concept != conceptAccountsAccount || BareShortId(id) != primaryAccountBareId() {
		return nil
	}
	asking, failures := auth.ContextHearingReadFailures(ctx)
	if e.MayManageClientAccount(asking, id) {
		return nil
	}
	if unread := failures.Err(); unread != nil {
		auth.NoteReadFailure(ctx, unread)
		return unreadRefusal(ctx, "organization_unavailable", "who manages this organization", unread)
	}
	return ErrOrganizationRowForbidden
}

// placeOwner makes the organization's owner a member of it, if they are none.
func (w *accountAccessWriter) placeOwner(ctx context.Context, user string) error {
	if _, exists := w.s.member(user); exists {
		return nil
	}
	return w.writeMember(ctx, "acct-self", user, auth.AccountMember, false, nil, membershipOriginTransfer)
}

// takeOver has the new Owner own what else there is, and leaves the one before them a member with
// no role and nothing ticked, until settlesTheOthers says what becomes of them. named is whom the primary account named until now, the same person or another one.
// The owner of a client's account decides nothing where places decide. Where roles decide again
// it does, and by then nobody from before may own one. detail gets the accounts that went over.
func (w *accountAccessWriter) takeOver(ctx context.Context, owner, former, named string, detail map[string]any) error {
	accounts, err := authorityRows(ctx, w.tx, conceptAccount)
	if err != nil {
		return err
	}
	var theirs []memorynodes.MemoryNode
	var moved []string
	for _, row := range accounts {
		holder := BareShortId(stringFromAny(accountRowPayload(row)["ownerUserId"]))
		if BareShortId(row.ID) != "self" && holder != "" && holder != owner && (holder == former || holder == named) {
			theirs, moved = append(theirs, row), append(moved, BareShortId(row.ID))
		}
	}
	if len(moved) > 0 {
		detail["accounts"] = moved
	}
	if _, err := w.changeRows(ctx, conceptAccount, theirs, func(p map[string]any) {
		p["ownerUserId"], p["accessRevision"] = conceptIdentityUser+":"+owner, id.NewShortId()
	}); err != nil {
		return err
	}
	was, rows, err := w.e.personsTicks(contextWithAuthorityTx(ctx, w.tx), former)
	if err != nil {
		return err
	}
	return w.endRolesAndTicks(ctx, was, rows, auth.PlaceOwner)
}

// endRolesAndTicks ends every role of somebody and all that is ticked for them, the money too.
// by is the place of whoever does it.
func (w *accountAccessWriter) endRolesAndTicks(ctx context.Context, was TickedPerson, rows personsRows, by auth.Place) error {
	if err := w.end(ctx, conceptPersonsRole, rows.roles, w.actor); err != nil {
		return err
	}
	if err := w.recordRolesOf(ctx, by, RoleEffect{ID: was.ID}, nil, was.Roles); err != nil || len(was.Ticks) == 0 {
		return err
	}
	if err := w.end(ctx, conceptRbacTick, rows.ticks, w.actor); err != nil {
		return err
	}
	return w.record(ctx, personPermissionsChanged, "user", was.ID, map[string]any{
		"userId": was.ID, "given": []string{}, "taken": was.Ticks, "actorPlace": string(by),
	})
}

const reminderInterval = 30 * 24 * time.Hour

var errOwnership = errors.New("ownership unavailable or no longer authorized")

// OwnershipRefused says whether an error of Ownership is its answer to whoever asks: it is not
// theirs to do, or the invitation is over. Any other says that it could not be done. Nothing
// is stored then, and they can ask again, unless it is ErrOwnershipUncertain.
func OwnershipRefused(err error) bool {
	var refusal *BuiltinRefusal
	var no *RoleRefusal
	return errors.Is(err, errOwnership) || errors.As(err, &no) || errors.Is(err, ErrCapabilityNotHeld) || errors.As(err, &refusal) && refusal.Status != errMarkUnread.Status
}

// ErrOwnershipUncertain is a change whose commit gave an error, while nobody could read
// whether it is stored all the same.
var ErrOwnershipUncertain = errors.New("whether the change of an owner role is stored could not be read")

// CodeOwnershipPageRequired is what an account's transfer of the primary account is
// refused with. A client keys its own words on it.
const CodeOwnershipPageRequired = "ownership_page_required"

// errOwnershipPage is that refusal, the same for everybody who asks. The instance and the
// primary account change hands in ownership, below, for the ownership page: first whoever
// gives one of them shows their passkey, and then whoever gets it.
var errOwnershipPage = &BuiltinRefusal{
	Status: 9, // FailedPrecondition
	Code:   CodeOwnershipPageRequired,
	Sentence: "the primary account is handed on at the ownership page, with the passkey of whoever gives it and of whoever gets it. " +
		"Where that page is not open yet, the installer opens it first (component/identity/FIRST_OWNER.md)",
}

// ErrAddressNotShown is what a handover is refused with while the link of an invitation is all
// that let its recipient in (address_shown.go): whoever had that link may be who answers. The
// owner reads it before anything is sent, and the recipient before they accept. A client keys
// its own words on the code.
var ErrAddressNotShown = &BuiltinRefusal{
	Status: 9, // FailedPrecondition
	Code:   "address_not_shown",
	Sentence: "whoever gets an owner role has shown that their address is theirs. This person came in by the link of an invitation " +
		"and signs in once by email or through the directory first",
}

type ownershipPreference struct {
	Next     time.Time
	Disabled bool
}

func (p *ownershipPreference) show(now time.Time) bool {
	if p.Disabled || now.Before(p.Next) {
		return false
	}
	p.Next = now.Add(reminderInterval)
	return true
}

type ownerInvitation struct {
	Scope, Issuer, Email, Subject, Digest string
	Passkey                               string `json:",omitempty"` // that its issuer touched for it
	Whole                                 bool   `json:"-"`          // it gives everything: the one Owner sent it
	Expires                               time.Time
	Team                                  []string `json:",omitempty"` // whom the one Owner ticked as their own
}

// scopeOfEverything is what the store says of an invitation to everything. A version that knows the
// two roles alone finds no role of that name, and refuses it. Everywhere else its scope is "instance".
const scopeOfEverything = "everything"

func (i ownerInvitation) MarshalJSON() ([]byte, error) {
	if i.Whole {
		i.Scope = scopeOfEverything
	}
	type stored ownerInvitation
	return json.Marshal(stored(i))
}

func (i *ownerInvitation) UnmarshalJSON(raw []byte) error {
	type stored ownerInvitation
	err := json.Unmarshal(raw, (*stored)(i))
	if i.Whole = i.Scope == scopeOfEverything; i.Whole {
		i.Scope = "instance"
	}
	return err
}

type ownerSettings struct {
	Revision   string `json:",omitempty"`
	Client     string
	Preference ownershipPreference
	Deferred   bool
	Pending    ownerInvitation
	LastSent   time.Time
}

// OwnershipRequest is internal to Identity. Actor is the verified person,
// Digest is a digest of the single-use invitation, never the bearer value.
type OwnershipRequest struct {
	Session, Expected, Intent                    string
	Actor, Action, Scope, Email, Subject, Digest string
	Passkey                                      string   // that the actor touched to invite or to accept
	Newcomer                                     *Arrival // the actor, where the acceptance is their way in

	// Where places decide (handing_on.go).
	Team   []string        // whom the Owner who invites ticks as their own team
	Answer *HandOverAnswer // what whoever accepts says becomes of the others
}

type OwnershipView struct {
	Revision         string    `json:"revision,omitempty"`
	Instance         bool      `json:"instance,omitempty"`
	Organization     bool      `json:"organization,omitempty"`
	InstanceName     string    `json:"instanceName,omitempty"`
	OrganizationName string    `json:"organizationName,omitempty"`
	Choose           bool      `json:"choose,omitempty"`
	Deferred         bool      `json:"deferred,omitempty"`
	Managed          bool      `json:"managed,omitempty"`
	Reminder         bool      `json:"reminder,omitempty"`
	Disabled         bool      `json:"disabled,omitempty"`
	Next             time.Time `json:"next"`
	Pending          string    `json:"pending,omitempty"`
	Recipient        string    `json:"recipient,omitempty"`
	// Available to Identity only after proof. Never sent to a browser.
	Subject string `json:"-"`
	Started bool   `json:"-"` // the ownership page of this instance is open
}

// noOneOwner is why nothing is handed on while not exactly one person has the role owner. That
// there are several is told to each of them, and to whoever holds the letter of an open invitation.
func (s *accountAccessState) noOneOwner(ctx context.Context, tx bun.Tx, r OwnershipRequest) error {
	several := roleRefused("owners_several", "More than one person here has the role of the Owner, so nobody can hand the instance on. Ask whoever runs the server: they name the one Owner, with os-deploy or the program for owners.")
	owners := 0
	for uid := range s.users {
		if s.clusterOwner(uid) {
			owners++
		}
	}
	if owners < 2 {
		return errOwnership
	}
	if s.clusterOwner(r.Actor) {
		return several
	}
	if r.Digest == "" {
		return errOwnership
	}
	var stored []byte
	var state ownerSettings
	err := tx.QueryRowContext(ctx, "SELECT state FROM identity_ownership WHERE account_id=?", s.ownershipRow()).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return errOwnership
	} else if err == nil {
		err = json.Unmarshal(stored, &state)
	}
	if err != nil {
		return err
	}
	if sent := state.Pending; sent.Scope != "" && sent.Digest == r.Digest && time.Now().Before(sent.Expires) {
		return several
	}
	return errOwnership
}

// ownershipRow is the id of the row that keeps the settings of the ownership page. While the
// two owner roles are apart it is "self". The page of the one Owner has a row of its own, so
// that the roles can still be separated where they decide.
func (s *accountAccessState) ownershipRow() string {
	if s.rolesAreApart() || !auth.PlacesDecide() {
		return "self"
	}
	return "instance"
}

// cancelOwnerInvitation cancels the open invitation to an owner role, or to be the Manager, that
// somebody sent with a passkey, and answers to which of them it was, "" for none. Without a passkey it is
// whichever they sent, and one that names no passkey ends with any of theirs. The caller holds
// the lock of all authority.
func (w *accountAccessWriter) cancelOwnerInvitation(ctx context.Context, person, passkey string) (scope string, err error) {
	return w.cancelOwnerInvitations(ctx, func(sent ownerInvitation) bool {
		return sent.Issuer == person && (passkey == "" || sent.Passkey == "" || sent.Passkey == passkey)
	})
}

// cancelOwnerInvitations is cancelOwnerInvitation for the open ones that it says yes to.
func (w *accountAccessWriter) cancelOwnerInvitations(ctx context.Context, which func(sent ownerInvitation) bool) (scope string, err error) {
	for _, row := range []string{"self", "instance", managerOfferRow} {
		canceled, err := w.cancelOwnerInvitationIn(ctx, row, which)
		if err != nil {
			return "", err
		}
		if canceled != "" {
			scope = canceled
		}
	}
	return scope, nil
}

func (w *accountAccessWriter) cancelOwnerInvitationIn(ctx context.Context, row string, which func(sent ownerInvitation) bool) (scope string, err error) {
	var stored []byte
	var state ownerSettings
	err = w.tx.QueryRowContext(ctx, "SELECT state FROM identity_ownership WHERE account_id=? FOR UPDATE", row).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err == nil {
		err = json.Unmarshal(stored, &state)
	}
	sent := state.Pending
	if err != nil || sent.Scope == "" || !time.Now().Before(sent.Expires) || !which(sent) {
		return "", err
	}
	state.Pending, state.Revision = ownerInvitation{}, id.NewShortId()
	if stored, err = json.Marshal(state); err == nil {
		_, err = w.tx.ExecContext(ctx, "UPDATE identity_ownership SET state=?::jsonb WHERE account_id=?", string(stored), row)
	}
	return sent.Scope, err
}

// StartOwnership runs inside first-owner setup before login is enabled.
// It never runs as a side effect of reading or upgrading a claimed instance.
func (e *MemQLEngine) StartOwnership(ctx context.Context, actor, client string) error {
	_, err := e.ownership(ctx, OwnershipRequest{Actor: actor, Action: "start", Email: client}, true, nil)
	return err
}
func (e *MemQLEngine) Ownership(ctx context.Context, r OwnershipRequest) (OwnershipView, error) {
	return e.ownership(ctx, r, false, nil)
}

func (e *MemQLEngine) ownership(ctx context.Context, r OwnershipRequest, start bool, offers *[]OwnershipOffer) (OwnershipView, error) {
	var out OwnershipView
	var written []memorynodes.Node
	var revision, replaced, row string // what this stores, once only the commit is left, what was there, and in which row
	r.Actor = BareShortId(r.Actor)
	r.Email = strings.ToLower(strings.TrimSpace(r.Email))
	db := e.database()
	if db == nil {
		return out, errNoAccountDatabase
	}
	var seen HandOver // before the lock: whose rows are held (accountAuthorityLock)
	if r.Action == "accept" && auth.PlacesDecide() {
		var err error
		if seen, err = e.CheckHandOver(ctx, r.Digest, nil); err != nil && !OwnershipRefused(err) {
			return out, err
		}
	}
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if err := lockPeople(ctx, tx, seen.people()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		ctx = contextWithAuthorityTx(ctx, tx)
		s, err := loadAccountAccess(ctx, tx, "self")
		if err != nil {
			return err
		}
		if r.Session != "" {
			session, found, err := readSessionAccount(ctx, tx, r.Session)
			if err != nil {
				return err
			}
			if found && (BareShortId(session.UserID) != r.Actor || session.AccountID != "self") {
				return ErrCapabilityNotHeld
			}
		}
		tech, named := s.instanceOwner(), s.namedOwner()
		places, apart, business := auth.PlacesDecide(), s.rolesAreApart(), named
		if places {
			business = tech // whoever the account still names has nothing by that
		}
		if offers != nil && (!places && !apart || tech == "" || tech != r.Actor && business != r.Actor) {
			return nil
		}
		if tech == "" {
			return s.noOneOwner(ctx, tx, r)
		}
		var state ownerSettings
		var before []byte
		row = s.ownershipRow()
		if apart || places {
			err := tx.QueryRowContext(ctx, "SELECT state FROM identity_ownership WHERE account_id=? FOR UPDATE", row).Scan(&before)
			if err == nil {
				err = json.Unmarshal(before, &state)
			} else if errors.Is(err, sql.ErrNoRows) && !apart {
				err = nil // an instance hands on without such a row too, once somebody asks for it
				if offers != nil {
					return nil // but the page may be closed, so it is nobody's task
				}
			}
			if err != nil {
				return err
			}
			if start && places {
				if tech != r.Actor {
					return errOwnership
				}
			} else if start {
				if tech != r.Actor || state.Client != r.Email {
					return errOwnership
				}
				return nil
			}
		} else if !start || tech != r.Actor || business != tech {
			return errOwnership
		}
		now := time.Now().UTC()
		p := &state.Preference
		pending := &state.Pending
		if !now.Before(pending.Expires) || pending.Whole != places {
			*pending = ownerInvitation{}
		}
		open := pending.Scope != ""
		ownInstance, ownOrg := tech == r.Actor, business != "" && business == r.Actor
		dual := ownInstance && ownOrg
		mayInvite := func(scope, who string) bool {
			switch scope {
			case "instance":
				return business != "" && who == tech
			case "organization":
				return !places && (who == business && business != "" || business == "" && who == tech)
			}
			return false
		}
		proof := func() bool {
			return open && r.Digest != "" && r.Digest == pending.Digest && mayInvite(pending.Scope, pending.Issuer) &&
				activeAuthorityUser(accountRowPayload(s.users[pending.Issuer]))
		}
		if r.Action == "inspect" {
			if !proof() {
				return errOwnership
			}
			out.Pending, out.Recipient, out.Subject = pending.Scope, pending.Email, pending.Subject
			return nil
		}
		if r.Newcomer != nil {
			if !places || r.Action != "accept" || !proof() || pending.Subject != r.Actor {
				return errOwnership
			}
			if err := s.putNewcomer(*r.Newcomer, r.Actor, pending.Issuer); err != nil {
				return err
			}
		}
		person := accountRowPayload(s.users[r.Actor])
		if !activeAuthorityUser(person) || (!ownInstance && !ownOrg && r.Action != "accept") {
			return errOwnership
		}
		// The passkey may have been removed since it was touched, and then it hands nothing on.
		// Whoever removes one holds this lock too, and ends what was sent with it.
		if r.Passkey != "" {
			touched, _, err := authorityRow(ctx, tx, conceptIdentityIdentity, r.Passkey)
			if err != nil {
				return err
			}
			if row := accountRowPayload(touched); !boolFromAny(row["active"]) || BareShortId(stringFromAny(row["userId"])) != r.Actor {
				return errOwnership
			}
		}
		var own []string
		if len(r.Team) > 0 {
			if !places || !ownInstance {
				return errOwnership
			}
			team, err := e.readTeam(ctx)
			if err != nil {
				return err
			}
			var no *RoleRefusal
			if own, no = team.ownTeam(r.Team, r.Email); no != nil {
				return no
			}
		}
		canChoose := ownInstance && business == ""
		canClaim := canChoose && state.Client == "" && !open
		canRemind := dual && !open && !places
		canSend := func(scope string) bool {
			return !open && mayInvite(scope, r.Actor) && !now.Before(state.LastSent.Add(time.Minute))
		}
		// The version is minted on change, never on inspection. Older rows
		// already have the primary assignment's opaque access revision.
		rev := state.Revision
		if rev == "" {
			rev = stringFromAny(accountRowPayload(s.account)["accessRevision"])
		}
		choices := func() []OwnershipOffer {
			var available []OwnershipOffer
			if open {
				if pending.Issuer == r.Actor {
					available = append(available, OwnershipOffer{Action: "cancel", Scope: pending.Scope})
				}
				return available
			}
			if canClaim {
				available = append(available, OwnershipOffer{Action: "claim"})
			}
			if canChoose && !state.Deferred {
				available = append(available, OwnershipOffer{Action: "defer"})
			}
			for _, scope := range []string{"organization", "instance"} {
				if !canSend(scope) {
					continue
				}
				offer := OwnershipOffer{Action: "transfer", Scope: scope}
				if canChoose {
					offer.Action = "assign"
					offer.Bound = state.Client != ""
				}
				available = append(available, offer)
			}
			if canRemind {
				if p.Disabled {
					available = append(available, OwnershipOffer{Action: "enable"})
				} else {
					available = append(available, OwnershipOffer{Action: "snooze"}, OwnershipOffer{Action: "disable"})
				}
			}
			return available
		}
		if offers != nil {
			out.Revision = rev
			*offers = choices()
			return nil
		}
		// A generated command must still denote precisely the offered
		// transition. An assignment cannot silently become a transfer.
		if r.Expected != "" || r.Intent != "" {
			if r.Expected == "" || r.Expected != rev || r.Session == "" {
				return errOwnership
			}
			allowed := r.Action == "home" && r.Intent == "present" && canRemind && !p.Disabled && !now.Before(p.Next)
			for _, offer := range choices() {
				if offer.Action != r.Intent {
					continue
				}
				if offer.Action == "assign" || offer.Action == "transfer" {
					allowed = (r.Action == "invite" || r.Action == "settings") && r.Scope == offer.Scope
				} else {
					allowed = r.Action == r.Intent
				}
				if allowed {
					break
				}
			}
			if !allowed {
				return errOwnership
			}
		}
		previousTech, previousBusiness := tech, business
		var plan *handOverPlan
		switch r.Action {
		case "start":
			if !start || !places && r.Email != "" && strings.EqualFold(r.Email, stringFromAny(person["primaryEmail"])) {
				return errOwnership
			}
			state.Client = r.Email
			if !places {
				business = ""
			}
		case "home":
			if canRemind {
				out.Reminder = p.show(now)
			}
		case "read", "settings":
		case "defer":
			if !canChoose {
				return errOwnership
			}
			state.Deferred = true
		case "claim":
			if !canClaim {
				return errOwnership
			}
			business = tech
		case "snooze", "disable", "enable":
			if !canRemind {
				return errOwnership
			}
			if r.Action == "snooze" && p.Disabled {
				return errOwnership
			}
			p.Disabled = r.Action == "disable"
			p.Next = now.Add(reminderInterval)
			out.Reminder = r.Action == "enable"
		case "invite":
			if !canSend(r.Scope) || r.Email == "" || r.Digest == "" ||
				strings.EqualFold(r.Email, stringFromAny(person["primaryEmail"])) ||
				business == "" && state.Client != "" && r.Email != state.Client {
				return errOwnership
			}
			if addressNotShown(accountRowPayload(s.users[BareShortId(r.Subject)])) {
				return ErrAddressNotShown
			}
			*pending = ownerInvitation{Scope: r.Scope, Issuer: r.Actor, Email: r.Email, Subject: r.Subject, Digest: r.Digest, Passkey: BareShortId(r.Passkey), Whole: places, Expires: now.Add(24 * time.Hour), Team: own}
			state.LastSent = now
		case "cancel", "deliveryFailure":
			if !open || pending.Issuer != r.Actor || r.Action == "deliveryFailure" && !proof() {
				return errOwnership
			}
			*pending = ownerInvitation{}
		case "accept":
			state.LastSent = time.Time{}
			if !proof() || r.Actor == pending.Issuer || pending.Subject != "" && r.Actor != pending.Subject ||
				!strings.EqualFold(pending.Email, stringFromAny(person["primaryEmail"])) || auth.RoleAccountScope(auth.StoredRole(person)) != "" {
				return errOwnership
			}
			if places && s.storedRole(r.Actor) == "" {
				return errOwnership // they have no place here at the moment
			}
			if addressNotShown(person) {
				return ErrAddressNotShown
			}
			if places {
				team, err := e.readTeam(ctx)
				if err != nil {
					return err
				}
				is := team.handsOver(state)
				is.goesOn(seen.GoesOn)
				if is.Revision != seen.Revision {
					return refusedToLookAgain()
				}
				var no *RoleRefusal
				if plan, no = team.judgeHandOver(is, r.Answer); no != nil {
					return no
				}
				tech, business, state.Client = r.Actor, r.Actor, ""
			} else if pending.Scope == "instance" {
				tech = r.Actor
			} else {
				business = r.Actor
			}
			*pending = ownerInvitation{}
		default:
			return errOwnership
		}
		if previousTech != tech || previousBusiness != business {
			change := ownersChange{action: r.Action, former: previousTech, instance: tech, organization: business, named: named, now: now, arrives: r.Newcomer != nil, plan: plan}
			if written, err = e.changeOwners(ctx, tx, s, r.Actor, change); err != nil {
				return err
			}
			*p = ownershipPreference{}
			state.Deferred = false
			if business == tech && r.Action == "claim" {
				out.Reminder = p.show(now)
			}
		}
		out.Instance, out.Organization = tech == r.Actor, business == r.Actor
		out.InstanceName = stringFromAny(accountRowPayload(s.users[tech])["displayName"])
		out.OrganizationName = stringFromAny(accountRowPayload(s.users[business])["displayName"])
		proposed := state.Client // whom the setting names
		if places && strings.EqualFold(proposed, stringFromAny(accountRowPayload(s.users[tech])["primaryEmail"])) {
			proposed = ""
		}
		out.Choose, out.Managed, out.Deferred, out.Started = business == "", proposed != "", state.Deferred, before != nil || start
		if pending.Issuer == r.Actor {
			out.Pending, out.Recipient = pending.Scope, pending.Email
		}
		if proposed != "" && (business == "" || places && out.Pending == "") {
			out.Recipient = proposed
		}
		if tech == business {
			out.Disabled, out.Next = p.Disabled, p.Next
		}
		if r.Action == "settings" {
			// A read may advertise a due reminder, never advance the clock.
			out.Reminder = canRemind && !p.Disabled && !now.Before(p.Next)
			out.Revision = rev
			return nil
		}
		var old ownerSettings
		if before != nil {
			if err := json.Unmarshal(before, &old); err != nil {
				return err
			}
		}
		if !start && previousTech == tech && previousBusiness == business && reflect.DeepEqual(old, state) {
			return nil
		}
		stored := state.Revision
		state.Revision = id.NewShortId()
		raw, err := json.Marshal(state)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO identity_ownership(account_id,state) VALUES (?,?::jsonb) ON CONFLICT (account_id) DO UPDATE SET state=excluded.state", row, string(raw))
		if err == nil {
			revision, replaced = state.Revision, stored
		}
		return err
	})
	if err != nil && revision != "" {
		stored, unread := ownershipIsStored(ctx, db, row, revision, replaced)
		if unread != nil {
			return OwnershipView{}, fmt.Errorf("%w: %w: %w", ErrOwnershipUncertain, err, unread)
		}
		if stored {
			e.Logger.Warn("ownership: a change is stored, and the answer of its commit was lost", "error", err.Error())
			err = nil
		}
	}
	if err != nil {
		return OwnershipView{}, err
	}
	if len(written) > 0 {
		e.announceAccountAccessWrites(ctx, r.Actor, written)
	}
	return out, nil
}

// ownersChange is a change of who owns the instance, its organization or both: what brought it
// about, who owned the instance and whom the primary account named, and who has both now.
type ownersChange struct {
	action                                string
	former, named, instance, organization string
	now                                   time.Time
	arrives                               bool          // it is the actor's way in, who is in s.users alone until now
	plan                                  *handOverPlan // what becomes of the others, or nil
}

// changeOwners writes such a change, whoever decided it: the two people's rows, the primary
// account, what else goes over to the new Owner, and what ends with the former one. actor is who
// does it. The caller holds the lock of all authority and has asked whether they may.
func (e *MemQLEngine) changeOwners(ctx context.Context, tx bun.Tx, s *accountAccessState, actor string, c ownersChange) ([]memorynodes.Node, error) {
	places, person := auth.PlacesDecide(), accountRowPayload(s.users[actor])
	ctx = contextWithAuthorityTx(ctx, tx)
	var before TickedPerson // the new Owner, who has no use for a role and may be a member again one day
	var rows personsRows
	if places && c.former != c.instance && !c.arrives {
		var err error
		if before, rows, err = e.personsTicks(ctx, c.instance); err != nil {
			return nil, err
		}
	}
	ctx, w := e.newAccountAccessWriter(ctx, tx, s, actor, accountAuthorityMutation{primaryOwner: c.instance, ownership: true}, "ownership")
	if c.arrives {
		w.newcomer = actor
	}
	if c.former != c.instance {
		for _, x := range []struct{ uid, role string }{{c.former, "viewer"}, {c.instance, "owner"}} {
			u := accountRowPayload(s.users[x.uid])
			u["role"] = x.role
			delete(u, "place") // the owner has none, and whoever was the owner is a member
			if places {
				u["leavesAt"] = ""
			}
			if err := w.appendRow(ctx, conceptIdentityUser, x.uid, u); err != nil {
				return nil, err
			}
		}
	}
	if c.former != c.instance && c.former != c.organization {
		// Where places decide, whoever was the Owner stays on the team as a member.
		role, origin := auth.AccountRole(""), membershipOriginTransfer
		if places {
			role, origin = auth.AccountMember, "added"
		}
		if err := w.writeMember(ctx, "acct-self", c.former, role, !places, nil, origin); err != nil {
			return nil, err
		}
	}
	if c.organization != "" {
		if err := w.placeOwner(ctx, c.organization); err != nil {
			return nil, err
		}
	}
	account := accountRowPayload(s.account)
	if !places {
		account["separateOwnership"] = true
	}
	account["accessRevision"] = id.NewShortId()
	delete(account, "ownerUserId")
	if c.organization != "" {
		account["ownerUserId"] = conceptIdentityUser + ":" + c.organization
	}
	if err := w.appendRow(ctx, conceptAccount, "self", account); err != nil {
		return nil, err
	}
	// Only remove membership introduced for ownership. An independent
	// assignment survives a handoff.
	if !places && c.named != c.organization && c.named != "" && c.named != c.instance {
		if row, ok := s.member(c.named); ok && accountRowPayload(row)["origin"] == membershipOriginTransfer {
			if err := w.writeMember(ctx, "acct-self", c.named, "", true, nil, membershipOriginTransfer); err != nil {
				return nil, err
			}
		}
	}
	detail := map[string]any{"instance": c.instance, "organization": c.organization, "previousInstance": c.former, "previousOrganization": c.named}
	if places {
		if err := w.takeOver(ctx, c.instance, c.former, c.named, detail); err != nil {
			return nil, err
		}
		if err := w.endRolesAndTicks(ctx, before, rows, auth.PlaceOwner); err != nil {
			return nil, err
		}
	}
	if c.action == "accept" || c.action == "take_over" {
		if err := w.endWaysInOthersMade(ctx, w.actor, person, "ownership_accept", c.now); err != nil {
			return nil, err
		}
		if c.former != c.instance {
			// Whom the former Owner wanted as the Manager is not for the new one to have.
			if _, err := w.cancelOwnerInvitationIn(ctx, managerOfferRow, func(ownerInvitation) bool { return true }); err != nil {
				return nil, err
			}
			if err := w.endRecoveryKeysOf(ctx, c.former, c.instance, c.now); err != nil {
				return nil, err
			}
			if err := w.endWaysBackOf(ctx, c.former, "another-owner", WayBackAct{Actor: c.instance, Now: c.now}); err != nil {
				return nil, err
			}
		}
	}
	if c.plan != nil {
		if err := w.settlesTheOthers(ctx, c.instance, c.plan, detail); err != nil {
			return nil, err
		}
	}
	if err := w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
		"occurredAt": c.now.Format(time.RFC3339Nano), "category": "admin", "action": "ownership_" + c.action, "actorUserId": conceptIdentityUser + ":" + w.actor,
		"actorRole": person["role"], "targetType": "account", "targetId": "self", "outcome": "success", "correlationId": w.correlationId,
		"detail": detail,
	}); err != nil {
		return nil, err
	}
	return w.written, nil
}

// ownershipIsStored says whether a change whose commit gave an error is stored all the same:
// the connection may have broken while the database committed, or the commit took longer than
// the driver waits. It asks for the lock that the change holds, so it waits for a commit that
// is still under way, and it has a limit of its own, as the request may be over by now. Once
// there is another change it cannot tell.
func ownershipIsStored(ctx context.Context, db *bun.DB, row, revision, replaced string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var at string
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, "SELECT coalesce(state->>'Revision', '') FROM identity_ownership WHERE account_id=?", row).Scan(&at)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	if err == nil && at != revision && at != replaced {
		err = errors.New("there is another change since")
	}
	return err == nil && at == revision, err
}
