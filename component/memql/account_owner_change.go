package memql

// CHANGING A CLIENT ACCOUNT'S OWNER.
//
// A client account's owner changes in two ways, and both are this file:
//
//   - its own owner hands it to one of its people;
//   - the primary owner replaces its owner, at any time and from outside the
//     account, deliberately and visibly.
//
// WHO, AND TO WHOM, is ownerChangeRefusal, the one rule, which the change and
// its preview both ask. The account's owner or the primary owner may make the
// change, and nobody else. The new owner must already be in the account by the
// account's own say (inAccount), must not be primary staff, and must not hold a
// role scoped to another account. "Not primary staff" binds the account's own
// owner too (its cost: a client cannot hand its account back). A client
// account whose owner is primary staff below the owner must not exist,
// whoever writes it (the stand-in, account_stand_in.go), because its Owner is
// the one who admits primary staff to it, and the primary owner naming
// themselves would make the replacement a way for the cluster to take any
// client's account. What protects the client from an owner the cluster
// controls is not this rule but the record and the emails: whoever runs the
// cluster could still appoint a person they control.
//
// THE PRIMARY OWNER is primaryOwnerOf's person (unplaced_rows.go), read from
// rows inside the transaction that decides (primaryOwnerInTx): the person the
// primary account names, held to an active user whose stored role is owner.
// Never the role a request carries: a second owner-role user (a test
// database, say) is not the primary owner, and nor is anybody on a cluster
// whose primary account names nobody while several people hold the owner
// role.
//
// ONE TRANSACTION (applyOwnerChange): the previous owner's Developer place when
// they are still active (an inactive previous owner is left out), the new
// owner's membership, the owner reference and the access revision, one audit
// row and the notices, all through accountAccessWriter under
// accountAuthorityLock, which the caller holds. A failure anywhere rolls all of
// it back, so nobody is told of a change that did not happen and no change goes
// untold. Nothing here changes the owner of an organization row: the account's
// own row moves its owner reference, and what is recorded under the account
// keeps its owner (organizationRestore).
//
// ANNOUNCED, every time (its cost: one more email per handover). A
// replacement tells the previous owner and the new one; a client's own
// handover tells the new owner, because the previous owner made it. The new
// owner's notice lists every primary person in the account after the change:
// the new owner decides who stays. The notices go through the outbox
// (account_notices.go) and carry no link.
//
// THE PREVIEW (PreviewAccountOwnerChange) is the screen's look before it
// confirms: the same state, the same rule and the same notices, in a read-only
// transaction under no lock, writing nothing.

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// conceptIdentityAuditEvent is the security log an owner change writes its
// record to, through accountAccessWriter (appendRow's closed list).
const conceptIdentityAuditEvent = "v1:identity:auditEvent"

// The audit actions of an owner change (v1:identity:auditEvent.action).
const (
	// The primary owner made the change, from inside the account or out.
	auditAccountOwnerReplaced = "account_owner_replaced"
	// The account's own owner handed it on.
	auditAccountOwnerTransferred = "account_owner_transferred"
)

var (
	errOwnerChangeOwnerOnly    = errors.New("account_transfer_refused: only an owner can transfer ownership")
	errOwnerChangeChooseMember = errors.New("account_transfer_refused: choose an active member of this account")
	errOwnerChangePrimaryStaff = errors.New("account_transfer_refused: a client account's owner cannot be on the cluster's own staff")
	errOwnerChangeScopedRole   = errors.New("account_transfer_refused: this person's role belongs to another account")
)

// ownerChange is one change of a client account's owner. Every id is bare.
type ownerChange struct {
	accountID, previous, next, by string // bare ids; by is the account's owner or the primary owner
	invitation                    string // the owner invitation this completes, or ""
}

// AccountOwnerChangePreview is what changing a client account's owner to one
// person would do, answered without doing it.
type AccountOwnerChangePreview struct {
	Allowed bool
	Refusal string          // the error text the change would return; "" when allowed
	Notices []AccountNotice // the rows the change would write, recipients resolved
}

// primaryOwnerInTx is THE PRIMARY OWNER (primaryOwnerOf) as the caller's
// transaction sees it: from the users s already holds and one read of the
// primary account's row (none when s is that account). It is read in the
// transaction that decides, never from memory a node holds, so a replica that
// has not yet seen the primary account name its next owner cannot let the
// previous one act. "" when nobody qualifies.
func primaryOwnerInTx(ctx context.Context, db bun.IDB, s *accountAccessState) (string, error) {
	self, err := primaryAccountInTx(ctx, db, s)
	if err != nil {
		return "", err
	}
	return primaryOwnerFrom(self, s.users), nil
}

// primaryAccountInTx is the primary account's row, read with db unless s is that
// account.
func primaryAccountInTx(ctx context.Context, db bun.IDB, s *accountAccessState) (memorynodes.MemoryNode, error) {
	if BareShortId(s.account.ID) == primaryAccountBareId() {
		return s.account, nil
	}
	self, _, err := authorityRow(ctx, db, conceptAccount, primaryAccountBareId())
	return self, err
}

// ownerChangeRefusal is the one rule on who may change a client account's
// owner, and to whom; nil when allowed. The first refusal wins, so a person who
// may not make the change learns nothing about the person they named.
//
//  1. The account's owner or the primary owner, nobody else (the transfer's
//     refusal).
//  2. The new owner is in the account by its own say, inAccount, and is not
//     its owner already. A membership written from outside the account, which
//     does not count for a primary person, does not make them a candidate.
//  3. The new owner is not primary staff (operator: stored role unscoped at
//     admin rank or above). This is what keeps the primary owner from naming
//     themselves or another primary person, and it binds the account's own
//     owner too (see the file header).
//  4. The new owner's stored role is not scoped to another account: that role
//     bounds them to that account, so as this one's owner they could not reach
//     its rows. A role scoped to this account is fine.
//  5. The new owner has shown that their address is theirs (address_not_shown.go), as
//     whoever gets one of the instance's owner roles has.
func (s *accountAccessState) ownerChangeRefusal(primary, actor, target string) error {
	primary, actor, target = BareShortId(primary), BareShortId(actor), BareShortId(target)
	owner := s.owner()
	if actor == "" || (actor != owner && actor != primary) {
		return errOwnerChangeOwnerOnly
	}
	if target == "" || target == owner || s.inAccount(target) == "" {
		return errOwnerChangeChooseMember
	}
	if s.operator(target) {
		return errOwnerChangePrimaryStaff
	}
	person := accountRowPayload(s.users[target])
	role := auth.Role(stringFromAny(person["role"]))
	if scope := BareShortId(auth.RoleAccountScope(role)); scope != "" && scope != BareShortId(s.account.ID) {
		return errOwnerChangeScopedRole
	}
	if addressNotShown(person) {
		return ErrAddressNotShown
	}
	return nil
}

// ownerChangePlan is what an owner change records besides the rows it moves:
// whether the previous owner keeps a place, the primary people in the account
// after the change, the notices and the audit row.
//
// IT IS DECIDED FROM THE STATE BEFORE THE CHANGE, for the change and for its
// preview alike, so the preview cannot show other notices than the change
// writes. It describes the state after the change, which differs from the one
// before in two people only: the previous owner, who becomes a Developer when
// still active, and the new owner, who becomes the Owner. Everybody else's
// place is untouched by the change.
type ownerChangePlan struct {
	kept    bool            // the previous owner is active and keeps a Developer place
	people  []NoticePerson  // the primary people in the account after the change
	notices []AccountNotice // ID "", recipients resolved from the state
	audit   map[string]any  // the audit row's payload
}

func (s *accountAccessState) planOwnerChange(primary string, c ownerChange, at time.Time) ownerChangePlan {
	plan := ownerChangePlan{kept: activeAuthorityUser(accountRowPayload(s.users[c.previous]))}
	after := func(userID string) auth.AccountRole {
		switch userID {
		case c.next:
			return auth.AccountOwner
		case c.previous:
			if plan.kept {
				return auth.AccountDeveloper
			}
			return ""
		}
		return s.inAccount(userID)
	}
	for uid := range s.users {
		if !s.operator(uid) {
			continue
		}
		if role := after(uid); role != "" {
			plan.people = append(plan.people, s.ownerChangePerson(uid, role))
		}
	}
	sort.Slice(plan.people, func(a, b int) bool {
		if plan.people[a].Name != plan.people[b].Name {
			return plan.people[a].Name < plan.people[b].Name
		}
		return plan.people[a].ID < plan.people[b].ID
	})

	named := func(userID string) *NoticePerson {
		p := s.ownerChangePerson(userID, after(userID))
		return &p
	}
	facts := func(people []NoticePerson) AccountNoticeFacts {
		return AccountNoticeFacts{
			AccountName:     strings.TrimSpace(stringFromAny(accountRowPayload(s.account)["name"])),
			By:              named(c.by),
			Previous:        named(c.previous),
			New:             named(c.next),
			KeptAsDeveloper: plan.kept,
			PrimaryPeople:   people,
			At:              at,
		}
	}
	notice := func(kind, recipient string, facts AccountNoticeFacts) AccountNotice {
		p := accountRowPayload(s.users[recipient])
		return AccountNotice{AccountID: c.accountID, Kind: kind, Facts: facts, Recipient: NoticePerson{
			ID:    recipient,
			Name:  strings.TrimSpace(stringFromAny(p["displayName"])),
			Email: strings.TrimSpace(stringFromAny(p["primaryEmail"])),
		}}
	}
	action := auditAccountOwnerTransferred
	if c.by == primary {
		// The primary owner's change: the previous owner is told, unless they
		// are the one who made it (an account they stood in for), and the new
		// owner is told who is in the account.
		action = auditAccountOwnerReplaced
		if plan.kept && c.previous != c.by {
			plan.notices = append(plan.notices, notice(AccountNoticeOwnerReplacedPrevious, c.previous, facts(nil)))
		}
		plan.notices = append(plan.notices, notice(AccountNoticeOwnerReplacedNew, c.next, facts(plan.people)))
	} else {
		// The account's own owner handed it on and needs no word of it.
		plan.notices = append(plan.notices, notice(AccountNoticeOwnerTransferredNew, c.next, facts(plan.people)))
	}

	kept := "left out"
	if plan.kept {
		kept = "developer"
	}
	ids := make([]string, 0, len(plan.people))
	for _, p := range plan.people {
		ids = append(ids, p.ID)
	}
	detail := map[string]any{"previousOwnerUserId": c.previous, "newOwnerUserId": c.next, "previousOwnerKept": kept, "primaryPeople": ids}
	if c.invitation != "" {
		detail["invitationId"] = c.invitation
	}
	by := accountRowPayload(s.users[c.by])
	plan.audit = map[string]any{
		"occurredAt": at.Format(time.RFC3339Nano),
		"category":   "admin",
		"action":     action,
		// Canonical, as createAuditEvent stores it: the field is a relationship
		// to the user, and readers compare it in that spelling.
		"actorUserId": conceptIdentityUser + ":" + c.by,
		"actorEmail":  strings.TrimSpace(stringFromAny(by["primaryEmail"])),
		"actorRole":   stringFromAny(by["role"]),
		"targetType":  "account",
		"targetId":    c.accountID,
		"targetEmail": strings.TrimSpace(stringFromAny(accountRowPayload(s.users[c.next])["primaryEmail"])),
		"outcome":     "success",
		"detail":      detail,
	}
	return plan
}

// ownerChangePerson is a person as an owner change's notices name them, with
// the role the account gives them after the change ("" for none).
func (s *accountAccessState) ownerChangePerson(userID string, role auth.AccountRole) NoticePerson {
	p := accountRowPayload(s.users[userID])
	return NoticePerson{
		ID:    userID,
		Name:  strings.TrimSpace(stringFromAny(p["displayName"])),
		Email: strings.TrimSpace(stringFromAny(p["primaryEmail"])),
		Role:  string(role),
	}
}

// applyOwnerChange makes one change of a client account's owner inside the
// caller's transaction, which holds accountAuthorityLock: the memberships, the
// owner reference, the audit row and the notices. ctx is the writer's context
// (newAccountAccessWriter), which carries accountAuthorityMutationKey.
//
// IT ASKS THE RULE ITSELF (ownerChangeRefusal), of the state this transaction
// holds, before it writes anything. Every path that changes a client account's
// owner comes through here (the transfer in changeAccountAccess, an accepted
// owner invitation), and the store takes a writer carrying that key at its
// word for the account's next owner (validateAccountAuthorityAppend asks who
// the owner is only when an account is created), so a caller that forgot to
// ask could otherwise hand a client account to primary staff. A change that
// does not describe the account as the state holds it (another account, a
// previous owner who is not the owner, a writer recorded as somebody other
// than the person making it) is refused rather than repaired: it would record
// a falsehood.
//
// IT APPENDS THE ACCOUNT'S ROW ITSELF, with the owner moved and the access
// revision advanced, so an owner change is whole whichever caller makes it, and
// a caller appends no account row after it: one version of the account per
// change, as for every other operation.
//
// The rows, in this order:
//   - the previous owner, when active, gets a Developer place of origin
//     transfer (nobody from either side is removed by the change); an
//     inactive one gets no row and is told nothing;
//   - the new owner gets a Developer membership written by the person who made
//     the change, as the transfer writes it: they are the Owner by the
//     owner reference, and a place to fall back to if it moves on;
//   - the account's row; the audit row; the notices, last, so an outbox that
//     refuses them rolls everything back.
func (e *MemQLEngine) applyOwnerChange(ctx context.Context, tx bun.Tx, w *accountAccessWriter, s *accountAccessState, primary string, c ownerChange) error {
	c.accountID, c.previous, c.next, c.by = BareShortId(c.accountID), BareShortId(c.previous), BareShortId(c.next), BareShortId(c.by)
	primary = BareShortId(primary)
	accountID := BareShortId(s.account.ID)
	if accountID == primaryAccountBareId() || c.accountID != accountID || c.previous == "" || c.previous != s.owner() || BareShortId(w.actor) != c.by {
		return errors.New("account_owner_change_invalid: the change does not match the account it is made on")
	}
	if err := s.ownerChangeRefusal(primary, c.by, c.next); err != nil {
		return err
	}
	plan := s.planOwnerChange(primary, c, time.Now().UTC())
	group := "acct-" + accountID
	if plan.kept {
		if err := w.writeMember(ctx, group, c.previous, auth.AccountDeveloper, false, nil, membershipOriginTransfer); err != nil {
			return err
		}
	}
	if err := w.writeMember(ctx, group, c.next, auth.AccountDeveloper, false, nil, "added"); err != nil {
		return err
	}
	account := accountRowPayload(s.account)
	account["ownerUserId"] = conceptIdentityUser + ":" + c.next
	account["accessRevision"] = id.NewShortId()
	if err := w.appendRow(ctx, conceptAccount, accountID, account); err != nil {
		return err
	}
	if err := w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), plan.audit); err != nil {
		return err
	}
	for _, n := range plan.notices {
		if err := writeAccountNotice(ctx, tx, accountID, n.Kind, n.Recipient.ID, n.Facts); err != nil {
			return err
		}
	}
	return nil
}

// PreviewAccountOwnerChange answers what changing a client account's owner to
// userID would do, for the person asking, without doing it: one read-only
// transaction at one snapshot, no lock and no write.
//
// It asks what the change asks, of the same rows: a signed-in, active person,
// an account with an owner, the primary owner from the rows, and
// ownerChangeRefusal. A refusal about the person named is answered (Allowed
// false, Refusal the change's own words, no notice). Somebody who may not
// change the owner at all is not answered, as the change refuses them: the
// notices name the account's people, and only its owner and the primary owner
// may read them. A badge is neither, whoever wears it: it acts with its terminal's
// role at most, no terminal lends an owner's (auth.UsableBadgeCeiling), and the
// change is made in a person's own session. Of the primary account it names nobody,
// to nobody, as the change refuses everybody there (errOwnershipPage). When it
// cannot read them, it says so (accountUnread).
func (e *MemQLEngine) PreviewAccountOwnerChange(ctx context.Context, accountID, userID string) (AccountOwnerChangePreview, error) {
	ac, ok := auth.AccessFromContext(ctx)
	if !ok || ac == nil || ac.Synthetic || ac.Unranked || ac.UserId == "" {
		return AccountOwnerChangePreview{}, errors.New("account_access_refused: sign in as an account manager")
	}
	db := e.database()
	if db == nil {
		return AccountOwnerChangePreview{}, accountUnread(ctx, errNoAccountDatabase)
	}
	accountID = BareShortId(strings.TrimSpace(accountID))
	if accountID == "" {
		return AccountOwnerChangePreview{}, errors.New("account_required")
	}
	target := BareShortId(strings.TrimSpace(userID))
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var out AccountOwnerChangePreview
	var rule accountRule
	// REPEATABLE READ, so the state and the primary account are one instant.
	err := db.RunInTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead}, func(ctx context.Context, tx bun.Tx) error {
		s, err := loadAccountAccess(ctx, tx, accountID)
		if errors.Is(err, errAccountUnavailable) {
			return rule.refuse(err)
		}
		if err != nil {
			return err
		}
		accountID = BareShortId(s.account.ID)
		actor := BareShortId(ac.UserId)
		if !activeAuthorityUser(accountRowPayload(s.users[actor])) {
			return rule.refuse(errors.New("account_access_refused: this person is not active"))
		}
		if accountID == primaryAccountBareId() {
			return rule.refuse(errOwnershipPage)
		}
		if s.owner() == "" {
			return rule.refuse(errors.New("account_owner_required: this account has no unambiguous owner"))
		}
		primary, err := primaryOwnerInTx(ctx, tx, s)
		if err != nil {
			return err
		}
		if auth.BadgeCredential(ctx) || actor != s.owner() && actor != primary {
			return rule.refuse(errOwnerChangeOwnerOnly)
		}
		if refusal := s.ownerChangeRefusal(primary, actor, target); refusal != nil {
			out.Refusal = refusal.Error()
			return nil
		}
		plan := s.planOwnerChange(primary, ownerChange{accountID: accountID, previous: s.owner(), next: target, by: actor}, time.Now().UTC())
		out.Allowed, out.Notices = true, plan.notices
		return nil
	})
	if err != nil {
		return AccountOwnerChangePreview{}, rule.answer(caller, err)
	}
	return out, nil
}
