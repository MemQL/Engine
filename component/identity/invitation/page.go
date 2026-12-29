package invitation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// page.go -- the page that the link of an invitation opens on the sign-in node.
//
// WHOEVER HAS THE LINK IS WHO IT LETS IN. It reached them through the person who invited
// them, in a message of their own, and not through the invited mailbox. So nothing here
// rests on that address: it says of nobody that they belong to a company because of its
// domain, and an invitation to look after the instance, or to own an account, is not
// accepted here, because its person has to show first that they read the address (byLink).
//
// ONE ANSWER FOR EVERY LINK THAT LETS NOBODY IN: ErrNotRedeemable, with the reason and the
// invitation beside it for the audit trail. The page says the same of each, so that whoever
// tries one does not learn what became of an invitation.
//
// WHO HAS THE ADDRESS IS ASKED ON ACCEPTING, and not on opening. Whoever may invite can make
// a link for any address. Were it refused as soon as it is opened, they would read from that
// who has an account. Accepting tells it too, because one address is one person. But a free
// address becomes a person then, and a refusal is on the trail with its invitation.
//
// THE LINK GOES ON UNTIL ITS PERSON HAS A PASSKEY, or until its own end. Somebody closes the
// page, or a node stops halfway, and the person would be there with no way in and nobody who
// could help them. So the next "Accept" finishes what the first one began (goOn). Nobody gains
// by that: whoever has the link may come in by it anyway.

// Page is what the page of an invitation asks and does.
type Page struct {
	AcceptDeps
	// Cfg is what the node was started with. The registration rules that were saved
	// since are read over it.
	Cfg identity.Config
	// AccountName is the name of the account that an invitation is for.
	AccountName func(ctx context.Context, invitationId string) (string, error)
	// Roles is the names of the roles that an invitation brings, where places decide.
	Roles func(ctx context.Context, invitationId string) ([]string, error)
}

// rules are the page's own, in which the domain of an address gives nobody a role.
func (p *Page) rules() AcceptDeps {
	deps := p.AcceptDeps
	deps.InternalEmail = nil
	return deps
}

// Offer is what the page says of an invitation, for a person to read before they accept.
type Offer struct {
	InvitedBy string // the address of who invites
	Email     string // whom the invitation is for
	Account   string
	Role      auth.AccountRole
	Roles     []string // the names of the roles that it brings, where places decide
	Until     time.Time
}

// Read is what an invitation offers, by the code in its link. It writes nothing, so a mail
// program that opens a link ahead of its reader uses nothing up.
func (p *Page) Read(ctx context.Context, code string) (*Offer, error) {
	row, err := p.acceptable(ctx, code)
	if err != nil {
		return nil, err
	}
	account, err := p.AccountName(ctx, row.ID)
	if err != nil {
		return nil, err
	}
	offer := &Offer{InvitedBy: row.InviterName, Email: row.Email, Account: account, Role: auth.AccountRole(row.AccountRole), Until: row.ExpiresAt}
	if auth.PlacesDecide() {
		offer.Role = auth.AccountMember // what everybody new is
		if offer.Roles, err = p.Roles(ctx, row.ID); err != nil {
			return nil, err
		}
	}
	return offer, nil
}

// Accept lets the person in whom the code invites. What the page says of an invitation that
// can be accepted no longer is asked again, from the rows as they are now.
func (p *Page) Accept(ctx context.Context, code, sourceIP string) (AcceptResult, error) {
	row, err := p.acceptable(ctx, code)
	if err != nil {
		return AcceptResult{}, err
	}
	accepted, err := Accept(ctx, p.rules(), code, sourceIP)
	if errors.Is(err, ErrNotRedeemable) || errors.Is(err, identity.ErrAddressInUse) {
		accepted, err = p.goOn(ctx, row, sourceIP, err)
	}
	return accepted, over(row.ID, err)
}

// goOn finishes an acceptance for the person whom the invitation let in already, and is
// refused where there is none. It writes what is missing: that the invitation is used, and
// their place. They get another code that adds a passkey, which ends the one before it, so
// that nobody uses up the ways in that the person may have. Two may still be good at once,
// when somebody goes on while the first one is made. One of them is good for a passkey, which
// the routes of the passkey see to (identity.Store.AwaitsFirstPasskey).
func (p *Page) goOn(ctx context.Context, invited *identity.InvitationRow, sourceIP string, refused error) (AcceptResult, error) {
	var person *identity.UserRow
	var accepted AcceptResult
	if err := p.Store.WithInvitedAddress(ctx, invited.Email, func(ctx context.Context) error {
		row, err := p.Store.LookupInvitationById(ctx, invited.ID)
		if err != nil {
			return err
		}
		if person, err = p.letIn(ctx, row); err != nil {
			return err
		}
		if person == nil || auth.PlacesDecide() && redeemable(row) { // there nobody is here before it is accepted
			return refused
		}
		if redeemable(row) {
			if err := p.Store.MarkUserInvitationAccepted(ctx, row.ID, person.ID); err != nil {
				return err
			}
		}
		if err := p.Enrolments.EndOfInvitation(ctx, invited.ID, time.Now().UTC()); err != nil {
			return err
		}
		accepted, err = enrol(ctx, p.rules(), invited, memqlengine.BareShortId(person.ID), sourceIP)
		return err
	}); err != nil {
		return AcceptResult{}, err
	}
	place(ctx, p.rules(), memqlengine.BareShortId(person.ID), invited)
	accepted.Again = true
	return accepted, nil
}

// letIn is the person whom an invitation let in and who may still go on with its link, or nil.
func (p *Page) letIn(ctx context.Context, row *identity.InvitationRow) (*identity.UserRow, error) {
	if !redeemable(row) && !liveAs(row, "accepted") {
		return nil, nil
	}
	person, err := p.Store.HolderOfAddress(ctx, row.Email)
	if err != nil {
		return nil, err
	}
	if awaits, err := p.Store.AwaitsFirstPasskey(ctx, person, row.ID); err != nil || !awaits {
		return nil, err
	}
	return person, nil
}

// primaryAccount is the account of the instance itself.
const primaryAccount = "self"

// byLink says whether the link alone lets somebody in at the roles of an invitation, the one
// in the account and the one on the instance. Any other goes to whoever has shown that they
// read the invited address.
func byLink(row *identity.InvitationRow) bool {
	if !auth.LinkMayGive(row.AccountId == primaryAccount, auth.AccountRole(row.AccountRole)) || !auth.LinkMayGiveOnInstance(auth.Role(row.Role)) {
		return false
	}
	scope := auth.RoleAccountScope(auth.Role(row.Role))
	return scope == "" || memqlengine.BareShortId(scope) == row.AccountId
}

// acceptable is the invitation that a code opens, when it can be accepted as far as its own
// rows say.
func (p *Page) acceptable(ctx context.Context, code string) (*identity.InvitationRow, error) {
	row, err := p.Store.LookupInvitationByTokenHash(ctx, Hash(code))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, over("", ErrNotRedeemable)
	}
	if err := p.refusal(ctx, row); err != nil {
		return nil, over(row.ID, err)
	}
	return row, nil
}

// refusal is why an invitation cannot be accepted. What is asked besides what every
// invitation is asked (prepare) is what only this page needs.
func (p *Page) refusal(ctx context.Context, row *identity.InvitationRow) error {
	if !redeemable(row) {
		if person, err := p.letIn(ctx, row); err != nil {
			return err
		} else if person == nil {
			return ErrNotRedeemable
		}
	}
	switch {
	case row.AccountRole == "":
		// Only an old one does not, and the page could not say what it is for.
		return errNamesNoAccount
	case !byLink(row):
		return errAddressNotShown
	}
	rules, err := p.Store.RegistrationConfig(ctx, p.Cfg)
	if err != nil {
		return fmt.Errorf("identity: who may be let in cannot be read: %w", err)
	}
	if !rules.IsAllowedRegistrationDomain(row.Email) {
		return errDomainNotAllowed
	}
	_, err = prepare(ctx, p.rules(), row)
	return err
}

// What only the page refuses.
var (
	errNamesNoAccount   = errors.New("identity: the invitation names no account")
	errAddressNotShown  = errors.New("identity: the invitation's role is for somebody who has shown their address")
	errDomainNotAllowed = errors.New("identity: the instance admits other domains")
)

// Refused is why a link lets nobody in, and which invitation's it is, for the audit trail.
// It is an ErrNotRedeemable. Without an InvitationId there is none.
type Refused struct{ Reason, InvitationId string }

func (r *Refused) Error() string { return ErrNotRedeemable.Error() + ": " + r.Reason }
func (r *Refused) Unwrap() error { return ErrNotRedeemable }

// over is a refusal as Refused, whichever rule it is of. Anything else is returned as it
// is: something could not be read or written, which says nothing of the invitation.
func over(invitationId string, err error) error {
	if errors.Is(err, memqlengine.ErrInvitationWithoutRole) { // it has lapsed as well
		return &Refused{Reason: "no_role", InvitationId: invitationId}
	}
	for refusal, reason := range map[error]string{
		ErrNotRedeemable:             "unknown_or_used",
		errNamesNoAccount:            "names_no_account",
		errAddressNotShown:           "address_not_shown",
		errDomainNotAllowed:          "domain_not_allowed",
		ErrOrganizationNotJoined:     "account_not_joined",
		identity.ErrInvitationLapsed: "lapsed",
		identity.ErrAddressInUse:     memqlengine.CodeAddressInUse,
		identity.ErrPersonSuspended:  memqlengine.CodeAccountSuspended,
		identity.ErrPersonRemoved:    memqlengine.CodePersonRemoved,
	} {
		if errors.Is(err, refusal) {
			return &Refused{Reason: reason, InvitationId: invitationId}
		}
	}
	return err
}
