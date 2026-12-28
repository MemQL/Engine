package memql

// primary_viewer.go -- WHO ONLY LOOKS. The primary account can have an owner of its own
// (separateOwnership). A place in it is then the organization's to give, whatever somebody's role
// on the instance is, and whoever it made a Viewer reads its records and changes none but their own.
// The Instance Owner alone is no Viewer there, whatever it made them (standsOverOrganization).
//
// WHAT COUNTS FOR A VIEWER. Of the role on the instance no more than a viewer's role holds too,
// but for reading, which stays what their role gives. So a Viewer votes, where a viewer's role
// does, and adds nothing. What was given to them or to one of their groups by name counts as it
// does for anybody: a grant is how the organization lets a Viewer do one thing more. They give
// others no more by name than they hold there themselves (MayGiveByName).
//
// WHERE IT IS ASKED. A right in the account is decided in organizationCapabilityDecision, which
// the action guards, the organization-owned kinds, the lists of what somebody may do and the
// revision of their access share. The other kinds that record an account have no such question on
// the way to the store. The write rules ask it for them (viewerChangeRefusal,
// viewerPlacementRefusal), except for a kind that is everybody's to change (accountContentConcept)
// and for a row that no account has.
//
// WHAT IS THEIR OWN. A row of their own is theirs to change where it is, as it is for everybody
// (contentOwnRow). They put no new one there, unless it is of a kind that nobody but its owner
// reads: such a row names the account that its writer was in, and is no record of that account
// (ownersAlone).
//
// WHOM IT LEAVES OUT. A person the client boundary judges is held in the account by a rule of
// their own that no grant lifts (accountHierarchyDecision, contentRoleWrites). Whoever is no
// person is in no account, and neither is work marked unattended for this one.

import (
	"context"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// looksOnly reports whether whoever calls is a Viewer of this account by the rule above. It is
// false for every account but the primary one, for that one while it has no owner of its own, and
// on an engine without a database, which stores nothing.
//
// THE PLACE IS THE ONE THE ROWS GIVE, with a badge too. A badge acts with the lower of two roles,
// and the role on the call says so already. What counts of a place at a terminal (placeOnCall) is
// a Viewer's wherever the terminal lends a role that the instance made for itself, and a Member
// would change nothing there.
//
// Most instances have one owner of both, and there the account's own row is all that is read. A
// place that could not be read may be a Viewer's, and is answered as one. The read is noted
// (accountRolesForBoundary), so whoever is refused by it can be told to try again.
func (e *MemQLEngine) looksOnly(ctx context.Context, account string) bool {
	if auth.PlacesDecide() {
		return false
	}
	if BareShortId(strings.TrimSpace(account)) != primaryAccountBareId() || e == nil || e.database() == nil {
		return false
	}
	ac, _ := auth.AccessFromContext(ctx)
	if !actorIsAPerson(ac) || auth.NamesNoPerson(ac.UserId) || e.humanContentOperator(ctx) {
		return false
	}
	if marked, unattended := auth.UnattendedAccountFromContext(ctx); unattended && marked == primaryAccountBareId() {
		return false
	}
	if account, err := e.primaryAccountRow(ctx); err == nil && !separateOwnership(account) {
		return false
	}
	_, primary, err := e.accountRolesForBoundary(ctx, ac.UserId)
	return err != nil || primary.written == auth.AccountViewer
}

// viewerChangeRefusal is contentWriteAllowed for whoever the boundary does not judge: prior is a
// row as it is stored.
func (e *MemQLEngine) viewerChangeRefusal(ctx context.Context, concept string, prior map[string]any) error {
	if contentOwnRow(ctx, concept, prior) {
		return nil
	}
	return e.viewerRefusal(ctx, auth.VerbUpdate, recordedAccounts(concept, prior)...)
}

// viewerPlacementRefusal is validateContentPlacement for them: a row of this kind is to be stored
// in these accounts, and is asked about in each.
func (e *MemQLEngine) viewerPlacementRefusal(ctx context.Context, concept string, accounts []string) error {
	if ownersAlone(concept) {
		return nil
	}
	for _, account := range accounts {
		if err := e.viewerRefusal(ctx, auth.VerbCreate, account); err != nil {
			return err
		}
	}
	return nil
}

// viewerRefusal refuses a Viewer of one of these accounts, unless one of them lets them do this
// with its data (OrganizationCapable), as by a grant. It is nil for everybody else. Where a read
// behind it failed nobody has found out that they are a Viewer, and they are told to try again.
func (e *MemQLEngine) viewerRefusal(ctx context.Context, verb string, accounts ...string) error {
	asking, failures := auth.ContextHearingReadFailures(ctx)
	refused := slices.ContainsFunc(accounts, func(account string) bool { return e.looksOnly(asking, account) }) &&
		!slices.ContainsFunc(accounts, func(account string) bool {
			return e.OrganizationCapable(asking, account, verb, auth.ResourceData)
		})
	unread := failures.Err()
	auth.NoteReadFailure(ctx, unread)
	switch {
	case !refused:
		return nil
	case unread != nil:
		return unreadRefusal(ctx, "organization_unavailable", "what you may do in this organization", unread)
	}
	return ErrClientAccountViewer
}

// unplacedRefusal answers a new record whose account could not be read just now. Such a record is
// stored without one, and the assignment of existing rows files it later, with the primary account
// too. So where that account has an owner of its own, whoever may not put it there tries again.
func (e *MemQLEngine) unplacedRefusal(ctx context.Context, concept string, unread error) error {
	if account, err := e.primaryAccountRow(ctx); err == nil && !separateOwnership(account) {
		return nil
	}
	if e.validateContentPlacement(ctx, concept, map[string]any{accountField: primaryAccountBareId()}, nil) == nil {
		return nil
	}
	return unreadRefusal(ctx, "organization_unavailable", "which organization this record belongs to", unread)
}

// MayGiveByName reports whether whoever calls may give others a right in the primary account, or
// deny it to them, as far as being a Viewer there goes: it is one that they hold there themselves.
// Otherwise a grant to a group that they are in would give them what their place does not.
func (e *MemQLEngine) MayGiveByName(ctx context.Context, verb, resource string) bool {
	primary := primaryAccountBareId()
	return !e.looksOnly(ctx, primary) || e.OrganizationCapable(ctx, primary, verb, resource)
}

// ownersAlone reports whether the rows of a kind are read by nobody but their owner: its rule names
// an owner, and nothing that opens them to anybody else.
func ownersAlone(concept string) bool {
	decl := rowAuthzDeclFor(concept)
	return decl != nil && *decl == langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: decl.Owner}
}
