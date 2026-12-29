package memql

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// ONE ORGANIZATION. Where places decide (component/auth, places.go) an instance is one
// organization with one Owner. Client accounts, groups, grants and denials, roles of the
// instance's own and a second owner stay stored, and give and take nothing.
//
//   - Who the Owner is, the role owner alone says, and no account's ownerUserId.
//   - A record of another account than the primary one is the Owner's alone.
//   - A record of an app is read by whoever may read data and that app. A Manager is asked
//     for the right of the app like everybody else.
//   - A kind can say which permissions show it, or that a row is its owner's alone
//     (RegisterShownBy, RegisterPersonal). Then that decides, about the Owner too.
//   - A record of no app is its own person's, whichever account its rule shares it with.
//
// The older ways of saying who may do what are refused (refuseOlderWay), and nobody writes
// a row of them (refuseSecondOrganization). The server's own setup still does.
//
// This is about people. Work of the server that is in nobody's name keeps what it has. Each
// of the older functions asks here first, and does what it did where places do not decide.

// ErrUnderPermissions answers the older ways of saying who may do what.
var ErrUnderPermissions = &BuiltinRefusal{
	Status:   9, // FailedPrecondition
	Code:     "under_permissions",
	Sentence: "this is no longer done here: there is one organization, and what somebody may do in it is done under the person's permissions now",
}

var errAnotherOrganization = &BuiltinRefusal{
	Status:   7, // PermissionDenied
	Code:     "organization_forbidden",
	Sentence: "a record of another organization is for the Owner alone",
}

// olderWays is every builtin that says who may do what with a role, a group, a grant or an
// account, by its executor. What the server's own setup calls is not among them.
var olderWays = map[string]bool{
	"accountAccessUpdate":                   true,
	"integration.accounts.accountlessPlace": true,
	"integration.groups.groupArchive":       true,
	"integration.groups.groupCreate":        true,
	"integration.groups.groupMemberAdd":     true,
	"integration.groups.groupMemberRemove":  true,
	"integration.groups.groupUpdate":        true,
	"integration.rbac.grantRevoke":          true,
	"integration.rbac.grantSet":             true,
	"integration.rbac.roleCreate":           true,
	"integration.rbac.roleDeactivate":       true,
	"integration.rbac.roleUpdate":           true,
}

func refuseOlderWay(executor string) error {
	if auth.PlacesDecide() && olderWays[executor] {
		return ErrUnderPermissions
	}
	return nil
}

// ErrNoPermissionsHere answers the builtins about places and ticks where those do not decide.
// Their handlers say it, so that whoever may not call one gets the ordinary refusal.
var ErrNoPermissionsHere = &BuiltinRefusal{
	Status:   9, // FailedPrecondition
	Code:     "permissions_not_used",
	Sentence: "permissions are not given this way here",
}

// refuseSecondOrganization refuses a person every write of a group, a membership, a role or
// an account, in work that the server does in their name too. The Owner changes an account
// that is there, and makes none. A Manager names the organization (namesTheOrganization).
func refuseSecondOrganization(ctx context.Context, concept string, changes bool) error {
	switch concept {
	case conceptIdentityGroup, conceptIdentityGroupMembership, conceptAccount, "v1:rbac:role":
	default:
		return nil
	}
	if !goesByPlace(ctx) {
		return nil
	}
	asking, failures := auth.ContextHearingReadFailures(ctx)
	if concept == conceptAccount && changes && isTheOwner(asking) {
		return nil
	}
	if unread := failures.Err(); unread != nil {
		auth.NoteReadFailure(ctx, unread)
		return unreadRefusal(ctx, "organization_unavailable", "who you are in this organization", unread)
	}
	return ErrUnderPermissions
}

// changesAnAccount is the one mutation that a Manager names the organization with.
const changesAnAccount = "accounts.updateClientAccount"

// namesTheOrganization reports whether this write is a Manager's, in their own session, of the
// organization's name and nothing else. Whatever else its record says, the Owner changes.
func namesTheOrganization(ctx context.Context, concept string, mutation MutationNode) (bool, error) {
	if concept != conceptAccount || mutation.Construct != changesAnAccount ||
		bareIdOf(conceptAccount, mutation.ID) != primaryAccountBareId() ||
		!goesByPlace(ctx) || auth.OriginFromContext(ctx).IsInternal() {
		return false, nil
	}
	var says map[string]any
	if json.Unmarshal([]byte(mutation.PayloadRaw), &says) != nil {
		return false, nil
	}
	delete(says, "configuredAt") // the mutation's own stamp
	if name, _ := says["name"].(string); strings.TrimSpace(name) == "" || len(says) != 1 {
		return false, nil
	}
	place, err := auth.PlaceOnCall(ctx)
	if err != nil {
		return false, unreadRefusal(ctx, "organization_unavailable", "who you are in this organization", err)
	}
	if place != auth.PlaceManager {
		return false, nil
	}
	_, err = auth.RequirePersonSession(ctx)
	return err == nil, err
}

// InvitesToTheOrganization reports whether an invitation names no account but the primary
// one, and no group but that one's own.
func InvitesToTheOrganization(account string, groups []string) bool {
	return inTheOrganization(account) && !slices.ContainsFunc(groups, func(group string) bool {
		group = bareIdOf(conceptIdentityGroup, group)
		return group != "" && group != "acct-"+primaryAccountBareId()
	})
}

// worksHere reports whether whoever this context acts for has a place.
func (e *MemQLEngine) worksHere(ctx context.Context) bool {
	if !auth.PlacesDecide() {
		return false
	}
	subject, ok := auth.SubjectFromContext(ctx)
	return ok && subject.GoesByPlace() && auth.HasAPlace(ctx, subject)
}

// isTheOwner reports whether whoever this context acts for is the Owner, in their own
// session or in work of the server in their name. With a badge nobody is.
func isTheOwner(ctx context.Context) bool {
	if !auth.PlacesDecide() {
		return false
	}
	subject, ok := auth.SubjectFromContext(ctx)
	return ok && subject.GoesByPlace() && auth.IsTheOwner(ctx, subject)
}

// markedFor is the account whose row the server works for here in a person's name with
// nobody reading (auth.ContextWithUnattendedAccount), "" for none. The person reaches that
// account's rows while it does.
func markedFor(ctx context.Context) string {
	if !auth.WorkInAPersonsName(ctx) {
		return ""
	}
	account, _ := auth.UnattendedAccountFromContext(ctx)
	return account
}

// filedUnder is the account that work in a person's name was stated to be for, "" for none.
// A row of the account began it, so what it makes is that account's too. That opens none of
// the account's rows to a read.
func filedUnder(ctx context.Context) string {
	if !auth.WorkInAPersonsName(ctx) {
		return ""
	}
	account, _ := auth.CallAccountFromContext(ctx)
	return account
}

// writesIn reports whether work in a person's name writes in another account than the
// primary one.
func writesIn(ctx context.Context, account string) bool {
	account = bareAccountId(account)
	return goesByPlace(ctx) && account != "" && (account == markedFor(ctx) || account == filedUnder(ctx))
}

// namedLikeAPlace reports whether a row is a role of the instance's own with the name of a
// place. Where places decide nobody has it, and nobody reads it: somebody's place would be
// taken for that role, with its rank.
func namedLikeAPlace(concept string, payload []byte) bool {
	if concept != conceptRbacRole || !auth.PlacesDecide() {
		return false
	}
	var role struct {
		Slug string `json:"slug"`
	}
	return json.Unmarshal(payload, &role) != nil || auth.NamesAPlace(auth.Role(role.Slug))
}

// bareIdOf is an id without the name of its kind. One of another kind stays whole, and is
// nothing of this kind.
func bareIdOf(concept, value string) string {
	return strings.TrimPrefix(strings.TrimSpace(value), concept+":")
}

// bareAccountId is bareIdOf for an account, which an invitation names by a kind of its own.
func bareAccountId(account string) string {
	return bareIdOf(conceptIdentityAccount, bareIdOf(conceptAccountsAccount, account))
}

// inTheOrganization reports whether an account is the primary one or none is named.
func inTheOrganization(account string) bool {
	account = bareAccountId(account)
	return account == "" || account == primaryAccountBareId()
}

// separateOwnership reports whether an account's owner counts apart from the instance's.
func separateOwnership(account map[string]any) bool {
	return !auth.PlacesDecide() && boolFromAny(account["separateOwnership"])
}

// rolesAreApart is what the primary account's row says of its two owner roles. Where places
// decide the hand-over leaves it at that, for the day that roles decide again.
func (s *accountAccessState) rolesAreApart() bool {
	return BareShortId(s.account.ID) == "self" && boolFromAny(accountRowPayload(s.account)["separateOwnership"])
}

// namedOwner is the owner that the account's row names, for the same hand-over.
func (s *accountAccessState) namedOwner() string {
	if s.rolesAreApart() {
		return BareShortId(stringFromAny(accountRowPayload(s.account)["ownerUserId"]))
	}
	return s.owner()
}

// placeReads reports whether a person reads the records of an account, of the kind of one
// app or, with no resource, of the organization's own kinds.
func (e *MemQLEngine) placeReads(ctx context.Context, account, resource string) bool {
	if isTheOwner(ctx) {
		return true
	}
	if !inTheOrganization(account) && bareAccountId(account) != markedFor(ctx) || !e.GlobalDataCapable(ctx, auth.VerbRead) {
		return false
	}
	if resource == "" {
		return strings.TrimSpace(account) != "" // a group of no account is no part of the organization
	}
	return e.organizationAppAllows(ctx, "", resource)
}

// placeManages reports whether a person decides about the people of an account: the Owner
// about every one's, and a Manager about those of the organization.
func (e *MemQLEngine) placeManages(ctx context.Context, account string) bool {
	return isTheOwner(ctx) || inTheOrganization(account) && e.organizationCapabilityAllows(ctx, "", auth.VerbUpdate, auth.ResourcePrincipal)
}

// sharedWithTheReader reports whether a rule that shares a kind's rows with the people of
// their account holds for whoever this context acts for. A kind of no app is shared with nobody.
func sharedWithTheReader(ctx context.Context, concept string) bool {
	return !goesByPlace(ctx) || organizationApp(concept) != "" || isTheOwner(ctx)
}

// stampSharedConcept names the kind on the part of its rule that shares its rows.
func stampSharedConcept(rule ExpressionNode, concept string) {
	switch n := rule.(type) {
	case *AccountScopeExpression:
		n.SharedConcept = concept
	case *LogicalExpression:
		stampSharedConcept(n.Left, concept)
		stampSharedConcept(n.Right, concept)
	case *NotExpression:
		stampSharedConcept(n.Target, concept)
	}
}

// placeContentPredicate keeps a person who is not the Owner to the records of the
// organization, their own among them.
func (e *MemQLEngine) placeContentPredicate(ctx context.Context, concept string) ExpressionNode {
	if isTheOwner(ctx) {
		return &constantBoolExpression{value: true}
	}
	if !e.worksHere(ctx) {
		return &constantBoolExpression{value: false}
	}
	return recordedInTheOrganization(ctx, concept)
}

// recordedInTheOrganization is "the row records no other account than the primary one", or
// than the one that work in a person's name is marked for.
func recordedInTheOrganization(ctx context.Context, concept string) ExpressionNode {
	accounts := primaryAccountSpellings()
	if marked := markedFor(ctx); marked != "" {
		set := map[string]struct{}{}
		addAccountSpellings(set, marked)
		accounts = append(accounts, slices.Sorted(maps.Keys(set))...)
	}
	return recordedAccountMatch(concept, accounts)
}

// saysWhoReads reports whether a kind says itself who reads its rows, and a place decides
// about whoever this context acts for.
func saysWhoReads(ctx context.Context, concept string) bool {
	_, said := readersSaid(concept)
	return said && goesByPlace(ctx)
}

// shownRule is what a kind says of who reads its rows, for whoever this context acts for. The
// condition of a read and the check of each row both go by it. asked is false where the kind
// says nothing or no place decides, and the older rules are all there is.
func shownRule(ctx context.Context, concept string) (rule ExpressionNode, asked bool) {
	shown, said := readersSaid(concept)
	if !said || !goesByPlace(ctx) {
		return nil, false
	}
	nobody := &constantBoolExpression{value: false}
	subject, _ := auth.SubjectFromContext(ctx)
	if !shown.personal {
		if !slices.ContainsFunc(shown.permissions, func(permission string) bool { return auth.HasPermission(ctx, subject, permission) }) {
			return nobody, true
		}
		return recordedInTheOrganization(ctx, concept), true
	}
	decl := rowAuthzDeclFor(concept)
	if decl == nil || !auth.HasAPlace(ctx, subject) {
		return nobody, true
	}
	own := contentOwnerMatch(strings.TrimSpace(decl.Owner), subject.UserId)
	return &LogicalExpression{Op: LogicalAnd, Left: own, Right: recordedInTheOrganization(ctx, concept)}, true
}

// shownAlone reports whether the permission of a kind stands in place of its row rule: the
// rule shares no row with the people of the account that the row states.
func shownAlone(concept string) bool {
	shown, said := readersSaid(concept)
	if !said || shown.personal {
		return false
	}
	decl, belongs := rowAuthzDeclFor(concept), belongsToDeclFor(concept)
	return decl == nil || decl.Tier != langparser.RowAuthzOwned || strings.TrimSpace(decl.Account) == "" || belongs == nil || !belongs.Stated
}

// withWhatShowsIt is a kind's older rule for a read, nil for none, with what the kind says of
// who reads it: beside the rule, or in place of it (shownAlone). The nodes are symbolic, as a
// plan names no caller, and shownTerm says what each comes to.
func withWhatShowsIt(concept string, older ExpressionNode) ExpressionNode {
	if _, said := readersSaid(concept); !said || !auth.PlacesDecide() {
		return older
	}
	var rule ExpressionNode = &AccountScopeExpression{ShownConcept: concept}
	if older != nil {
		rule = &LogicalExpression{Op: LogicalAnd, Left: older, Right: rule}
	}
	if !shownAlone(concept) {
		return rule
	}
	return &LogicalExpression{Op: LogicalOr, Left: rule, Right: &AccountScopeExpression{ShownConcept: concept, ShownAlone: true}}
}

// shownTerm is one of the nodes of withWhatShowsIt for whoever this context acts for. Where
// nobody's place decides, the older rule holds as it is. Elsewhere the kind's own rule stands
// in one of the two places, and nothing gets by the other.
func shownTerm(ctx context.Context, concept string, alone bool) ExpressionNode {
	rule, asked := shownRule(ctx, concept)
	if !asked {
		return &constantBoolExpression{value: !alone}
	}
	if alone != shownAlone(concept) {
		return &constantBoolExpression{value: false}
	}
	return rule
}

// shownRowAllowed is shownRule asked of one row.
func shownRowAllowed(ctx context.Context, concept, id string, payload []byte) (allowed, asked bool) {
	rule, asked := shownRule(ctx, concept)
	if !asked {
		return false, false
	}
	allowed, err := nodeMatchesExpression(memorynodes.MemoryNode{ID: id, Payload: json.RawMessage(payload)}, rule, map[string]map[string]any{})
	return err == nil && allowed, true
}

// refuseUnreadStanding refuses a read that can lead to a kind that says who reads it, while
// it cannot be read what the caller may do. They would be shown no row of it, which looks as
// if there were none.
func (e *MemQLEngine) refuseUnreadStanding(ctx context.Context, plan *QueryPlan) error {
	if !goesByPlace(ctx) {
		return nil
	}
	kinds, _ := e.kindsOfAnswer(ctx, plan)
	names := kinds.names
	if kinds.every {
		names = kindsThatSay()
	}
	return e.refuseUnreadStandingFor(ctx, names)
}

// refuseUnreadStandingFor is refuseUnreadStanding for an answer with rows of these kinds.
func (e *MemQLEngine) refuseUnreadStandingFor(ctx context.Context, names []string) error {
	if !slices.ContainsFunc(names, func(kind string) bool { return saysWhoReads(ctx, kind) }) {
		return nil
	}
	asking, failures := auth.ContextHearingReadFailures(ctx)
	if _, read := e.standingFingerprint(asking); read {
		return nil
	}
	unread := failures.Err()
	auth.NoteReadFailure(ctx, unread)
	return unreadRefusal(ctx, CodeAccessUnavailable, "what you may do", unread)
}

// refuseOutsideOrganization refuses a person who is not the Owner a write to a row that
// records these accounts. One that is stored has to be of the organization, among others.
// One that is placed is placed there alone.
func (e *MemQLEngine) refuseOutsideOrganization(ctx context.Context, accounts []string, placing bool) error {
	asking, failures := auth.ContextHearingReadFailures(ctx)
	outside := func(account string) bool { return !inTheOrganization(account) && !writesIn(asking, account) }
	within := func(account string) bool { return !outside(account) }
	inside := !slices.ContainsFunc(accounts, outside) || !placing && slices.ContainsFunc(accounts, within)
	may := inside && e.worksHere(asking) || isTheOwner(asking)
	unread := failures.Err()
	auth.NoteReadFailure(ctx, unread)
	switch {
	case may:
		return nil
	case unread != nil:
		return unreadRefusal(ctx, "organization_unavailable", "what you may do in this organization", unread)
	}
	return errAnotherOrganization
}

// resolvePlaceScope is the accounts whose records a person reaches: every one for the Owner,
// the organization for whoever has a place, and none for anybody else.
func (e *MemQLEngine) resolvePlaceScope(ctx context.Context) *accountScope {
	scope := &accountScope{accounts: map[string]struct{}{}}
	if isTheOwner(ctx) {
		scope.everyAccount, scope.fingerprint = true, "everyAccount"
		return scope
	}
	if e.worksHere(ctx) {
		addAccountSpellings(scope.accounts, primaryAccountBareId())
		if marked := markedFor(ctx); marked != "" {
			addAccountSpellings(scope.accounts, marked)
		}
	}
	ac, _ := auth.AccessFromContext(ctx)
	scope.fingerprint = fingerprintAccountSet(ac.UserId, scope.accounts)
	return scope
}

// placeScopeKey is whose answer a request keeps. The server may act for several people in
// one request, and for one of them with a badge and without.
type placeScopeKey struct {
	person   string
	badge    string // whose badge it goes by
	unranked bool
	marked   string
}

func placeScopeKeyOf(ctx context.Context) placeScopeKey {
	ac, _ := auth.AccessFromContext(ctx)
	return placeScopeKey{person: auth.BareUserId(ac.UserId), badge: auth.BadgeOf(ctx), unranked: ac.Unranked, marked: markedFor(ctx)}
}

type placeScopeEntry struct {
	once  answerOnce
	scope *accountScope
}

func (m *accountScopeMemo) placeScope(ctx context.Context) *accountScope {
	cached, _ := m.access.LoadOrStore(placeScopeKeyOf(ctx), &placeScopeEntry{})
	entry := cached.(*placeScopeEntry)
	entry.once.read(ctx, func(ctx context.Context) {
		if m.engine != nil {
			entry.scope = m.engine.resolvePlaceScope(ctx)
		}
	})
	return entry.scope
}

// rowRankScope is whose rows the caller's rank opens. A person who is not the Owner reads
// by the rank that a rule names (actorRank), and nobody's rows for standing above them.
func (e *MemQLEngine) rowRankScope(ctx context.Context) *rankScope {
	scope := e.resolveRankScope(ctx)
	if !goesByPlace(ctx) || isTheOwner(ctx) {
		return scope
	}
	ac, _ := auth.AccessFromContext(ctx)
	own := &rankScope{actorRank: scope.actorRank, ladder: scope.ladder, readOwners: map[string]struct{}{}, writeOwners: map[string]struct{}{}}
	addOwnerSpellings(own.readOwners, ac.UserId)
	addOwnerSpellings(own.writeOwners, ac.UserId)
	own.fingerprint = fingerprintOwnerSet(own.actorRank, own.readOwners, own.ladder)
	return own
}

type placeRankEntry struct {
	once  answerOnce
	scope *rankScope
}

func (m *rankScopeMemo) placeScope(ctx context.Context) *rankScope {
	cached, _ := m.places.LoadOrStore(placeScopeKeyOf(ctx), &placeRankEntry{})
	entry := cached.(*placeRankEntry)
	entry.once.read(ctx, func(ctx context.Context) {
		if m.engine != nil {
			entry.scope = m.engine.rowRankScope(ctx)
		}
	})
	return entry.scope
}

// theOrganization is the accounts of somebody who acts with this role: the primary one, if
// they have a place.
func theOrganization(ctx context.Context, db bun.IDB, role auth.Role) ([]PersonAccount, error) {
	if role == "" {
		return []PersonAccount{}, nil
	}
	row, found, err := authorityRow(ctx, db, conceptAccount, primaryAccountBareId())
	if err != nil {
		return nil, err
	}
	p := accountRowPayload(row)
	if !found || stringFromAny(p["status"]) != "active" {
		return []PersonAccount{}, nil
	}
	return []PersonAccount{{AccountID: primaryAccountBareId(), Name: strings.TrimSpace(stringFromAny(p["name"])), Primary: true, Role: string(role)}}, nil
}

// placeAccessGrant is what a client is told of a person's reach: the organization, and
// whether they are its Owner or a Manager. No group gives anything, so none is listed.
func (e *MemQLEngine) placeAccessGrant(ctx context.Context) AccessGrant {
	if !e.worksHere(ctx) {
		return AccessGrant{}
	}
	return AccessGrant{AccountIDs: []string{primaryAccountBareId()}, PrimaryStaff: e.placeManages(ctx, "")}
}
