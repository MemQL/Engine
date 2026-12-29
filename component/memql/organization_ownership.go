package memql

// Organization ownership is a product policy, distinct from the DSL's additive
// account-sharing annotation. Multi-account labels on a row do not become
// ownership merely because they mention an account.
import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// organizationOwnedConcept lists the kinds whose rows are an organization's:
// their account is held to an active one the writer works in on every write
// (validateOrganizationOwnership), their stored owner is put back on every
// edit (organizationRestore), and reads and live events judge the row's
// account (the organization node, rowAuthzAdmitsMode's member arm,
// AdmitSubscriptionRow).
func organizationOwnedConcept(concept string) bool {
	switch concept {
	case "v1:identity:group", "v1:identity:groupMembership":
		return true
	}
	return organizationApp(concept) != ""
}

func organizationOperator(ctx context.Context) bool {
	if goesByPlace(ctx) {
		ac, _ := auth.AccessFromContext(ctx)
		return (!ac.Unranked || ac.IsClusterOwner()) && isTheOwner(ctx)
	}
	ac, _ := auth.AccessFromContext(ctx)
	return ac != nil && (ac.Unranked && ac.IsClusterOwner() || auth.IsClusterOperator(ac.Role))
}

// accountsStaff is who views and manages EVERY organization's account row:
// developer rank and up among cluster operators. Without it,
// v1:accounts:account's rankVisible tier would bind every operator, so an
// owner-created account would be invisible to a developer: an accounts list
// would skip it, and every as-the-caller account read would answer
// "organization is not active or accessible".
//
// IsClusterOperator is the scoped-role fence: a role scoped to one client's
// organization never qualifies, whatever rank its author gave it. Unranked
// actors (maintenance, seeds, borrowed authority) are excluded so the server's
// own readers keep their tier. Admins stay bound by the tier on purpose:
// accounts staff are developers and owners. Both enforcement halves read this
// one predicate -- the RankExempt arm in SQL and the row gate in
// rowAuthzAdmitsMode -- so they cannot disagree about a row.
// Pinned by TestAScopedRoleIsNeverAccountsStaffWhateverItsRank.
func accountsStaff(ctx context.Context) bool {
	if goesByPlace(ctx) {
		ac, _ := auth.AccessFromContext(ctx)
		return !ac.Unranked && isTheOwner(ctx)
	}
	ac, _ := auth.AccessFromContext(ctx)
	floor := auth.RoleRank(auth.RoleDeveloper)
	return ac != nil && !ac.Unranked && auth.IsClusterOperator(ac.Role) && floor > 0 && auth.RoleRank(ac.Role) >= floor
}

// organizationDefaultAccountFor is the default account of an organization-owned
// create whose payload names none: the account the person signed in to when the
// context carries one (auth.SessionAccountFromContext), else
// organizationDefaultAccount's rules.
//
// WHY THE SESSION COMES FIRST (account switching). A person in several
// accounts would otherwise be refused organization_required because nothing
// says which one they mean. Their session does, and the person chose it. Only
// the DEFAULT changes: the account picked here goes
// through exactly the membership, app, data-verb and active-account checks a
// named account does (validateOrganizationOwnership, below), so a stale or
// foreign binding is refused there, never trusted here. A session bound to no
// account (empty Account) says nothing and falls through, so a person in no
// account meets organizationDefaultAccount's rules. The binding answers only
// for the person it was made for, so borrowed authority never inherits it.
//
// unread is a read behind scope that failed. One of the person's accounts may be
// missing from it then, so none is offered, and they are not told to choose
// either: they are told to try again (unreadRefusal). The session's account and an
// operator's default do not go by scope.
func organizationDefaultAccountFor(ctx context.Context, operator bool, scope *accountScope, unread error) (string, error) {
	if goesByPlace(ctx) {
		return primaryAccountBareId(), nil
	}
	if session, bound := auth.SessionAccountFromContext(ctx); bound && session.Account != "" {
		return BareShortId(session.Account), nil
	}
	if unread != nil && !operator {
		return "", unreadRefusal(ctx, "organization_unavailable", "which organizations you are in", unread)
	}
	return organizationDefaultAccount(operator, scope)
}

// Operators default to the cluster's own organization. Other defaults resolve
// from current shared memberships; multiple memberships require a choice.
// Callers holding a context use organizationDefaultAccountFor, which asks the
// session's account first.
func organizationDefaultAccount(operator bool, scope *accountScope) (string, error) {
	if operator {
		return BareShortId(selfAccountId), nil
	}
	choices := map[string]bool{}
	if scope != nil {
		for id := range scope.accounts {
			choices[BareShortId(id)] = true
		}
	}
	if len(choices) == 1 {
		for id := range choices {
			return id, nil
		}
	}
	return "", fmt.Errorf("organization_required: select one of your authorized organizations")
}

func (e *MemQLEngine) validateOrganizationOwnership(ctx context.Context, concept string, payload map[string]any, existed bool) error {
	if concept == conceptAccountsAccount || concept == conceptIdentityGroup || concept == conceptIdentityGroupMembership {
		ac, _ := auth.AccessFromContext(ctx)
		if organizationOperator(ctx) || (ac != nil && ac.Synthetic && auth.OriginFromContext(ctx).IsInternal()) {
			return nil
		}
		return fmt.Errorf("organization_forbidden: organization and membership changes require their governed management actions")
	}
	if !organizationOwnedConcept(concept) {
		return nil
	}
	// Server writers copy attribution from their authoritative parent, and
	// maintenance writes must stay possible on rows not yet attributed.
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil {
		return fmt.Errorf("organization_forbidden: this write has no authenticated actor")
	}
	if ac.Synthetic {
		return nil
	}
	account, _ := payload["accountId"].(string)
	account = strings.TrimSpace(account)
	asking, failures := auth.ContextHearingReadFailures(ctx)
	scope := e.accountScopeFor(asking)
	// A person the client boundary judges, whose account scope is their
	// allowed set.
	judged := e.humanContentOperator(asking)
	unread := failures.Err()
	auth.NoteReadFailure(ctx, unread)
	if account == "" {
		if existed {
			return fmt.Errorf("organization_required: attribute this existing record before changing it")
		}
		// A JUDGED PERSON WHOSE CONTEXT IS NOT AN OPERATOR'S is offered no
		// default, so the write meets organization_required. Two shapes reach
		// here:
		//   - their borrowed authority (Unranked, a writer stand-in);
		//   - a writer actor the server built for them (no Unranked flag and no
		//     sign-in mark), even with exactly one membership. No caller builds
		//     such an actor and creates an organization row without naming its
		//     account, so the refusal stays: a future caller must name the
		//     account.
		// Offering a default from the boundary's allowed set instead would file
		// the row under the primary account whenever the set held nothing else
		// and refuse it whenever it held a client account too: one person's
		// writes decided by where they happen to be placed. Work run in a
		// person's name says which account it is for. An operator's own session
		// keeps defaulting to the primary account.
		if judged && !organizationOperator(ctx) {
			scope = nil
		}
		var err error
		account, err = organizationDefaultAccountFor(ctx, organizationOperator(ctx), scope, unread)
		if err != nil {
			return err
		}
	}
	// THE CLIENT BOUNDARY ON THE ORGANIZATION-OWNED KINDS. An organization
	// operator does not pass here on their role alone, or primary staff could
	// file rows in, and move rows into, client accounts that had not added
	// them. A judged person, operator or not, must be in the account
	// (MayAccessAccountContent: their allowed set, with the account their work
	// is marked for). An operator the boundary does not judge (the cluster
	// acting, the operator credential) passes, and anybody else is asked their
	// account scope. The call's origin is not asked: internal origin does not
	// make the actor somebody else.
	if (!organizationOperator(ctx) || judged) && !e.MayAccessAccountContent(ctx, account) {
		return fmt.Errorf("organization_forbidden: you are not a member of the selected organization")
	}
	if resource := organizationApp(concept); resource != "" && !organizationOperator(ctx) && !e.organizationAppAllows(ctx, account, resource) {
		return fmt.Errorf("organization_forbidden: this app is not available to you in this organization")
	}
	verb := auth.VerbCreate
	if existed {
		verb = auth.VerbUpdate
	}
	if auth.PlacesDecide() {
		// A place or a tick that could not be read refuses, and is said to be that.
		if err := e.refuseOutsideOfApp(ctx, account, verb, organizationApp(concept)); err != nil {
			return err
		}
	}
	readable := e.OrganizationCapable(ctx, account, auth.VerbRead, auth.ResourceData)
	if !readable || !e.OrganizationCapable(ctx, account, verb, auth.ResourceData) {
		// A VIEWER IS TOLD SO. A judged person's data verbs in a
		// client account are the role the account gave them, and a Viewer's is
		// read alone, so this verb refuses a Viewer's NEW row before the
		// placement rule (validateContentPlacement, after the stamp) is
		// reached, while the same Viewer's edit of a stored row is refused by
		// the write guard with ErrClientAccountViewer. One person, one reason,
		// one sentence. Only the wording changes, and only when the account
		// lets the person read and their place there does not change its data
		// (contentRoleWrites, the write rules' own test, and viewerRefusal for
		// whoever the boundary does not judge): a refusal a denied read makes,
		// and every other one, keep this sentence.
		if readable && judged && !e.contentRoleWrites(ctx, account) {
			return ErrClientAccountViewer
		}
		if readable {
			if err := e.viewerRefusal(ctx, verb, account); err != nil {
				return err
			}
		}
		return fmt.Errorf("organization_forbidden: this organization does not permit the requested data change")
	}
	// An authorized spelling must still name an active account. A dangling
	// membership or a forged id must not create unattached organization work.
	db := e.database()
	if db == nil {
		return fmt.Errorf("organization_unavailable: account registry cannot be read")
	}
	var rows []memorynodes.MemoryNode
	err := db.NewSelect().Model(&rows).Where("concept = ?", conceptAccountsAccount).
		Where("id IN (?)", bun.In([]string{account, BareShortId(account), conceptAccountsAccount + ":" + BareShortId(account)})).OrderExpr(`"createdAt" DESC`).Limit(1).Scan(ctx)
	if err != nil {
		return fmt.Errorf("organization_unavailable: %w", err)
	}
	if len(rows) == 0 {
		return fmt.Errorf("organization_not_found: select an existing organization")
	}
	row := accountRowPayload(rows[0])
	if row == nil || row["status"] == "archived" || row["status"] == "deleted" {
		return fmt.Errorf("organization_inactive: select an active organization")
	}
	payload["accountId"] = conceptAccountsAccount + ":" + BareShortId(account)
	return e.validateOrganizationReferences(ctx, concept, payload, account)
}

// refuseOutsideOfApp refuses somebody who goes by their place to write a row of an app in this
// account: without the right to write data there, and in an action of another app.
func (e *MemQLEngine) refuseOutsideOfApp(ctx context.Context, account, verb, resource string) error {
	asking, failures := auth.ContextHearingReadFailures(ctx)
	may := !goesByPlace(asking) || e.OrganizationCapable(asking, account, verb, auth.ResourceData) && writesInApp(asking, resource)
	unread := failures.Err()
	auth.NoteReadFailure(ctx, unread)
	switch {
	case may:
		return nil
	case unread != nil:
		return unreadRefusal(ctx, "organization_unavailable", "what you may do in this organization", unread)
	}
	return fmt.Errorf("organization_forbidden: this change belongs to an action of the app, or to the Owner")
}

// Related organization-owned records must agree even for an operator who may
// read both. Otherwise a row of one organization could point at another's.
func organizationReferences(concept string) map[string]string {
	switch concept {
	case "v1:identity:groupMembership":
		return map[string]string{"groupId": "v1:identity:group"}
	}
	return nil
}

func (e *MemQLEngine) validateOrganizationReferences(ctx context.Context, concept string, payload map[string]any, account string) error {
	for field, parentConcept := range organizationReferences(concept) {
		id, _ := payload[field].(string)
		if strings.TrimSpace(id) == "" {
			continue
		}
		var rows []memorynodes.MemoryNode
		err := e.database().NewSelect().Model(&rows).Where("concept = ?", parentConcept).
			Where("id IN (?)", bun.In([]string{id, BareShortId(id), parentConcept + ":" + BareShortId(id)})).
			OrderExpr(`"createdAt" DESC`).Limit(1).Scan(ctx)
		if err != nil {
			return fmt.Errorf("organization_unavailable: %w", err)
		}
		if len(rows) == 0 {
			return fmt.Errorf("organization_reference: %s is unavailable", field)
		}
		parent := accountRowPayload(rows[0])
		parentAccount, _ := parent["accountId"].(string)
		if !organizationAccountsAgree(account, parentAccount) {
			return fmt.Errorf("organization_mismatch: %s must belong to the same organization", field)
		}
	}
	return nil
}

func organizationAccountsAgree(account, parent string) bool {
	return strings.TrimSpace(account) != "" && strings.TrimSpace(parent) != "" && BareShortId(account) == BareShortId(parent)
}

// Group grants attached to another organization do not change this one's
// app decision. Untied groups and direct user grants remain global by design.
func (e *MemQLEngine) organizationAppAllows(ctx context.Context, account, resource string) bool {
	return e.organizationCapabilityAllows(ctx, account, auth.VerbRead, resource)
}

// OrganizationCapable resolves an action's current authority in its target
// organization, including borrowed identities and organization group
// grants. Callers must still resolve and authorize the resource itself. An
// empty account supports existing private rows and conveys no membership.
//
// Where places decide it answers for the account that work in a person's name was stated to be
// for (filedUnder), a right to read included, though that opens none of the account's rows to
// a read: the check of a write asks for the right to read first (validateOrganizationOwnership,
// GuardedWrite). Which rows a read shows is the account scope's to say.
func (e *MemQLEngine) OrganizationCapable(ctx context.Context, account string, verb, resource string) bool {
	return e.organizationDecision(ctx, account, verb, resource).Held
}

// organizationDecision is OrganizationCapable with its provenance: the same
// rule, reporting which level answered and who at it. OrganizationCapable is
// this function's Held field and nothing else, so the action guards and the
// operator's read of somebody's access (ResolveOrganizationDecisionsFor)
// cannot disagree about one person in one organization.
func (e *MemQLEngine) organizationDecision(ctx context.Context, account string, verb, resource string) auth.Decision {
	// THE CLIENT BOUNDARY, FIRST. A person it judges holds nothing in a client
	// account outside their allowed set, whatever their role or grants say, and
	// the decision is BARRED rather than unheld: no grant lifts it, the
	// cluster-owner role does not, and internal origin is not asked, because
	// the person decided about is the same whoever's code asks. Every caller of
	// OrganizationCapable (the action guards, the organization rules in this
	// file) gets the boundary from this one place, so a person's own session
	// and their borrowed work give one answer about such an account. The
	// primary account and no account are answered below.
	if e.humanContentOperator(ctx) && strings.TrimSpace(account) != "" &&
		!(BareShortId(account) == "self" && resource == "app:interface" && verb == auth.VerbRead) &&
		!e.MayAccessAccountContent(ctx, account) {
		return auth.Decision{Verb: verb, Resource: resource, Source: auth.SourceRole, Barred: true}
	}
	if strings.TrimSpace(account) != "" && !organizationOperator(ctx) {
		scope := e.accountScopeFor(ctx)
		if (scope == nil || !scope.admits(account)) && !writesIn(ctx, account) {
			return auth.Decision{Verb: verb, Resource: resource, Source: auth.SourceRole}
		}
	}
	return e.organizationCapabilityDecision(ctx, account, verb, resource)
}

func (e *MemQLEngine) organizationCapabilityAllows(ctx context.Context, account string, verb, resource string) bool {
	return e.organizationCapabilityDecision(ctx, account, verb, resource).Held
}

// organizationCapabilityDecision is organizationCapabilityAllows with its
// provenance, for organizationDecision's reason.
func (e *MemQLEngine) organizationCapabilityDecision(ctx context.Context, account string, verb, resource string) auth.Decision {
	if resource == "" {
		return auth.Decision{Verb: verb, Resource: resource, Held: true, Source: auth.SourceRole}
	}
	refused := auth.Decision{Verb: verb, Resource: resource, Source: auth.SourceRole}
	subject, ok := auth.SubjectFromContext(ctx)
	if !ok {
		return refused
	}
	if subject.GoesByPlace() {
		if !inTheOrganization(account) && !writesIn(ctx, account) && !isTheOwner(ctx) {
			return refused
		}
		subject.Account = BareShortId(account)
		return auth.DecideFor(ctx, subject, verb, resource)
	}
	if subject.Unranked {
		ac, _ := auth.AccessFromContext(ctx)
		if ac == nil || ac.Synthetic {
			return auth.DecideFor(ctx, subject, verb, resource)
		}
		role, found := e.organizationUserRole(ctx, subject.UserId)
		if !found {
			return refused
		}
		subject.Role = role
		// What the server does in a person's name writes their data where places decide
		// (auth.WritesOutsideActions), so there the subject still says that it is that.
		subject.Unranked = auth.PlacesDecide()
	}
	if resource == auth.ResourceData && strings.TrimSpace(account) == "" && auth.RoleAccountScope(subject.Role) != "" {
		// An organization role lending its data verbs to data no
		// organization owns: a limit on the role, which no grant lifts.
		refused.SourceId = strings.ToLower(strings.TrimSpace(string(subject.Role)))
		refused.Barred = true
		return refused
	}
	if e != nil {
		// The decision is about THIS account, and the subject says so. Inside
		// its account a group binds every member, primary staff included: a
		// deny on a client's group is how the client keeps a person out of its
		// organization's data. So the resolver does not ask which groups bind
		// (auth.GroupBindingSource asks that only for the cluster, where a
		// client's group must not follow a primary person). Set together with
		// the narrowing below, never apart from it: a subject that names an
		// account carries that account's groups and the groups of no account
		// and nothing more, which is why every one of them may bind.
		// An empty account is the targetless decision and stays one about the
		// cluster.
		subject.Account = BareShortId(account)
		memberships := e.membershipsFor(ctx, subject.UserId)
		subject.GroupIds, subject.GroupsUnread = nil, memberships.unread
		for _, group := range memberships.groupIds {
			groupAccount := memberships.groupAccounts[BareShortId(group)]
			if groupAccount == "" || groupAccount == BareShortId(account) {
				subject.GroupIds = append(subject.GroupIds, group)
			}
		}
	}
	d := auth.DecideFor(ctx, subject, verb, resource)
	// Of the role of somebody who only looks no more counts than a viewer's role holds too.
	// Asked last, and only where the role is what gives it: a grant stands, and a no stays one.
	if d.Held && d.Source == auth.SourceRole && verb != auth.VerbRead && e.looksOnly(ctx, account) {
		subject.Role = auth.RoleReader
		d.Held = auth.CapableFor(ctx, subject, verb, resource)
	}
	decided := e.accountHierarchyDecision(ctx, account, subject, d)
	if resource == auth.ResourceData && verb != auth.VerbRead && subject.GoesByPlace() {
		// A role in an account takes this right away, and gives it to nobody.
		decided.Held = decided.Held && d.Held
	}
	return decided
}

func organizationReadAllowsRow(ctx context.Context, account, resource string) bool {
	memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	var engine *MemQLEngine
	if memo != nil {
		engine = memo.engine
	}
	return engine.organizationReadAllows(ctx, account, resource)
}

// GlobalDataCapable is the targetless transport decision. Organization-bound
// groups and roles cannot lend their authority to unrelated personal data.
// Unknown roles retain the transport's existing reader fallback.
func (e *MemQLEngine) GlobalDataCapable(ctx context.Context, verb string) bool {
	ac, _ := auth.AccessFromContext(ctx)
	normalized := auth.AccessContext{Role: auth.RoleReader}
	if ac != nil {
		normalized = *ac
	}
	normalized.Role = auth.Role(strings.ToLower(strings.TrimSpace(string(normalized.Role))))
	if !auth.IsValidRole(normalized.Role) {
		normalized.Role = auth.RoleReader
	}
	return e.organizationCapabilityAllows(auth.ContextWithAccess(ctx, &normalized), "", verb, auth.ResourceData)
}

// organizationReadAllows is the read decision for one organization's rows:
// the global data decision for a row of no organization and for an
// organization operator, and the decision about that organization otherwise.
//
// A person the client boundary judges is answered per organization for a
// CLIENT account, operator role or not, because the SQL half
// (accountScopeComparisonBase) and the row gate (organizationReadAllowsRow)
// both ask this function about the accounts in that person's scope, and a
// client's rows are its data. The primary account keeps the global answer: it
// is the account primary staff work in. A borrowed person is no organization
// operator and takes the per-organization path.
func (e *MemQLEngine) organizationReadAllows(ctx context.Context, account, resource string) bool {
	if goesByPlace(ctx) {
		return e.placeReads(ctx, account, resource)
	}
	if strings.TrimSpace(account) == "" || (organizationOperator(ctx) && (!e.humanContentOperator(ctx) || BareShortId(account) == primaryAccountBareId())) {
		return e.GlobalDataCapable(ctx, auth.VerbRead)
	}
	return e.organizationCapabilityAllows(ctx, account, auth.VerbRead, auth.ResourceData) && e.organizationAppAllows(ctx, account, resource)
}

// organizationReadsKind is organizationReadAllows for the rows of a kind in a read. A kind
// that says who reads it is not asked about here: shownRule stands beside.
func (e *MemQLEngine) organizationReadsKind(ctx context.Context, account, concept string) bool {
	return saysWhoReads(ctx, concept) || e.organizationReadAllows(ctx, account, organizationApp(concept))
}

// Borrowed authority is a real person whose role is intentionally not copied
// onto the borrowing context. Re-read it at the receiver before resolving app grants;
// the synthetic writer rung is attribution, not their current permission.
//
// READ ONCE PER REQUEST, through the client boundary's memo of the same read
// (contentIdentityRole). Both are storedUserRole, and they answer its three
// misses alike: a failed read, no row and an inactive person (or a role the
// catalog does not know) are each "no role" here and each refused by every
// caller. So the two are one read, and a borrowed person the boundary judges
// is not read again for each organization decision of the request. A failed
// read is kept for the rest of the request, as the boundary keeps it, so one
// request never answers a person two ways.
func (e *MemQLEngine) organizationUserRole(ctx context.Context, userID string) (auth.Role, bool) {
	role, found, err := e.contentIdentityRole(ctx, userID)
	if err != nil {
		return "", false
	}
	return role, found
}

// storedUserRole is organizationUserRole with its read failure told apart from
// "no such person": found is false for no row, an inactive or deleted person
// or a role the cluster does not know, and err is set only when the read
// itself failed. An access check needs the difference: a failed read must
// reach the client as "unknown", which lets the person in, never as "not an
// owner".
// Under accountAuthorityLock it reads on the lock holder's transaction
// (authorityReader, authority_tx.go says why).
func (e *MemQLEngine) storedUserRole(ctx context.Context, userID string) (auth.Role, bool, error) {
	return e.storedRoleOf(ctx, userID, false)
}

// storedRoleOf is storedUserRole, which with anyState finds an inactive person's
// role as well (MayManageClientPerson).
func (e *MemQLEngine) storedRoleOf(ctx context.Context, userID string, anyState bool) (auth.Role, bool, error) {
	if auth.PlacesDecide() && !anyState {
		standing, err := e.readStanding(ctx, BareShortId(userID))
		return standing.Place.Role(), standing.Place != auth.PlaceNone, err
	}
	row, err := e.storedPerson(ctx, userID, anyState)
	if row == nil || err != nil {
		return "", false, err
	}
	role := auth.StoredRole(row)
	if anyState {
		role = auth.StoredRoleInAnyState(row)
	}
	if !auth.IsValidRole(role) {
		return "", false, nil
	}
	return role, true, nil
}

// storedPerson is a person's row as it is stored, nil for no row and, without anyState, for
// somebody inactive or deleted.
func (e *MemQLEngine) storedPerson(ctx context.Context, userID string, anyState bool) (map[string]any, error) {
	q := e.authorityReader(ctx)
	if q == nil {
		// No database to ask is a failed read, not "no such person": an owner
		// must not read as not-an-owner during boot or a disconnection.
		return nil, errors.New("the principal table is not available")
	}
	var rows []memorynodes.MemoryNode
	err := q.NewSelect().Model(&rows).Where("concept = ?", conceptIdentityUser).
		Where("id IN (?)", bun.In([]string{userID, BareShortId(userID), conceptIdentityUser + ":" + BareShortId(userID)})).OrderExpr(`"createdAt" DESC`).Limit(1).Scan(ctx)
	if err != nil || len(rows) != 1 {
		return nil, err
	}
	row := accountRowPayload(rows[0])
	if row == nil || !anyState && (row["active"] == false || row["status"] == "deleted") {
		return nil, nil
	}
	return row, nil
}

// ErrOrganizationRowForbidden is the refusal of a write to a row that exists in
// an organization the caller may not change. It is an exported value so that a
// caller can recognise it with errors.Is and say it in words of its own, which
// the text of an error is not a contract for. A create under an id that a row in
// another organization already holds meets it too: the write is judged as the
// update of the existing row it would be.
var ErrOrganizationRowForbidden = errors.New("organization_forbidden: you cannot change data in the existing organization")

// A record with dependent organization work cannot be retagged behind that
// work's back. Unchanged attribution skips the dependent-row scan. A caller
// authorized in both organizations can move an unused draft; moving history
// requires an explicit coordinated migration.
func (e *MemQLEngine) validateOrganizationTransfer(ctx context.Context, concept, id string, prior, delta map[string]any) error {
	if !organizationOwnedConcept(concept) {
		return nil
	}
	ac, _ := auth.AccessFromContext(ctx)
	synthetic := ac != nil && ac.Synthetic
	old, _ := prior["accountId"].(string)
	// A move requires write authority in the source as well as the target.
	// Otherwise membership in both accounts plus a target-only grant could
	// take a row out of an organization the caller may only read.
	if !synthetic && !e.OrganizationCapable(ctx, old, auth.VerbUpdate, auth.ResourceData) {
		return ErrOrganizationRowForbidden
	}
	// A key that is PRESENT is a change whenever its normalized value differs
	// from the stored one, a null or a value that is not a string included: the
	// read-merge stores a delta key as given, so such a key clears the
	// organization as surely as an empty string does, and reading it as 'no
	// change' would let a clear skip the check below.
	rawNext, hasKey := delta["accountId"]
	next, isString := rawNext.(string)
	if !hasKey || BareShortId(next) == BareShortId(old) {
		return nil
	}
	if synthetic {
		return nil
	}
	// The dependent-record scan below reads a string organization only. A key
	// that is not a string is left to the schema's type check and to the
	// ownership rule that stop it later: widening the scan to it would change
	// which refusal a person sees for the other dependents, and is a decision
	// of its own.
	if !isString {
		return nil
	}
	db := e.database()
	if db == nil {
		return fmt.Errorf("organization_unavailable: dependent records cannot be checked")
	}
	for _, childConcept := range []string{conceptAccountsAccount, "v1:identity:groupMembership"} {
		for field, parent := range organizationReferences(childConcept) {
			if parent != concept {
				continue
			}
			var rows []memorynodes.MemoryNode
			if err := db.NewSelect().Model(&rows).DistinctOn("id").Where("concept = ?", childConcept).OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
				return fmt.Errorf("organization_unavailable: %w", err)
			}
			for _, row := range rows {
				payload := accountRowPayload(row)
				if BareShortId(stringFromAny(payload[field])) != BareShortId(id) {
					continue
				}
				childAccount := stringFromAny(payload["accountId"])
				if childConcept == conceptAccountsAccount {
					childAccount = row.ID
				}
				if BareShortId(childAccount) != BareShortId(next) {
					return fmt.Errorf("organization_transfer_refused: related records still belong to the existing organization")
				}
			}
		}
	}
	return nil
}

// Result caching must observe app grants as well as membership. Otherwise a
// denial on another replica can leave a previously cached row readable.
//
// A person the client boundary judges does not take the operator's constant:
// their organization rows are decided per account (organizationReadAllows),
// so their key carries a decision per account in their scope, and their
// account access facts (accountAccessFingerprint: the role each client account
// gave them, and each account's access revision). Being added to an account,
// removed from it or given another role there changes what they may read
// without changing who they are, and must not be answered from the entry
// cached before.
//
// A person with developer peers (developerPeerOwners) carries the same facts.
// The row gate hides a peer's rows from them, so a colleague made a Developer
// in one of their accounts, or no longer one, changes what they may read
// without changing who they are. Their key carries the peers, the accounts
// they own and each account's access revision (accountAccessFingerprint), and
// one whose peers cannot be resolved carries that too. Nobody else's key
// changes.
func (e *MemQLEngine) organizationAuthorizationFingerprint(ctx context.Context) string {
	judged := e.humanContentOperator(ctx)
	if organizationOperator(ctx) && !judged {
		return fmt.Sprintf("operator/read/%t", e.GlobalDataCapable(ctx, auth.VerbRead))
	}
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil {
		return "anonymous"
	}
	scope := e.accountScopeFor(ctx)
	decisions := map[string]struct{}{fmt.Sprintf("global/read/%t", e.GlobalDataCapable(ctx, auth.VerbRead)): {}}
	peers, peersValid := e.developerPeerOwners(ctx)
	if judged || !peersValid || len(peers) > 0 {
		decisions["access/"+e.accountAccessFingerprint(ctx)] = struct{}{}
	}
	resources := append(organizationReadResources(), auth.ResourceData)
	if scope != nil {
		if scope.everyAccount {
			for _, resource := range resources {
				decisions[fmt.Sprintf("every/%s/%t", resource, e.organizationAppAllows(ctx, "", resource))] = struct{}{}
			}
		}
		// The scope holds both spellings of each account (addAccountSpellings),
		// and both ask the same decisions: each bare id is asked once.
		bareAccounts := map[string]struct{}{}
		for account := range scope.accounts {
			bareAccounts[BareShortId(account)] = struct{}{}
		}
		for bare := range bareAccounts {
			for _, resource := range resources {
				decisions[fmt.Sprintf("%s/%s/%t", bare, resource, e.organizationAppAllows(ctx, bare, resource))] = struct{}{}
			}
		}
	}
	return fingerprintAccountSet(ac.UserId, decisions)
}

// HasOrganizationBoundary reports product resources whose reads and writes
// enforce account membership in addition to their declared row authorization.
func HasOrganizationBoundary(concept string) bool {
	return concept == conceptAccountsAccount || organizationOwnedConcept(concept)
}
