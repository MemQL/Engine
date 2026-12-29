package memql

// Account access is a transaction boundary, not an orchestration workflow.
// Every decision and append uses the same connection and lock as ordinary
// identity writes. A stale screen cannot overwrite a newer access decision.
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
	"github.com/uptrace/bun"
)

const conceptAccount = "v1:accounts:account"

type accountAccessState struct {
	account                memorynodes.MemoryNode
	users, groups, members map[string]memorynodes.MemoryNode
	grants                 []memorynodes.MemoryNode
	invitations            map[string]memorynodes.MemoryNode

	belongs map[string]auth.Belonging // what members says, once somebody asked (belongsTo)
}

// storedRole is the role that somebody has by their row and, where places decide, by their
// memberships (auth.PlaceIn).
func (s *accountAccessState) storedRole(userID string) auth.Role {
	user := accountRowPayload(s.users[BareShortId(userID)])
	if !auth.PlacesDecide() {
		return auth.StoredRole(user)
	}
	return auth.PlaceIn(user, s.belongsTo(userID)).Role()
}

func (s *accountAccessState) belongsTo(userID string) auth.Belonging {
	if s.belongs == nil {
		s.belongs = belongings(slices.Collect(maps.Values(s.members)))
	}
	return s.belongs[BareShortId(userID)]
}

// errAccountUnavailable is loadAccountAccess's answer for an account that is
// missing or not active. A sentinel so a caller decides with errors.Is rather
// than by the text (the client boundary pass waits when the primary account's
// row is not there yet, and fails on any other error).
var errAccountUnavailable = errors.New("account_unavailable: this account is not active")

// CodeAccountAccessUnavailable is what accountAccess and the preview of an owner change
// answer with when something behind their answer could not be read, and a change of an
// account on a node that has no database. A client keys its own words on it.
const CodeAccountAccessUnavailable = "account_access_unavailable"

// accountUnread is that answer (unreadRefusal). Whether the caller may be told of the account
// was not found out, so it says nothing of that.
func accountUnread(caller context.Context, why error) error {
	return unreadRefusal(caller, CodeAccountAccessUnavailable, "the account", why)
}

// accountRule holds what a rule said to whoever asks about an account (refuse). Any other error
// of theirs is a read that failed.
type accountRule struct{ said error }

func (r *accountRule) refuse(why error) error {
	r.said = why
	return why
}

// answer is an error of such an ask as whoever called hears it: a rule's words as they are, and
// of a read that failed that the account could not be read just now (accountUnread).
func (r *accountRule) answer(caller context.Context, err error) error {
	if r.said != nil {
		return err
	}
	return accountUnread(caller, err)
}

// errNoAccountDatabase is why a node with no database reads no account.
var errNoAccountDatabase = errors.New("this node has no database")

// Only the reduced, authorized roster is returned by accountAccessBuiltin.
func loadAccountAccess(ctx context.Context, db bun.IDB, accountID string) (*accountAccessState, error) {
	account, found, err := authorityRow(ctx, db, conceptAccount, accountID)
	if err != nil {
		return nil, err
	}
	if !found || stringFromAny(accountRowPayload(account)["status"]) != "active" {
		return nil, errAccountUnavailable
	}
	s := &accountAccessState{account: account, users: map[string]memorynodes.MemoryNode{}, groups: map[string]memorynodes.MemoryNode{}, members: map[string]memorynodes.MemoryNode{}, invitations: map[string]memorynodes.MemoryNode{}}
	for _, entry := range []struct {
		concept string
		into    map[string]memorynodes.MemoryNode
	}{
		{conceptIdentityUser, s.users}, {conceptIdentityGroup, s.groups}, {conceptIdentityGroupMembership, s.members}, {"v1:identity:invitation", s.invitations},
	} {
		rows, err := authorityRows(ctx, db, entry.concept)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			entry.into[BareShortId(row.ID)] = row
		}
	}
	s.grants, err = authorityRows(ctx, db, "v1:rbac:grant")
	return s, err
}

func (s *accountAccessState) owner() string {
	if auth.PlacesDecide() && BareShortId(s.account.ID) == "self" {
		return s.instanceOwner()
	}
	owner := BareShortId(stringFromAny(accountRowPayload(s.account)["ownerUserId"]))
	if owner != "" || BareShortId(s.account.ID) != "self" || s.split() {
		return owner
	}
	// A self row may carry no owner attribution. Resolve only one
	// unambiguous active owner; never guess from an email/contact/name.
	for uid, user := range s.users {
		p := accountRowPayload(user)
		if activeAuthorityUser(p) && auth.StoredRole(p) == auth.RoleOwner {
			if owner != "" {
				return ""
			}
			owner = uid
		}
	}
	return owner
}

func (s *accountAccessState) member(userID string) (memorynodes.MemoryNode, bool) {
	userID = BareShortId(userID)
	group := accountRowPayload(s.groups["acct-"+BareShortId(s.account.ID)])
	if group["status"] != "active" || group["kind"] != "account" || BareShortId(stringFromAny(group["accountId"])) != BareShortId(s.account.ID) {
		return memorynodes.MemoryNode{}, false
	}
	for _, row := range s.members {
		p := accountRowPayload(row)
		if BareShortId(stringFromAny(p["groupId"])) == "acct-"+BareShortId(s.account.ID) && BareShortId(stringFromAny(p["userId"])) == userID && p["status"] == "active" {
			return row, true
		}
	}
	return memorynodes.MemoryNode{}, false
}

func accountRoleForClusterRole(role string) auth.AccountRole {
	switch role {
	case "owner":
		return auth.AccountOwner
	case "developer":
		return auth.AccountDeveloper
	case "admin":
		return auth.AccountAdmin
	case string(auth.RoleManager):
		if auth.PlacesDecide() {
			return auth.AccountAdmin
		}
		return auth.AccountViewer
	case "user", "writer", "member":
		return auth.AccountMember
	default:
		return auth.AccountViewer
	}
}

// role is the role this account gives a person, "" for none: the one answer
// every decision about the account's people asks (the gate, the roster, the
// members rule, the app decisions).
//
// ON A CLIENT ACCOUNT IT IS inAccount, the role the account itself gave, not
// rowRole, which counts any active membership of the account's group whoever
// wrote it; for a primary person that would make a row written from outside
// the account a role inside it, which is exactly what the account never
// consented to. For a client's own person the two answer alike.
//
// On the primary account cluster roles keep their meaning while its ownership is
// not separate, and the answer is rowRole.
func (s *accountAccessState) role(userID string) auth.AccountRole {
	if BareShortId(s.account.ID) != "self" {
		return s.inAccount(userID)
	}
	return s.rowRole(userID)
}

// rowRole is what the account's rows say about a person without asking who
// wrote them: the Owner by the account's owner reference, on the primary
// account the person's cluster role, and otherwise the role of any active
// membership of the account's own group. It answers for the primary account
// only (role).
//
// A MEMBERSHIP OF THE PRIMARY ACCOUNT SAYS THAT SOMEBODY BELONGS, not what
// they are. While its ownership is not separate a place there is the person's
// cluster role, which the people page changes too, so the role is read from
// their own row, an operator's with a membership or without. The role a
// membership names there is the one that was given last with a place.
func (s *accountAccessState) rowRole(userID string) auth.AccountRole {
	userID = BareShortId(userID)
	user, exists := s.users[userID]
	if !exists || !activeAuthorityUser(accountRowPayload(user)) {
		return ""
	}
	if userID == s.owner() {
		return auth.AccountOwner
	}
	if !s.split() && BareShortId(s.account.ID) == "self" {
		// Client roles never change identity:user.role or acquire cluster
		// capabilities.
		role := s.storedRole(userID)
		if auth.PlacesDecide() {
			if role == "" {
				return ""
			}
		} else if !auth.IsClusterOperator(role) {
			if _, belongs := s.member(userID); !belongs {
				return ""
			}
		}
		return accountRoleForClusterRole(string(role))
	}
	row, _ := s.member(userID)
	if s.operator(userID) {
		return approvedPrimaryRole(accountRowPayload(row), userID)
	}
	return writtenPrimaryRole(accountRowPayload(s.account), accountRowPayload(row), userID, auth.StoredRole(accountRowPayload(user)))
}

func (s *accountAccessState) clusterOwner(userID string) bool {
	u, ok := s.users[BareShortId(userID)]
	p := accountRowPayload(u)
	return ok && activeAuthorityUser(p) && auth.StoredRole(p) == auth.RoleOwner
}

// staff is cluster developer rank and above, cluster-wide (not a role scoped to
// one account). It gives no standing place in a client account: nobody
// manages a client account's people from outside it. What staff decides is
// setting a client account's app list (assignsApps), bringing a person who is
// not cluster staff into a client account they manage from inside it
// (placesNewMembers), and the peer rule on the primary account.
func (s *accountAccessState) staff(userID string) bool {
	u, ok := s.users[BareShortId(userID)]
	p := accountRowPayload(u)
	role := s.storedRole(userID)
	// The zero-rank guard mirrors IsClusterOperator: a catalog without an active
	// developer role must not make every unranked person staff (0 >= 0).
	return ok && activeAuthorityUser(p) && auth.RoleAccountScope(role) == "" && auth.RoleRank(auth.RoleDeveloper) > 0 && auth.RoleRank(role) >= auth.RoleRank(auth.RoleDeveloper)
}

// operator is "primary staff": an active person whose STORED role is unscoped
// and at admin rank or above (auth.IsClusterOperator). It is wider than
// staff(), which starts at developer. The cluster acting for itself is never
// a row here, so it is never an operator.
func (s *accountAccessState) operator(userID string) bool {
	u, ok := s.users[BareShortId(userID)]
	p := accountRowPayload(u)
	return ok && activeAuthorityUser(p) && auth.IsClusterOperator(s.storedRole(userID))
}

// inAccount is the one answer to "is this person in this account", with the
// role the account gave them, "" for not in it. clientAccountRoles answers the
// same from rows per request, and the two must agree. On a client account it IS
// role(). It differs from rowRole() for a primary person only: a membership row
// in a client account places them only when the account itself gave it
// (membershipPlaces), because a row written by the cluster owner or a standing
// staff role from outside records authority over the account, not the account's
// consent. On the primary account cluster roles keep their meaning, so the
// answer is role(), which there is rowRole().
//
// The place itself is decided by accountOwnGroup and membershipPlace
// (client_accounts.go), the two tests the resolver uses, so the answers
// cannot drift: the account's own group must stand, and of the rows that
// name this person in it, in either spelling of an id, the newest decides.
func (s *accountAccessState) inAccount(userID string) auth.AccountRole {
	userID = BareShortId(userID)
	user, exists := s.users[userID]
	if !exists || !activeAuthorityUser(accountRowPayload(user)) {
		return ""
	}
	if userID == s.owner() {
		return auth.AccountOwner
	}
	accountID := BareShortId(s.account.ID)
	if accountID == "self" {
		return s.role(userID)
	}
	if !accountOwnGroup(accountRowPayload(s.groups["acct-"+accountID]), accountID) {
		return ""
	}
	return membershipPlace(s.members, "acct-"+accountID, userID, s.operator(userID))
}

// placesNewMembers: who may put somebody not yet in this account into it.
//
// On the primary account, its owner alone, and whoever stands over it (manager). While its
// ownership is not separate a membership change there rewrites the person's cluster
// role, and that stays the owner's.
//
// On a client account, only one of its own managers (Admin and above by the
// role the account gave them, inAccount): adding a client account's people is
// the account's decision, so being the cluster owner or cluster staff gives
// nobody a way in from outside. Such a manager places primary staff: without
// this a client's owner would have no way to admit a primary person, and
// admission is what puts one in the account. A manager who is also the
// cluster owner or cluster staff also brings in a person from outside the
// cluster's staff, but only from inside the account; a client's own manager
// does not, because a person from outside the cluster's staff arrives through
// an invitation. A fellow primary developer is placed like any primary
// person, at a role below the actor's (MayManageAccountMember).
func (s *accountAccessState) placesNewMembers(actor, target string) bool {
	if BareShortId(s.account.ID) == "self" {
		return s.manager(actor) == auth.AccountOwner
	}
	if auth.AccountRoleRank(s.inAccount(actor)) < auth.AccountRoleRank(auth.AccountAdmin) {
		return false
	}
	return s.operator(target) || s.clusterOwner(actor) || s.staff(actor)
}

// asIfActive is the account as it stands with this person active in it. Being
// suspended makes no difference to whose place is whose to take away, and every
// answer about a person's place is one about active people.
func (s *accountAccessState) asIfActive(userID string) (*accountAccessState, error) {
	p := accountRowPayload(s.users[userID])
	// Where places decide, whoever is suspended has none (auth.PlaceOf).
	suspended := auth.PlacesDecide() && stringFromAny(p["suspendedAt"]) != ""
	if p == nil || activeAuthorityUser(p) && !suspended {
		return s, nil
	}
	p["active"], p["deleted"] = true, false
	if suspended {
		delete(p, "suspendedAt")
	}
	return s.asIfTheirRowSaid(userID, p)
}

// asIfTheirRowSaid is the account as it stands with this in a person's row.
func (s *accountAccessState) asIfTheirRowSaid(userID string, p map[string]any) (*accountAccessState, error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	row := s.users[userID]
	row.Payload = payload
	as := *s
	as.users = maps.Clone(s.users)
	as.users[userID] = row
	return &as, nil
}

// assignsApps: a client account's app list (its ceiling) is cluster staff's
// to set -- the cluster owner's and a cluster developer's. The
// primary account has no list; a client's own managers only distribute it.
func (s *accountAccessState) assignsApps(userID string) bool {
	return BareShortId(s.account.ID) != "self" && s.staff(userID)
}

// manager is the role a person manages this account's people with: on a client
// account the role the account gave them and nothing more (role, which there
// is inAccount), so a primary rank adds nothing inside a client account: the
// cluster owner does not manage a client account as its Owner, nor cluster
// staff as its Developer. On the primary account the cluster owner is its
// Owner, beside one that it has of its own (standsOverOrganization).
func (s *accountAccessState) manager(userID string) auth.AccountRole {
	if BareShortId(s.account.ID) == "self" && s.clusterOwner(userID) {
		return auth.AccountOwner
	}
	return s.role(userID)
}

// accountAsker is whoever asks about an account's people, as the gate of accountAccess and
// its answer count them (inPerson, asker).
type accountAsker struct {
	id      string
	primary bool                // they are the primary owner
	in      *accountAccessState // the account that says who they are in it
	most    auth.AccountRole    // the highest place there that counts for them
	over    bool                // they stand over it by owning the instance, which their badge does not say
}

// role is what they manage the account's people with (manager), as it stands now: a change
// that they made may have given their own place away.
func (a accountAsker) role() auth.AccountRole {
	if a.over {
		return a.most
	}
	return placeAtMost(a.in.manager(a.id), a.most)
}

// inPerson is somebody who asks in their own session: the rows say who they are. primary is
// the primary owner (primaryOwnerInTx).
func (s *accountAccessState) inPerson(actor, primary string) accountAsker {
	return accountAsker{id: actor, primary: actor == primary, in: s, most: auth.AccountOwner}
}

// asker is whoever asks on ctx, somebody who is active here.
//
// WITH A BADGE IT IS THE LOWER OF TWO THAT ASKS, whoever wears it. For the role in their row
// stands here the lower of it and the terminal's (badgeRole). Of their place it is what counts
// everywhere (callerAccountRoles), here by the rows that this transaction holds: no more than
// the terminal's own role stands for, with owning an account like a place in it, and so for
// whoever stands over the primary account by owning the instance. So a badge is told of an
// account what somebody is told in their own session who has that role and, in the account, the
// place that counts.
//
// This is about who asks. Of the people who are listed, whoever wears the badge among them,
// their own rows say what is told.
func (s *accountAccessState) asker(ctx context.Context, actor, primary string) (accountAsker, error) {
	if !auth.BadgeCredential(ctx) {
		return s.inPerson(actor, primary), nil
	}
	person, most := accountRowPayload(s.users[actor]), highestPlaceOnCall(ctx)
	if BareShortId(s.account.ID) != "self" || s.split() {
		// Whether a membership is a place goes by the role in their row: primary staff
		// need the account's approval at every terminal. On the primary account,
		// while its ownership is not separate, the role is the place.
		most = placeAtMost(s.manager(actor), most)
	}
	over := s.split() && s.clusterOwner(actor)
	theirs := s.storedRole(actor)
	person["role"] = string(badgeRole(ctx, theirs))
	if auth.PlacesDecide() && theirs != "" {
		// A badge is never more than a member, whatever place is stored.
		person["place"] = string(auth.PlaceMember)
	}
	in, err := s.asIfTheirRowSaid(actor, person)
	if err != nil {
		return accountAsker{}, err
	}
	return accountAsker{id: actor, in: in, most: most, over: over}, nil
}

// badgeRole is the role that the badge on ctx acts with: the one on the call, or its
// wearer's own, theirs, where that has been lowered since the stream began. Where
// neither is a role that a terminal lends, it is a reader's, as on the badge itself.
func badgeRole(ctx context.Context, theirs auth.Role) auth.Role {
	ac, _ := auth.AccessFromContext(ctx)
	role := auth.RoleAtMost(theirs, ac.Role)
	if !auth.UsableBadgeCeiling(role) {
		return auth.RoleReader
	}
	return role
}

func accessStrings(value any) []string {
	out := []string{}
	switch list := value.(type) {
	case []string:
		out = append(out, list...)
	case []any:
		for _, v := range list {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func accessAppMatches(apps []string, resource string) bool {
	for _, app := range apps {
		if resource == app || strings.HasPrefix(resource, app+"/") {
			return true
		}
	}
	return false
}

func normalizeAccessApps(value any) ([]string, error) {
	apps := accessStrings(value)
	if len(apps) > 100 {
		return nil, errors.New("account_apps_invalid: select at most 100 apps")
	}
	set := map[string]bool{}
	for _, app := range apps {
		if !strings.HasPrefix(app, "app:") || strings.ContainsAny(app, "* \t\r\n") || len(app) < 5 {
			return nil, errors.New("account_apps_invalid: name an app explicitly")
		}
		for _, barred := range []string{"app:cluster", "app:concepts", "app:logs", "app:setup", "app:settings"} {
			if app == barred || strings.HasPrefix(app, barred+"/") {
				return nil, errors.New("account_apps_invalid: cluster administration cannot be delegated to a client")
			}
		}
		set[app] = true
	}
	apps = apps[:0]
	for app := range set {
		apps = append(apps, app)
	}
	sort.Strings(apps)
	return apps, nil
}

// listedApps is the list of apps on the row of an account, a group or a place in one, and
// whether it has a list at all. An empty list is one, and so is a null: both open nothing,
// where no list leaves it to whatever else decides.
func listedApps(p map[string]any) ([]string, bool) {
	list, present := p["allowedApps"]
	return accessStrings(list), present
}

func (s *accountAccessState) ceiling() []string {
	if apps, listed := listedApps(accountRowPayload(s.account)); listed {
		return apps
	}
	// An account without a ceiling keeps only its explicit canonical-group
	// grants until the primary owner configures one. Absence grants nothing.
	apps := []string{}
	for _, row := range s.grants {
		p := accountRowPayload(row)
		if p["subjectKind"] == "group" && BareShortId(stringFromAny(p["subjectId"])) == "acct-"+BareShortId(s.account.ID) && p["effect"] == "allow" && boolFromAny(p["active"]) {
			resource := stringFromAny(p["resourceType"])
			if strings.HasPrefix(resource, "app:") {
				apps = append(apps, resource)
			}
		}
	}
	return apps
}

// assignedApps is the apps of this account that a person has, and whether the
// account says so of them at all.
func (s *accountAccessState) assignedApps(userID string) ([]string, bool) {
	return s.appsInPlace(userID, s.role(userID))
}

// appsInPlace is the same where their place counts as role (placeOnCall): from an
// Admin's up all that the account has, and below it what their own row and their
// groups name.
func (s *accountAccessState) appsInPlace(userID string, role auth.AccountRole) ([]string, bool) {
	if auth.AccountRoleRank(role) >= auth.AccountRoleRank(auth.AccountAdmin) {
		return s.ceiling(), true
	}
	member, found := s.member(userID)
	if !found {
		return nil, false
	}
	out, explicit := listedApps(accountRowPayload(member))
	for _, row := range s.members {
		m := accountRowPayload(row)
		if m["status"] != "active" || BareShortId(stringFromAny(m["userId"])) != BareShortId(userID) {
			continue
		}
		group := accountRowPayload(s.groups[BareShortId(stringFromAny(m["groupId"]))])
		if group["status"] == "active" && BareShortId(stringFromAny(group["accountId"])) == BareShortId(s.account.ID) {
			if apps, listed := listedApps(group); listed {
				out = append(out, apps...)
				explicit = true
			}
		}
	}
	return out, explicit
}

// The builtin returns a scoped roster, never raw identity/security records.
func (e *MemQLEngine) accountAccessBuiltin(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	return e.accountAccessOperation(ctx, args, false)
}
func (e *MemQLEngine) accountAccessUpdateBuiltin(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	return e.accountAccessOperation(ctx, args, true)
}

func (e *MemQLEngine) accountAccessOperation(ctx context.Context, args map[string]any, write bool) ([]memorynodes.MemoryNode, error) {
	ac, ok := auth.AccessFromContext(ctx)
	if !ok || ac == nil || ac.Synthetic || ac.Unranked || ac.UserId == "" {
		return nil, errors.New("account_access_refused: sign in as an account manager")
	}
	db := e.database()
	if db == nil {
		return nil, accountUnread(ctx, errNoAccountDatabase)
	}
	accountID := BareShortId(strings.TrimSpace(stringFromAny(args["accountId"])))
	if accountID == "" {
		return nil, errors.New("account_required")
	}
	if write && auth.PlacesDecide() {
		return nil, ErrUnderPermissions
	}
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var answer map[string]any
	var written []memorynodes.Node
	var rule accountRule
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		s, err := loadAccountAccess(ctx, tx, accountID)
		if errors.Is(err, errAccountUnavailable) {
			return rule.refuse(err)
		}
		if err != nil {
			return err
		}
		// Which account this is, the row says, however its id was written.
		accountID = BareShortId(s.account.ID)
		actor := BareShortId(ac.UserId)
		if !activeAuthorityUser(accountRowPayload(s.users[actor])) {
			return rule.refuse(errors.New("account_access_refused: this person is not active"))
		}
		// The primary owner, from the rows this transaction holds
		// (account_owner_change.go): the one person outside a client account
		// who sees its people and replaces its owner. Never the role on the
		// context, which a second owner-role person carries too.
		primary, err := primaryOwnerInTx(ctx, tx, s)
		if err != nil {
			return err
		}
		who, err := s.asker(ctx, actor, primary)
		if err != nil {
			return err
		}
		// WHO MAY DO WHAT HERE. An account's managers (Admin and above by the
		// role the account gave them) do everything; anybody may leave a group
		// they are in. On the primary account that is all, but that nobody hands
		// it on here, its owner included: errOwnershipPage. A client account
		// also answers primary staff who are not its managers, for the powers
		// kept outside it and nothing else: the primary owner sees its people
		// and replaces its owner (who may become the owner is
		// ownerChangeRefusal's), and a cluster developer reads and sets its app
		// list. Every other change (its people, groups, apps given to people,
		// invitations) is its managers'. The roster below gives each of the
		// kept readers only what their power needs (seesPeople).
		role := who.role()
		op := stringFromAny(args["operation"])
		leaving := write && op == "leave"
		manages := auth.AccountRoleRank(role) >= auth.AccountRoleRank(auth.AccountAdmin)
		switch {
		case auth.PlacesDecide() && accountID != "self" && !who.primary:
			return rule.refuse(errors.New("account_access_refused: who is in another organization is for the Owner to read"))
		case write && op == "transfer" && accountID == "self":
			return errOwnershipPage
		case leaving, manages:
		case accountID == "self":
			return rule.refuse(errors.New("account_access_refused: this account requires an owner, developer or admin"))
		case !write && (who.primary || who.in.assignsApps(actor)):
			// Seeing its people (the primary owner, who may replace its
			// owner); reading its app list. Every owner-role person is staff
			// and so reads the app list anyway; what each reader sees is the
			// roster's to decide (seesPeople), and only the primary owner
			// sees the people from outside.
		case write && op == "apps" && who.in.assignsApps(actor):
			// The app list is primary staff's to set.
		case write && op == "transfer" && who.primary:
			// The primary owner replaces a client account's owner at any
			// time, from outside it.
		case role != "":
			// In the account, below Admin: the primary account's refusal.
			return rule.refuse(errors.New("account_access_refused: this account requires an owner, developer or admin"))
		default:
			return rule.refuse(errors.New("account_access_refused: this client account has not added you; its owner or one of its managers can"))
		}
		if write {
			if _, present := args["revision"]; !leaving && (!present || stringFromAny(args["revision"]) != stringFromAny(accountRowPayload(s.account)["accessRevision"])) {
				return errors.New("account_access_changed: refresh before saving this change")
			}
			written, err = e.changeAccountAccess(ctx, tx, s, primary, actor, role, args)
			if err != nil {
				return err
			}
		}
		answer = s.roster(who)
		// By their own rows, so not for a badge or a program: those invite nobody.
		if roles := s.invites(actor); e.invitationPage && len(roles) > 0 && auth.MayChangeAuthority(ctx) == nil {
			answer["invites"] = roles
		}
		if leaving {
			answer = map[string]any{"accountId": accountID, "left": true}
		}
		for _, node := range written {
			if node.Concept == conceptIdentityGroup {
				answer["groupId"] = BareShortId(node.ID)
			}
		}
		return nil
	})
	if err != nil {
		if !write {
			err = rule.answer(caller, err)
		}
		return nil, err
	}
	e.announceAccountAccessWrites(ctx, ac.UserId, written)
	encoded, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	return []memorynodes.MemoryNode{{ID: "account-access:" + accountID, Concept: "account:access", Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), Payload: encoded}}, nil
}

// roster is the reduced answer accountAccess returns, for the actor the gate
// let through (asker).
//
// WHAT EACH READER SEES. The account's managers see everything. A reader the
// gate admits for a kept power only sees what that power needs: the primary
// owner (primary, primaryOwnerInTx) sees its people, groups and invitations,
// which replacing its owner needs; a cluster developer outside it sees its app
// list and no person. The lists are then present and empty, never absent,
// because the screen's parser requires people to be an array.
//
// actorRole is the role the account gave the actor, "" for somebody outside
// it, and five flags say where the actor stands and what the engine accepts
// from them, so the screen offers exactly those controls: inAccount,
// canManageMembers (Admin and above), seesPeople, canTransfer and
// canReplaceOwner. On a client account canTransfer is the account's owner or
// the primary owner, the two ownerChangeRefusal accepts, and canReplaceOwner
// the primary owner alone. On the primary account both are nobody's: it is
// handed on at the ownership page.
//
// INVITATIONS NAMING A ROLE IN THE ACCOUNT. Each invitation listed carries
// accountRole, "" for one that names none, and ownerInvitationPending says
// whether a pending owner invitation is among them, so the screen offers no
// second one, which the identity node refuses. Both are false and empty for a
// reader who sees no people, who has no use for them. deliveryState says who has the
// invitation's link, as its row does, and is absent on an older one. accountName is the
// account's own name, which an invitation's email repeats, read here so it
// comes from the rows the inviter's authority was read from.
//
// WHAT ONLY A MANAGER IS TOLD. ownershipSeparate says whether the account has an
// owner of its own, or the roles of the cluster count for it, as
// accountAccessUpdate goes by it. Each group says by name what its grants give
// and deny (gives, denies, and how many more: account_access_grants.go). Its
// apps, the group's own list, does not say that, and decides nothing on the
// primary account. listsApps tells a list that is empty from none (listedApps).
// Somebody who cannot put a person into a group is not told, and the fields are
// absent, because false and empty would say something. The engine adds whom they may
// invite, where the instance has the page that takes an invitation (invites).
//
// A person listed who is primary staff carries primaryStaff and, on a client
// account, how they came to be in it (placedBy), which the three counted
// origins tell apart. The candidates of a client account's
// manager include primary staff, so a candidate who is primary staff says so
// too. The people list is built from role(), which on a client account is
// inAccount: a primary person whose membership row does not count is not one
// of the account's people, and is offered as a candidate instead.
func (s *accountAccessState) roster(who accountAsker) map[string]any {
	role := who.role()
	manages := auth.AccountRoleRank(role) >= auth.AccountRoleRank(auth.AccountAdmin)
	client := BareShortId(s.account.ID) != "self"
	replacesOwner := client && who.primary
	seesPeople := manages || replacesOwner
	canTransfer := client && (role == auth.AccountOwner || replacesOwner)
	invitations := []map[string]any{}
	groups := []map[string]any{}
	people := []map[string]any{}
	candidates := []map[string]any{}
	ownerInvitationPending := false
	if seesPeople {
		for iid, row := range s.invitations {
			if s.invitationBelongs(row) {
				p := accountRowPayload(row)
				// accountRole is the role the invitee takes here on acceptance,
				// "" for an invitation that names none. An owner one is how the
				// account's managers see who is invited to replace its owner,
				// and what keeps the primary owner to one at a time
				// (ownerInvitationPending below).
				accountRole := stringFromAny(p["accountRole"])
				if accountRole == string(auth.AccountOwner) {
					ownerInvitationPending = true
				}
				invited := map[string]any{"id": iid, "email": p["inviteeEmail"], "expiresAt": p["expiresAt"], "groupIds": p["groupIds"], "accountRole": accountRole, "deliveryState": p["deliveryState"]}
				if auth.PlacesDecide() {
					invited["roleIds"] = append([]string{}, accessStrings(p["roleIds"])...)
				}
				invitations = append(invitations, invited)
			}
		}
		access := s.groupsAccess()
		for gid, row := range s.groups {
			p := accountRowPayload(row)
			if p["status"] == "active" && BareShortId(stringFromAny(p["accountId"])) == BareShortId(s.account.ID) {
				ids := []string{}
				for _, m := range s.members {
					mp := accountRowPayload(m)
					if mp["status"] == "active" && BareShortId(stringFromAny(mp["groupId"])) == gid {
						ids = append(ids, BareShortId(stringFromAny(mp["userId"])))
					}
				}
				apps, listed := listedApps(p)
				group := map[string]any{"id": gid, "name": p["name"], "kind": p["kind"], "apps": apps, "userIds": ids}
				if manages {
					group["listsApps"] = listed
					group["gives"], group["givesMore"] = shownNames(access[gid].gives)
					group["denies"], group["deniesMore"] = shownNames(access[gid].denies)
				}
				groups = append(groups, group)
			}
		}
		for uid, row := range s.users {
			p := accountRowPayload(row)
			if !activeAuthorityUser(p) {
				continue
			}
			personRole := s.role(uid)
			person := map[string]any{"id": uid, "name": p["displayName"], "email": p["primaryEmail"], "role": personRole}
			if s.operator(uid) {
				person["primaryStaff"] = true
			}
			if addressNotShown(p) {
				person["addressNotShown"] = true
			}
			if personRole != "" {
				apps, _ := s.assignedApps(uid)
				person["apps"] = apps
				if client && s.operator(uid) {
					placedBy, approver := s.placedBy(uid)
					person["placedBy"] = placedBy
					if placedBy == "added" {
						person["placedByName"] = s.displayName(approver)
					}
				}
				people = append(people, person)
			} else if uid != who.id && (client || role == auth.AccountOwner) && who.in.placesNewMembers(who.id, uid) {
				// Of the primary account they are for its owner, which nobody is with a badge.
				candidates = append(candidates, person)
			}
		}
	}
	sort.Slice(invitations, func(i, j int) bool { return fmt.Sprint(invitations[i]["email"]) < fmt.Sprint(invitations[j]["email"]) })
	sort.Slice(people, func(i, j int) bool {
		return fmt.Sprint(people[i]["name"], people[i]["id"]) < fmt.Sprint(people[j]["name"], people[j]["id"])
	})
	sort.Slice(candidates, func(i, j int) bool {
		return fmt.Sprint(candidates[i]["name"], candidates[i]["id"]) < fmt.Sprint(candidates[j]["name"], candidates[j]["id"])
	})
	sort.Slice(groups, func(i, j int) bool {
		return fmt.Sprint(groups[i]["name"], groups[i]["id"]) < fmt.Sprint(groups[j]["name"], groups[j]["id"])
	})
	answer := map[string]any{
		"accountId": BareShortId(s.account.ID), "accountName": stringFromAny(accountRowPayload(s.account)["name"]), "ownerUserId": s.owner(), "primary": !client,
		"actorRole": role, "inAccount": role != "", "canManageMembers": manages, "seesPeople": seesPeople,
		"canTransfer": canTransfer, "canReplaceOwner": replacesOwner, "clusterOwner": who.in.clusterOwner(who.id), "assignsApps": who.in.assignsApps(who.id),
		"revision": stringFromAny(accountRowPayload(s.account)["accessRevision"]), "apps": s.ceiling(),
		"people": people, "candidates": candidates, "groups": groups, "invitations": invitations,
		"ownerInvitationPending": ownerInvitationPending,
	}
	if auth.PlacesDecide() {
		// The roster is there to read, and nothing of it is changed here.
		answer["canManageMembers"], answer["canTransfer"], answer["canReplaceOwner"], answer["candidates"] = false, false, false, []map[string]any{}
	}
	if manages {
		answer["ownershipSeparate"] = !s.rolesOfTheCluster()
	}
	return answer
}

// invites are the roles that somebody may let another person into the account at by the
// link of an invitation, the highest first: those that they may invite at (mayInvite) and
// that a link may give (auth.LinkMayGive). The operation that invites asks all of this
// again.
func (s *accountAccessState) invites(actor string) []string {
	if addressNotShown(accountRowPayload(s.users[actor])) {
		return nil // they invite nobody yet (address_not_shown.go)
	}
	var roles []string
	for _, role := range []auth.AccountRole{auth.AccountDeveloper, auth.AccountAdmin, auth.AccountMember, auth.AccountViewer} {
		if s.mayInvite(actor, role) && auth.LinkMayGive(BareShortId(s.account.ID) == primaryAccountBareId(), role) {
			roles = append(roles, string(role))
		}
	}
	return roles
}

// mayInvite says whether somebody may invite another person into the account at a role, which
// is one below their own there. In the primary account they must also admit people to the
// instance. An invitation is good while its inviter may (AccountInvitationAcceptable).
func (s *accountAccessState) mayInvite(actor string, role auth.AccountRole) bool {
	if auth.PlacesDecide() && BareShortId(s.account.ID) != primaryAccountBareId() {
		return false
	}
	if BareShortId(s.account.ID) == primaryAccountBareId() &&
		!auth.CanAdmitPeople(auth.UserContext{ID: actor, Role: s.storedRole(actor)}) {
		return false
	}
	return auth.MayManageAccountMember(s.manager(actor), "", role)
}

// placedBy says how a primary person in a client account came to be in it:
// "owner" for its owner, the counted origin of the membership row that places
// them ("transfer", "creator" or "boundary", membershipPlaces), and otherwise
// "added", with the person whose approval placed them. It reads the row
// inAccount decided by (newestMembership), so the roster cannot name a place
// other than the one that counts.
func (s *accountAccessState) placedBy(userID string) (origin, approver string) {
	userID = BareShortId(userID)
	if userID == s.owner() {
		return "owner", ""
	}
	place := newestMembership(s.members, "acct-"+BareShortId(s.account.ID), userID)
	switch origin := stringFromAny(place["origin"]); origin {
	case membershipOriginTransfer, membershipOriginCreator, membershipOriginBoundary:
		return origin, ""
	}
	return "added", BareShortId(stringFromAny(place["clientApprovedBy"]))
}

// displayName is a person's display name for the roster, falling back to
// their id when the row names none, so a placement is never shown as made by
// nobody.
func (s *accountAccessState) displayName(userID string) string {
	userID = BareShortId(userID)
	if name := strings.TrimSpace(stringFromAny(accountRowPayload(s.users[userID])["displayName"])); name != "" {
		return name
	}
	return userID
}

// Only active Viewer invitations wholly confined to this account can be
// delegated. The roster never returns token hashes or unrelated invitations.
//
// "Viewer" is the CLUSTER role the invitation lands its invitee with, not the
// role in the account, so an invitation naming any account role passes as long
// as it is a viewer of the cluster in this account's groups alone. An owner
// invitation always is (adminops issues it as a viewer in the account's own
// group and no other), so it is listed and counts as pending; an invitation
// whose cluster role is scoped to the account is not.
func (s *accountAccessState) invitationBelongs(row memorynodes.MemoryNode) bool {
	p := accountRowPayload(row)
	if !boolFromAny(p["active"]) || p["kind"] != "user" || p["status"] != "pending" {
		return false
	}
	if role := stringFromAny(p["inviteeRole"]); role != "viewer" && role != "reader" {
		return false
	}
	if expiry, err := time.Parse(time.RFC3339Nano, stringFromAny(p["expiresAt"])); err != nil || !expiry.After(time.Now()) {
		return false
	}
	groups := accessStrings(p["groupIds"])
	if len(groups) == 0 {
		return false
	}
	for _, gid := range groups {
		g := accountRowPayload(s.groups[BareShortId(gid)])
		if BareShortId(stringFromAny(g["accountId"])) != BareShortId(s.account.ID) {
			return false
		}
	}
	return true
}

func (e *MemQLEngine) changeAccountAccess(ctx context.Context, tx bun.Tx, s *accountAccessState, primary, actor string, role auth.AccountRole, args map[string]any) ([]memorynodes.Node, error) {
	op := stringFromAny(args["operation"])
	accountID := BareShortId(s.account.ID)
	ctx, w := e.newAccountAccessWriter(ctx, tx, s, actor, accountAuthorityMutation{}, "accountAccessUpdate")
	account := accountRowPayload(s.account)
	// Record the owner attribution, which a self row may lack, on the first
	// authorized access change. An organization that nobody owns yet is run by the
	// Instance Owner alone, and stays without an owner.
	switch {
	case s.owner() != "":
		account["ownerUserId"] = conceptIdentityUser + ":" + s.owner()
	case !s.split() || s.manager(actor) != auth.AccountOwner:
		return nil, errors.New("account_owner_required: this account has no unambiguous owner")
	}
	switch op {
	case "revokeInvitation":
		iid := BareShortId(stringFromAny(args["invitationId"]))
		row, exists := s.invitations[iid]
		if !exists || !s.invitationBelongs(row) {
			return nil, errors.New("account_invitation_refused")
		}
		p := accountRowPayload(row)
		// AN OWNER INVITATION IS THE PRIMARY OWNER'S TO WITHDRAW. It is their
		// replacement of the account's owner, which they may make at any time,
		// so the account's own managers, who withdraw its other invitations
		// here, must not be able to block it; nor may a second owner-role
		// person the account made one of its managers. From outside the
		// account the gate above refuses them this operation, and they withdraw
		// it through identity admin, which asks the same rule.
		if stringFromAny(p["accountRole"]) == string(auth.AccountOwner) && actor != primary {
			return nil, errors.New("account_invitation_refused: only the cluster's owner can withdraw an owner invitation")
		}
		p["active"], p["status"], p["respondedAt"] = false, "dismissed", time.Now().UTC().Format(time.RFC3339Nano)
		if err := w.appendRow(ctx, "v1:identity:invitation", iid, p); err != nil {
			return nil, err
		}
	case "leave":
		groupID := BareShortId(stringFromAny(args["groupId"]))
		g := accountRowPayload(s.groups[groupID])
		if g["status"] != "active" || BareShortId(stringFromAny(g["accountId"])) != accountID {
			return nil, errors.New("account_group_refused")
		}
		if groupID == "acct-"+accountID && s.owner() == actor {
			return nil, errors.New("account_owner_required: transfer ownership before leaving the account")
		}
		member := accountRowPayload(s.members[groupID+"-"+actor])
		if member["status"] != "active" || !sameRowAuthzOwner(stringFromAny(member["userId"]), actor) {
			return nil, errors.New("account_membership_required: this person does not belong to the group")
		}
		for _, row := range s.members {
			p := accountRowPayload(row)
			gid := BareShortId(stringFromAny(p["groupId"]))
			group := accountRowPayload(s.groups[gid])
			if p["status"] == "active" && sameRowAuthzOwner(stringFromAny(p["userId"]), actor) && (gid == groupID || (groupID == "acct-"+accountID && BareShortId(stringFromAny(group["accountId"])) == accountID)) {
				if err := w.writeMember(ctx, gid, actor, "", true, nil, "added"); err != nil {
					return nil, err
				}
			}
		}
	case "createGroup":
		name := strings.TrimSpace(stringFromAny(args["name"]))
		if name == "" {
			return nil, errors.New("account_group_name_required")
		}
		groupID := id.NewShortId()
		if err := w.writeGroup(ctx, groupID, "group_created", map[string]any{"ownerUserId": "", "accountId": conceptAccount + ":" + accountID, "name": name, "description": stringFromAny(args["description"]), "kind": "custom", "status": "active"}, map[string]any{"kind": "custom"}); err != nil {
			return nil, err
		}
	case "updateGroup", "archiveGroup":
		groupID := BareShortId(stringFromAny(args["groupId"]))
		g := accountRowPayload(s.groups[groupID])
		if g["status"] != "active" || g["kind"] != "custom" || BareShortId(stringFromAny(g["accountId"])) != accountID {
			return nil, errors.New("account_group_refused")
		}
		action, detail := "group_updated", map[string]any{}
		if op == "archiveGroup" {
			g["status"] = "archived"
			removed := 0
			for _, row := range s.members {
				p := accountRowPayload(row)
				if p["status"] == "active" && BareShortId(stringFromAny(p["groupId"])) == groupID {
					if err := w.writeMember(ctx, groupID, BareShortId(stringFromAny(p["userId"])), "", true, nil, "added"); err != nil {
						return nil, err
					}
					removed++
				}
			}
			action, detail["membershipsRemoved"] = "group_archived", removed
		} else {
			if name := strings.TrimSpace(stringFromAny(args["name"])); name != "" && name != g["name"] {
				detail["oldName"], g["name"] = g["name"], name
			}
			if desc, present := args["description"]; present {
				g["description"] = stringFromAny(desc)
			}
		}
		if err := w.writeGroup(ctx, groupID, action, g, detail); err != nil {
			return nil, err
		}
	case "apps":
		if !s.assignsApps(actor) {
			return nil, errors.New("account_apps_refused: only the primary owner or a primary developer assigns client apps")
		}
		apps, err := normalizeAccessApps(args["apps"])
		if err != nil {
			return nil, err
		}
		account["allowedApps"] = apps
	case "transfer":
		// A CLIENT ACCOUNT'S OWNER: handed on by its owner or replaced by the
		// primary owner, to a person ownerChangeRefusal accepts (applyOwnerChange
		// asks it), in one change that is recorded and announced
		// (account_owner_change.go).
		target := BareShortId(stringFromAny(args["userId"]))
		if err := e.applyOwnerChange(ctx, tx, w, s, primary, ownerChange{accountID: accountID, previous: s.owner(), next: target, by: actor}); err != nil {
			return nil, err
		}
		// applyOwnerChange appended the account's row, with the owner moved and
		// the revision advanced, so it is not appended again.
		return w.written, nil
	case "members", "groupMembers":
		users := accessStrings(args["userIds"])
		if len(users) == 0 || len(users) > 100 {
			return nil, errors.New("account_members_invalid: select between 1 and 100 people")
		}
		next := auth.AccountRole(stringFromAny(args["role"]))
		if next == "" {
			next = auth.AccountViewer
		}
		remove := boolFromAny(args["remove"])
		if remove {
			next = ""
		} else if !auth.ValidAccountRole(next) || next == auth.AccountOwner {
			return nil, errors.New("account_role_invalid: choose Developer, Admin, Member or Viewer")
		}
		groupID := "acct-" + accountID
		if op == "groupMembers" {
			groupID = BareShortId(stringFromAny(args["groupId"]))
			g := accountRowPayload(s.groups[groupID])
			if g["status"] != "active" || BareShortId(stringFromAny(g["accountId"])) != accountID || g["kind"] != "custom" {
				return nil, errors.New("account_group_refused: choose a custom group in this account")
			}
		}
		var apps any
		if list, present := args["apps"]; present {
			selected, err := normalizeAccessApps(list)
			if err != nil {
				return nil, err
			}
			for _, app := range selected {
				if accountID != "self" && !accessAppMatches(s.ceiling(), app) {
					return nil, errors.New("account_apps_refused: an app exceeds this account's access")
				}
			}
			apps = selected
		}
		rolesOfTheCluster := s.rolesOfTheCluster()
		actorRole := string(auth.StoredRole(accountRowPayload(s.users[actor])))
		seen := map[string]bool{}
		for _, uid := range users {
			uid = BareShortId(uid)
			if seen[uid] {
				continue
			}
			seen[uid] = true
			// Somebody suspended is taken out like somebody active, by the same
			// people. A place is given to active people only.
			u, exists := s.users[uid]
			if !exists || !remove && !activeAuthorityUser(accountRowPayload(u)) {
				return nil, errors.New("account_member_unavailable: select an active person")
			}
			as, err := s.asIfActive(uid)
			if err != nil {
				return nil, err
			}
			held := string(auth.StoredRoleInAnyState(accountRowPayload(u)))
			current := as.role(uid)
			memberNext := next
			// A group changes nobody's place. When no role is named, somebody who
			// is in the account already keeps theirs, and somebody who is put into
			// the primary account is there what their row says.
			keepsPlace := op == "groupMembers" || (!remove && stringFromAny(args["role"]) == "" && (current != "" || rolesOfTheCluster))
			if keepsPlace {
				memberNext = current
				if current == "" && rolesOfTheCluster {
					memberNext = accountRoleForClusterRole(held)
				}
			}
			// ON THE PRIMARY ACCOUNT a member's role there is their cluster
			// role, so a change of the place rewrites it: one staff developer
			// must not change a fellow staff member's. The cluster owner still
			// may. With separate owner roles a change there leaves the cluster
			// role alone, and the rule of a client account holds.
			//
			// INSIDE A CLIENT ACCOUNT the role the account gave each of them
			// is the whole rule (MayManageAccountMember), and a primary rank
			// adds nothing on either side: a primary developer the
			// account made its Developer gives a fellow primary developer a
			// place below their own, as for anybody else.
			staffPeer := rolesOfTheCluster && s.staff(actor) && !s.clusterOwner(actor) && as.staff(uid)
			// WHO STANDS ABOVE WHOM there is the rank of the two cluster
			// roles, as on the people page: the account role a person counts
			// as says nothing of it when theirs is a role the instance made
			// itself, or one this node does not know.
			outOfReach := rolesOfTheCluster && !auth.GovernPrincipal(auth.PrincipalOf(actor, actorRole), auth.PrincipalOf(uid, held), auth.GovernUpdate)
			if uid == actor || staffPeer || outOfReach || !auth.MayManageAccountMember(role, current, memberNext) {
				return nil, errors.New("account_member_refused: you can manage only roles below your own; transfer ownership separately")
			}
			if current == "" && !as.placesNewMembers(actor, uid) {
				return nil, errors.New("account_member_refused: add people through an account invitation first")
			}
			if op == "groupMembers" && current == "" {
				return nil, errors.New("account_member_refused: the person must belong to this account")
			}
			if rolesOfTheCluster && !keepsPlace {
				global := string(memberNext)
				if memberNext == auth.AccountMember {
					global = "user"
				}
				if remove {
					global = "viewer"
				}
				// The role this gives, or leaves them with, is given as the
				// people page gives it.
				if refusal := auth.MayAssignRole(auth.UserContext{ID: actor, Role: auth.Role(actorRole)}, auth.AssignOnReRole, uid, held, global, nil); refusal != auth.AssignAllowed {
					return nil, errors.New("account_member_refused: " + auth.AssignRefusalSentence(refusal, auth.Role(actorRole), global))
				}
				if err := w.changeRole(ctx, uid, global); err != nil {
					return nil, err
				}
			}
			if err := w.writeMember(ctx, groupID, uid, memberNext, remove, apps, "added"); err != nil {
				return nil, err
			}
			if remove && op == "members" {
				// Removing the canonical membership revokes custom groups too,
				// otherwise an old group would silently keep admitting the person.
				for _, m := range s.members {
					p := accountRowPayload(m)
					gid := BareShortId(stringFromAny(p["groupId"]))
					g := accountRowPayload(s.groups[gid])
					if gid != groupID && p["status"] == "active" && BareShortId(stringFromAny(p["userId"])) == uid && BareShortId(stringFromAny(g["accountId"])) == accountID {
						if err := w.writeMember(ctx, gid, uid, "", true, nil, "added"); err != nil {
							return nil, err
						}
					}
				}
			}
		}
	case "groupApps":
		groupID := BareShortId(stringFromAny(args["groupId"]))
		g := accountRowPayload(s.groups[groupID])
		if g["status"] != "active" || g["kind"] != "custom" || BareShortId(stringFromAny(g["accountId"])) != accountID {
			return nil, errors.New("account_group_refused")
		}
		apps, err := normalizeAccessApps(args["apps"])
		if err != nil {
			return nil, err
		}
		for _, app := range apps {
			if !accessAppMatches(s.ceiling(), app) {
				return nil, errors.New("account_apps_refused: an app exceeds this account's access")
			}
		}
		detail := map[string]any{"newApps": apps}
		if had, listed := listedApps(g); listed {
			detail["oldApps"] = had
		}
		g["allowedApps"] = apps
		if err := w.writeGroup(ctx, groupID, "group_updated", g, detail); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("account_operation_invalid")
	}
	account["accessRevision"] = id.NewShortId()
	if err := w.appendRow(ctx, conceptAccount, accountID, account); err != nil {
		return nil, err
	}
	return w.written, nil
}
