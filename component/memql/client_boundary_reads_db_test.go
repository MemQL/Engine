package memql

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/stretchr/testify/require"
)

func boundaryCast(t *testing.T) *MemQLEngine {
	t.Helper()
	e, _, _ := hierarchyFixture(t)
	seedBoundaryCast(t, e)
	return e
}

// castHasTwoOwners makes the cast's instance one whose organization has an owner of its own
// (TestTheWallStandsWithTwoOwners).
var castHasTwoOwners bool

// castsWithTwoOwners is the instances that a test makes while it is on (twoReplicaEngines), each
// of which is to have one.
var castsWithTwoOwners []*MemQLEngine

// seedCastOwner gives the cast's organization its own owner, org-owner, if it is to have one.
// Each of the staff gets the place there that their role on the instance stands for, so that what
// a test says of these people holds both times.
func seedCastOwner(t *testing.T, e *MemQLEngine, staff ...string) {
	t.Helper()
	if !castHasTwoOwners {
		return
	}
	seedsAnOrganizationOwner(t, e)
	for _, who := range staff {
		admitToAccount(t, e, "self", who, accountRoleForClusterRole(string(storedRole(t, e, who))))
	}
}

// seedBoundaryCast writes boundaryCast's additions through e. It is separate so
// a test over two engines can seed through one and read through the other.
func seedBoundaryCast(t *testing.T, e *MemQLEngine) {
	t.Helper()
	seedPrincipal(t, e, "dev", auth.RoleDeveloper)
	seedPrincipal(t, e, "adm", auth.RoleAdmin)
	seedPrincipal(t, e, "own2", auth.RoleOwner)
	seedAccountOwnedBy(t, e, "client-owner", clientOwnerRole, "third", "Third")
	seedGroup(t, e, "acct-third", "Third", "account", "third")
	seedAccountOwnedBy(t, e, "primary-owner", auth.RoleOwner, "self", "Primary")
	if castHasTwoOwners {
		// Such an instance has one Instance Owner, and own2 is a developer of it.
		seedPrincipal(t, e, "own2", auth.RoleDeveloper)
	}
	seedCastOwner(t, e, "dev", "adm")
}

// rootsVisibleTo is the bare ids of the rows a read returns as its own, its
// roots, leaving out what its expansion brought in.
func rootsVisibleTo(t *testing.T, e *MemQLEngine, ctx context.Context, call string) map[string]bool {
	t.Helper()
	res, err := e.Execute(ctx, call)
	require.NoError(t, err, "%s", call)
	out := map[string]bool{}
	for _, id := range res.Bundle.GetRootIds() {
		out[BareShortId(id)] = true
	}
	return out
}

// gateAdmitsStored asks the row gate of a filtered read (admitRowAuthzNode)
// about one row as it is stored, on a request of its own with the two memos a
// read installs (the read floor and the rank branch read the rank memo).
func gateAdmitsStored(t *testing.T, e *MemQLEngine, ctx context.Context, concept, id string) bool {
	t.Helper()
	row, found, err := authorityRow(context.Background(), e.database(), concept, id)
	require.NoError(t, err)
	require.True(t, found, "%s %s was not stored", concept, id)
	return admitRowAuthzNode(contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, e), e), row)
}

// userRef is a person's id as the engine stores an owner field: an outgoing
// relationship, canonical. An owner-scoped read compares that spelling in SQL.
func userRef(id string) string {
	return conceptIdentityUser + ":" + id
}

// rawRead is the unbound read of a whole concept, the generic browse a client
// sends as a query string. No plan carries the kind's rule for it.
func rawRead(concept string) string {
	return fmt.Sprintf(`concept==%s`, langparser.QuoteString(concept))
}

// accountSpellings is the set a scope holds for ids, in the order a test
// compares.
func accountSpellings(ids ...string) []string {
	set := map[string]struct{}{}
	for _, id := range ids {
		addAccountSpellings(set, id)
	}
	return sortedSetKeys(set)
}

func scopeAccounts(s *accountScope) []string {
	if s == nil {
		return nil
	}
	return sortedSetKeys(s.accounts)
}

func sortedSetKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// boundaryReadsDomain holds the bound reads the boundary tests make over the
// catalog kinds (mountCatalogKinds), which declare no reads of their own. A
// bound read carries the tier and the boundary in its plan. A raw read
// (rawRead) gets them where it is built.
const boundaryReadsDomain = "boundaryreads"

const boundaryReadsQueries = `use catalog.concepts.{ board, sheet, item, supplier, category, listing, offer }
use identity.concepts.{ group }

/// Every board the caller's tier admits, in title order. No caller term: the tier decides the row.
@actor
query board boardsAll {
  filter  row => row.status != "archived"
  sort    "title", "asc"
}

/// One board by its own row id. No caller term: the tier decides the row.
query board boardById {
  args {
    boardId  string!
  }
  filter  row => row.id == args.boardId
}

/// The caller's sheets, newest first.
@actor
query sheet ownSheets {
  filter   row => row.ownerUserId == actor.userId
  sort     "row.createdAt", "desc"
  paginate 50
}

/// The caller's items, newest first.
@actor
query item ownItems {
  filter  row => row.ownerUserId == actor.userId
  sort    "row.createdAt", "desc"
}

/// Every supplier, ten at a time, newest first: a browse from the developer rank up.
@requiresRank("developer")
query supplier suppliersBrowseAll {
  filter   row => row.name != ""
  sort     "row.createdAt", "desc", "row.id", "desc"
  paginate 10
}

/// Every category, ten at a time, newest first.
query category categoriesAll {
  filter   row => row.name != ""
  sort     "row.createdAt", "desc"
  paginate 10
}

/// Every listing, with the category each one references.
query listing listingsAll {
  filter  row => row.categoryId != ""
  sort    "row.createdAt", "desc"
}

/// Every active group the caller's tier admits, by name, kept in the result cache: the result
/// cache keeps no read of an identity kind unless the read asks it to.
@cache(300)
query group cachedGroups {
  filter  row => row.status == "active"
  sort    "name", "asc"
}

/// One offer by id, for the cluster owner.
@actor
query offer offerById {
  args {
    offerId  string!
  }
  filter  row => row.id == args.offerId && actor.isClusterOwner == true
}
`

// mountBoundaryReads mounts the catalog kinds and the reads above for the rest
// of the test. Call it before booting the engines that serve them.
func mountBoundaryReads(t *testing.T) {
	t.Helper()
	mountCatalogKinds(t)
	mountFixtureDomain(t, boundaryReadsDomain, fstest.MapFS{"queries.memql": {Data: []byte(boundaryReadsQueries)}})
}

func TestAPrimaryPersonsScopeIsThePrimaryAccountAndTheAccountsTheyAreIn(t *testing.T) {
	e := boundaryCast(t)

	dev := e.accountScopeFor(ownSession(t, e, "dev", auth.RoleDeveloper))
	require.False(t, dev.everyAccount, "a primary person is not a standing member of every account")
	require.Equal(t, accountSpellings("self"), scopeAccounts(dev), "a primary person in no client account reaches the primary account and nothing else")

	owner := e.accountScopeFor(ownSession(t, e, "primary-owner", auth.RoleOwner))
	require.False(t, owner.everyAccount, "the cluster owner in their own session is judged like any primary person")
	require.Equal(t, accountSpellings("self", "client", "other"), scopeAccounts(owner),
		"the cluster owner reaches the primary account, the account that kept them as a Developer and the account they own")

	placeStaff(t, e, "client", "dev", auth.AccountViewer)
	placed := e.accountScopeFor(ownSession(t, e, "dev", auth.RoleDeveloper))
	require.Equal(t, accountSpellings("self", "client"), scopeAccounts(placed), "a place the account gave is in the scope on the next request")

	// The same person borrowed in the server's name is judged by their stored
	// role and resolves the same scope.
	require.Equal(t, accountSpellings("self", "client"), scopeAccounts(e.accountScopeFor(borrowedRequest(e, "dev"))))

	// A client's own member is not judged and keeps what their memberships give.
	member := e.accountScopeFor(ownSession(t, e, "member", clientOwnerRole))
	require.False(t, member.everyAccount)
	require.Equal(t, accountSpellings("client"), scopeAccounts(member))
}

func TestTheClusterActingKeepsEveryAccount(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedBoardFor(t, e, "board-third", "client-owner", "third")

	operatorClaims := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
	actors := []struct {
		name string
		ctx  func() context.Context
	}{
		{"the cluster acting for itself", func() context.Context {
			return auth.ContextWithSystemActor(context.Background(), "boundary-reads")
		}},
		{"the operator credential", func() context.Context {
			return auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), operatorClaims), auth.FallbackFromClaims(operatorClaims))
		}},
		{"a server actor holding the owner role", func() context.Context {
			return auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "system:edge-publish", Role: auth.RoleOwner})
		}},
	}
	for _, actor := range actors {
		ctx := contextWithAccountScopeMemo(actor.ctx(), e)
		require.False(t, e.humanContentOperator(ctx), "%s is not judged", actor.name)
		require.True(t, e.accountScopeFor(ctx).everyAccount, "%s keeps every account", actor.name)
		require.True(t, rootsVisibleTo(t, e, contextWithAccountScopeMemo(actor.ctx(), e), `query boardsAll()`)["board-third"],
			"%s still reads a client's board nobody from the primary side was admitted to", actor.name)
	}
}

func TestUnattendedWorkReachesItsOwnAccount(t *testing.T) {
	e := boundaryCast(t)

	marked := contextWithAccountScopeMemo(auth.ContextWithUnattendedAccount(auth.ContextWithUserActor(context.Background(), "dev"), "client"), e)
	scope := e.accountScopeFor(marked)
	require.True(t, scope.admits("client"), "work marked for an account reaches that account")
	require.True(t, scope.admits("self"), "the mark adds its account to the primary account, it does not replace it")
	require.False(t, scope.admits("other"), "the mark adds its own account and no other")

	unmarked := e.accountScopeFor(borrowedRequest(e, "dev"))
	require.Equal(t, accountSpellings("self"), scopeAccounts(unmarked), "the same borrow without the mark reaches the primary account alone")
}

func TestAMarkAddedInsideARequestIsSeenByItsScope(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedBoardFor(t, e, "board-client", "client-owner", "client")

	// One request, borrowing dev: its scope is resolved once and memoised.
	request := borrowedRequest(e, "dev")
	require.Equal(t, accountSpellings("self"), scopeAccounts(e.accountScopeFor(request)))
	memo := request.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	require.NotNil(t, memo.scope, "the request's scope is now memoised")

	// The same request marked for "client", the shape a builtin's handler makes
	// when it marks the borrow it was handed.
	marked := auth.ContextWithUnattendedAccount(request, "client")
	require.True(t, e.accountScopeFor(marked).admits("client"),
		"a mark added inside a request is seen by a scope of its own, not by the one resolved before the mark existed")
	require.True(t, rootsVisibleTo(t, e, marked, `query boardsAll()`)["board-client"],
		"a nested read on the marked context reads the marked account's board: the tier's account arm and the boundary agree")
	require.False(t, rootsVisibleTo(t, e, request, `query boardsAll()`)["board-client"], "the unmarked context of the same request still reads none")

	markedOther := e.accountScopeFor(auth.ContextWithUnattendedAccount(request, "other"))
	require.True(t, markedOther.admits("other"))
	require.False(t, markedOther.admits("client"), "each mark resolves its own scope")

	// Two marked borrows of two people for one account, on one request memo,
	// each get their own resolution.
	devMarked := auth.ContextWithUnattendedAccount(auth.ContextWithUserActor(request, "dev"), "client")
	memberMarked := auth.ContextWithUnattendedAccount(auth.ContextWithUserActor(request, "member"), "client")
	require.Equal(t, accountSpellings("self", "client"), scopeAccounts(e.accountScopeFor(devMarked)))
	memberUnmarked := e.accountScopeFor(borrowedRequest(e, "member"))
	require.Equal(t, scopeAccounts(memberUnmarked), scopeAccounts(e.accountScopeFor(memberMarked)),
		"a client's own member is not judged, and a mark changes nothing about what they reach")
	require.NotEqual(t, scopeAccounts(e.accountScopeFor(devMarked)), scopeAccounts(e.accountScopeFor(memberMarked)),
		"the two marked borrows did not share one resolution")
}

// A request whose first account scope is resolved on a marked context still
// has one request scope, the first person's, and a nested borrow of a second
// person (for whom the first person's mark does not hold) inherits it, as
// every nested borrow inherits the request's scope (accountScopeFromContext).
func TestANestedBorrowInsideMarkedWorkInheritsTheFirstPersonsScope(t *testing.T) {
	e := boundaryCast(t)
	// Two people the boundary does not judge, at a role the catalog knows (a
	// borrowed person is resolved by the role on their row, and the cast's
	// client people carry "viewer", which a borrow does not resolve): worker,
	// a member of "client", and loner, in no account.
	seedPrincipal(t, e, "worker", auth.RoleWriter)
	seedPrincipal(t, e, "loner", auth.RoleWriter)
	admitToAccount(t, e, "client", "worker", auth.AccountViewer)
	alone := func(user string) []string {
		t.Helper()
		return scopeAccounts(e.accountScopeFor(borrowedRequest(e, user)))
	}
	require.Equal(t, accountSpellings("client"), alone("worker"))
	require.Empty(t, alone("loner"), "the two people resolve different scopes on requests of their own, or this test proves nothing")

	// The server acting for one of "client"'s rows in worker's name. This is
	// the request's first resolution.
	marked := auth.ContextWithUnattendedAccount(borrowedRequest(e, "worker"), "client")
	require.True(t, e.accountScopeFor(marked).admits("client"))

	// Inside it, the server borrows a second person. The mark is worker's, so
	// the second person's context carries none.
	nested := auth.ContextWithUserActor(marked, "loner")
	_, markedForThem := auth.UnattendedAccountFromContext(nested)
	require.False(t, markedForThem)
	require.Equal(t, alone("worker"), scopeAccounts(e.accountScopeFor(nested)),
		"the nested borrow inherits the request's scope, which is the first person's unmarked scope")
}

// The cluster-owner arm of the owned tier opens no client's rows: not in an
// account the cluster owner is not in, which the boundary cuts, and not in one
// that placed them, where they hold the role it gave
// (client_boundary_cluster_owner.go). A member's private bin is such a row.
// The pure cluster-owner tier is the one exception, for the owner role alone:
// its kinds are operator records, which stay with them in every account
// (client_boundary_operator_records_db_test.go).
func TestTheClusterOwnerEscapeDoesNotOpenAClientsRows(t *testing.T) {
	mountCatalogKinds(t)
	e := boundaryCast(t)
	const bin = catalogBin
	require.True(t, accountContentConcept(bin), "a composite-tier kind that records an account is a boundary kind")
	seedRowIn(t, e, bin, "b-client", "ownerUserId", userRef("member"), "client", map[string]any{"name": "In client"})
	seedRowIn(t, e, bin, "b-third", "ownerUserId", userRef("member"), "third", map[string]any{"name": "In third"})
	seedRowIn(t, e, bin, "b-self", "ownerUserId", userRef("member"), "self", map[string]any{"name": "In the primary account"})

	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	read := rootsVisibleTo(t, e, owner(), rawRead(bin))
	require.False(t, read["b-third"], "the cluster-owner arm does not open a member's bin in an account the cluster owner is not in")
	// Nor in one they are in: the account made them a Developer, and a
	// client's own Developer reads no member's private bin.
	require.False(t, read["b-client"], "the cluster-owner arm does not open a member's bin in an account that placed them either")
	require.True(t, read["b-self"], "the primary account's bin is read through the arm")
	require.False(t, gateAdmitsStored(t, e, owner(), bin, "b-client"))
	require.False(t, gateAdmitsStored(t, e, owner(), bin, "b-third"))
	require.True(t, gateAdmitsStored(t, e, owner(), bin, "b-self"))

	// An offer is an operator record: the owner role reads it in an account
	// that has not added them.
	seedRowIn(t, e, catalogOffer, "o-third", "", "", "third", map[string]any{"status": "draft"})
	require.True(t, rootsVisibleTo(t, e, owner(), rawRead(catalogOffer))["o-third"])

	system := func() context.Context { return auth.ContextWithSystemActor(context.Background(), "boundary-reads") }
	all := rootsVisibleTo(t, e, system(), rawRead(bin))
	require.True(t, all["b-client"] && all["b-third"], "the cluster acting for itself reads both")
}

func TestRankDoesNotOpenAClientsRows(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	const supplier = catalogSupplier
	seedRowIn(t, e, supplier, "s-client", "", "", "client", map[string]any{"name": "In client"})
	seedRowIn(t, e, supplier, "s-self", "", "", "self", map[string]any{"name": "In the primary account"})

	suppliers := rootsVisibleTo(t, e, ownSession(t, e, "dev", auth.RoleDeveloper), `query suppliersBrowseAll()`)
	require.False(t, suppliers["s-client"], "the developer read floor does not open a client's suppliers to a developer the account did not admit")
	require.True(t, suppliers["s-self"], "the read floor still opens the primary account's suppliers")

	groups := rootsVisibleTo(t, e, ownSession(t, e, "dev", auth.RoleDeveloper), `query groupsAll(includeArchived: true)`)
	require.False(t, groups["acct-client"], "rank over the unowned floor does not open a client's group to a developer the account did not admit")
	require.False(t, groups["acct-third"])
	ownerGroups := rootsVisibleTo(t, e, ownSession(t, e, "primary-owner", auth.RoleOwner), `query groupsAll(includeArchived: true)`)
	require.True(t, ownerGroups["acct-client"] && ownerGroups["acct-other"], "the groups of the accounts the cluster owner is in")
	require.False(t, ownerGroups["acct-third"])
}

func TestTheAccountGrantDoesNotOpenAClientsRows(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedBoardFor(t, e, "board-client", "client-owner", "client")

	require.False(t, rootsVisibleTo(t, e, ownSession(t, e, "dev", auth.RoleDeveloper), `query boardsAll()`)["board-client"],
		"the account grant does not make a developer a standing member of a client account")
	require.True(t, rootsVisibleTo(t, e, ownSession(t, e, "primary-owner", auth.RoleOwner), `query boardsAll()`)["board-client"],
		"the cluster owner, whom the account kept as a Developer, still reads it")
}

// The boundary takes nothing from a row that records no account: each reader
// reads it exactly when the kind's tier admits them, on a bound read, a raw
// read and in the row gate.
func TestTheBoundaryLeavesReadsOfRowsWithNoRecordedAccountAlone(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedBoardFor(t, e, "board-none", "member", "")
	seedRowIn(t, e, catalogBin, "bin-none", "ownerUserId", userRef("member"), "", map[string]any{"name": "Untied"})
	seedRowIn(t, e, catalogSupplier, "supplier-none", "", "", "", map[string]any{"name": "Untied"})

	type reader struct {
		user string
		role auth.Role
		// Whether the reader reads each row: the tier's answer.
		board, bin, supplier bool
	}
	for _, r := range []reader{
		{"dev", auth.RoleDeveloper, false, false, true},
		{"adm", auth.RoleAdmin, false, false, false},
		{"primary-owner", auth.RoleOwner, true, true, true},
	} {
		ctx := func() context.Context { return ownSession(t, e, r.user, r.role) }
		require.Equal(t, r.board, rootsVisibleTo(t, e, ctx(), `query boardsAll()`)["board-none"], "%s reading an untied board", r.user)
		require.Equal(t, r.bin, rootsVisibleTo(t, e, ctx(), rawRead(catalogBin))["bin-none"], "%s reading an untied bin", r.user)
		suppliers, err := e.Execute(ctx(), `query suppliersBrowseAll()`)
		if r.supplier {
			require.NoError(t, err)
			found := false
			for _, id := range suppliers.Bundle.GetRootIds() {
				found = found || BareShortId(id) == "supplier-none"
			}
			require.True(t, found, "%s reading an untied supplier", r.user)
		} else {
			require.Error(t, err, "%s is below the browse's developer floor", r.user)
		}
		require.Equal(t, r.board, gateAdmitsStored(t, e, ctx(), catalogBoard, "board-none"), "the gate for %s on the board", r.user)
		require.Equal(t, r.bin, gateAdmitsStored(t, e, ctx(), catalogBin, "bin-none"), "the gate for %s on the bin", r.user)
		require.Equal(t, r.supplier, gateAdmitsStored(t, e, ctx(), catalogSupplier, "supplier-none"), "the gate for %s on the supplier", r.user)
	}
}

// The boundary takes nothing from a row of the primary account either: each
// reader reads it exactly when the kind's tier admits them.
func TestTheBoundaryLeavesReadsOfPrimaryAccountRowsAlone(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedBoardFor(t, e, "board-self", "member", "self")
	seedRowIn(t, e, catalogBin, "bin-self", "ownerUserId", userRef("member"), "self", map[string]any{"name": "Primary"})
	seedRowIn(t, e, catalogSupplier, "supplier-self", "", "", "self", map[string]any{"name": "Primary"})

	type reader struct {
		user                 string
		role                 auth.Role
		board, bin, supplier bool
	}
	for _, r := range []reader{
		{"dev", auth.RoleDeveloper, true, false, true},
		// The supplier's tier has no account arm, and an admin is below its
		// read floor.
		{"adm", auth.RoleAdmin, true, false, false},
		{"primary-owner", auth.RoleOwner, true, true, true},
	} {
		ctx := func() context.Context { return ownSession(t, e, r.user, r.role) }
		require.Equal(t, r.board, rootsVisibleTo(t, e, ctx(), `query boardsAll()`)["board-self"], "%s reading the primary account's board", r.user)
		require.Equal(t, r.bin, rootsVisibleTo(t, e, ctx(), rawRead(catalogBin))["bin-self"], "%s reading the primary account's bin", r.user)
		require.Equal(t, r.supplier, rootsVisibleTo(t, e, ctx(), rawRead(catalogSupplier))["supplier-self"], "%s reading the primary account's supplier", r.user)
		require.Equal(t, r.board, gateAdmitsStored(t, e, ctx(), catalogBoard, "board-self"), "the gate for %s on the board", r.user)
		require.Equal(t, r.bin, gateAdmitsStored(t, e, ctx(), catalogBin, "bin-self"), "the gate for %s on the bin", r.user)
		require.Equal(t, r.supplier, gateAdmitsStored(t, e, ctx(), catalogSupplier, "supplier-self"), "the gate for %s on the supplier", r.user)
	}
}

// TestAPageOfAKindWithAClientsRowsComesBackFull holds the SQL half to the row
// gate. The read floor opens every supplier to a developer, so only the
// boundary cuts the client's. Were the boundary only in the gate, the scan's
// first ten rows would be half the client's, the gate would drop them after
// the window was cut, and the short page would read as exhaustion: no cursor,
// and the rest of the primary account's suppliers unreachable.
func TestAPageOfAKindWithAClientsRowsComesBackFull(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	self := map[string]bool{}
	// Written alternately, so the newest-first order interleaves the two
	// accounts all the way down.
	for i := 0; i < 15; i++ {
		seedRowIn(t, e, catalogSupplier, fmt.Sprintf("supplier-client-%02d", i), "", "", "client",
			map[string]any{"name": fmt.Sprintf("Client %02d", i)})
		if i < 12 {
			id := fmt.Sprintf("supplier-self-%02d", i)
			self[id] = true
			seedRowIn(t, e, catalogSupplier, id, "", "", "self", map[string]any{"name": fmt.Sprintf("Primary %02d", i)})
		}
	}

	page := func(cursor string) (*ExecuteResult, []string) {
		t.Helper()
		res, err := e.Execute(ContextWithCursor(ownSession(t, e, "dev", auth.RoleDeveloper), cursor), `query suppliersBrowseAll()`)
		require.NoError(t, err)
		ids := []string{}
		for _, id := range res.Bundle.GetRootIds() {
			ids = append(ids, BareShortId(id))
		}
		return res, ids
	}
	first, firstIDs := page("")
	require.Len(t, firstIDs, 10, "a full first page: the client's suppliers were cut in SQL, before the window")
	require.NotEmpty(t, first.GetMeta().Cursor, "a full page continues")
	second, secondIDs := page(first.GetMeta().Cursor)
	require.Len(t, secondIDs, 2, "the rest of the primary account's suppliers")
	require.Empty(t, second.GetMeta().Cursor, "and then the read is exhausted")
	for _, id := range append(firstIDs, secondIDs...) {
		require.True(t, self[id], "%s is not the primary account's", id)
		delete(self, id)
	}
	require.Empty(t, self, "every primary account supplier once")
}

func TestAPersonsOwnRowStaysTheirsWhateverAccountItRecords(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedRowIn(t, e, catalogSheet, "sheet-third", "ownerUserId", userRef("dev"), "third", map[string]any{"title": "Mine", "body": "In third"})
	seedRowIn(t, e, catalogItem, "item-third", "ownerUserId", userRef("dev"), "third",
		map[string]any{"accountIds": []string{"third"}, "status": "open", "title": "Mine"})
	seedBoardFor(t, e, "board-dev-third", "dev", "third")

	dev := func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }
	require.True(t, rootsVisibleTo(t, e, dev(), `query ownSheets()`)["sheet-third"], "a person's own sheet, whatever account it records")
	require.True(t, rootsVisibleTo(t, e, dev(), `query ownItems()`)["item-third"], "a person's own item, whatever account it records")
	require.True(t, gateAdmitsStored(t, e, dev(), catalogSheet, "sheet-third"))
	require.True(t, gateAdmitsStored(t, e, dev(), catalogItem, "item-third"))

	own2 := func() context.Context { return ownSession(t, e, "own2", auth.RoleOwner) }
	require.False(t, rootsVisibleTo(t, e, own2(), rawRead(catalogSheet))["sheet-third"])
	require.False(t, rootsVisibleTo(t, e, own2(), rawRead(catalogItem))["item-third"],
		"the cluster-owner tier does not open somebody else's row of an account the reader is not in")
	require.False(t, gateAdmitsStored(t, e, own2(), catalogSheet, "sheet-third"))
	require.False(t, gateAdmitsStored(t, e, own2(), catalogItem, "item-third"))

	// A board is an organization kind and has no owner arm: it is the
	// account's, whoever it names.
	require.False(t, rootsVisibleTo(t, e, dev(), `query boardsAll()`)["board-dev-third"], "a board dev built in an account dev is not in is not dev's own row")
	require.False(t, gateAdmitsStored(t, e, dev(), catalogBoard, "board-dev-third"))
}

func TestARecordAPersonMadeInAClientAccountIsNotTheirOwnRow(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	// In "third", an account dev is not in: a board dev made, which is an
	// organization kind and so the account's row whoever it names, and dev's
	// own sheet, which stays dev's.
	seedBoardFor(t, e, "board-third", "dev", "third")
	seedRowIn(t, e, catalogSheet, "sheet-third", "ownerUserId", userRef("dev"), "third", map[string]any{"title": "Mine", "body": "In third"})

	type answer struct{ sheet, board bool }
	reads := func(ctx func() context.Context) answer {
		t.Helper()
		got := answer{
			sheet: rootsVisibleTo(t, e, ctx(), `query ownSheets()`)["sheet-third"],
			board: rootsVisibleTo(t, e, ctx(), `query boardsAll()`)["board-third"],
		}
		// Every other path gives the same answer.
		require.Equal(t, got.sheet, rootsVisibleTo(t, e, ctx(), rawRead(catalogSheet))["sheet-third"], "a raw read of the sheet")
		require.Equal(t, got.board, rootsVisibleTo(t, e, ctx(), rawRead(catalogBoard))["board-third"], "a raw read of the board")
		require.Equal(t, got.sheet, gateAdmitsStored(t, e, ctx(), catalogSheet, "sheet-third"), "the gate on the sheet")
		require.Equal(t, got.board, gateAdmitsStored(t, e, ctx(), catalogBoard, "board-third"), "the gate on the board")
		return got
	}

	own := func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }
	require.Equal(t, answer{sheet: true}, reads(own), "dev's own sheet, and no row of an account dev is not in")

	// How the server reads in a row owner's name: the same answers.
	borrowed := func() context.Context { return borrowedRequest(e, "dev") }
	require.Equal(t, answer{sheet: true}, reads(borrowed), "the server reading in dev's name")

	// Marked as the server's own work for the account, every row is read.
	marked := func() context.Context { return auth.ContextWithUnattendedAccount(borrowedRequest(e, "dev"), "third") }
	require.Equal(t, answer{sheet: true, board: true}, reads(marked), "the server's own work for the account's rows")

	placeStaff(t, e, "third", "dev", auth.AccountViewer)
	require.Equal(t, answer{sheet: true, board: true}, reads(own), "once the account admits dev")
}

func TestAnUndeclaredKindIsCutForAJudgedReaderOnly(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	const category = catalogCategory
	require.Nil(t, rowAuthzDeclFor(category), "the category kind declares no tier")
	require.True(t, accountContentConcept(category), "and is a boundary kind all the same")
	seedRowIn(t, e, category, "category-third", "", "", "third", map[string]any{"name": "Third"})
	seedRowIn(t, e, category, "category-self", "", "", "self", map[string]any{"name": "Primary"})

	const call = `query categoriesAll()`
	hits := func() float64 { return metrics.ResultCacheQueryReadValue("categoriesAll", true) }

	before := hits()
	member := rootsVisibleTo(t, e, ownSession(t, e, "member", clientOwnerRole), call)
	require.True(t, member["category-third"] && member["category-self"], "a client's own member reads every category")
	require.Equal(t, before, hits(), "the first read fills the entry")
	// Ristretto admits new entries asynchronously. Exercise a warm cache for
	// both readers regardless of when its worker runs on the CI host.
	e.cache.cache.Wait()

	stranger := rootsVisibleTo(t, e, ownSession(t, e, "stranger", clientOwnerRole), call)
	require.True(t, stranger["category-third"] && stranger["category-self"], "so does a stranger")
	require.Equal(t, before+1, hits(), "the member's and the stranger's reads share one cache entry: nobody the boundary does not judge gains a term")

	dev := rootsVisibleTo(t, e, ownSession(t, e, "dev", auth.RoleDeveloper), call)
	require.False(t, dev["category-third"], "a judged reader does not read a category of an account they are not in")
	require.True(t, dev["category-self"], "and reads the primary account's")
	require.Equal(t, before+1, hits(), "the judged reader's read was not answered from the shared entry")
}

// TestAPageOfAnUndeclaredKindWithAClientsRowsComesBackFull is
// TestAPageOfAKindWithAClientsRowsComesBackFull for a kind that declares no
// tier. Such a kind gets no tier predicate to carry the boundary, so the
// boundary node is ANDed onto the plan's root by itself
// (enforceRowAuthzOnPlan). Were it left to the row gate, the newest ten
// categories would be half the client's, the gate would drop them after the
// window was cut, and the short page would read as exhaustion.
func TestAPageOfAnUndeclaredKindWithAClientsRowsComesBackFull(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	const category = catalogCategory
	require.Nil(t, rowAuthzDeclFor(category), "the category kind declares no tier")
	self := map[string]bool{}
	// Written alternately, so the newest-first order interleaves the two
	// accounts all the way down.
	for i := 0; i < 15; i++ {
		seedRowIn(t, e, category, fmt.Sprintf("category-client-%02d", i), "", "", "client",
			map[string]any{"name": fmt.Sprintf("Client %02d", i)})
		if i < 12 {
			id := fmt.Sprintf("category-self-%02d", i)
			self[id] = true
			seedRowIn(t, e, category, id, "", "", "self",
				map[string]any{"name": fmt.Sprintf("Primary %02d", i)})
		}
	}

	page := func(cursor string) (*ExecuteResult, []string) {
		t.Helper()
		res, err := e.Execute(ContextWithCursor(ownSession(t, e, "dev", auth.RoleDeveloper), cursor), `query categoriesAll()`)
		require.NoError(t, err)
		ids := []string{}
		for _, id := range res.Bundle.GetRootIds() {
			ids = append(ids, BareShortId(id))
		}
		return res, ids
	}
	first, firstIDs := page("")
	require.Len(t, firstIDs, 10, "a full first page: the client's categories were cut in SQL, before the window")
	require.NotEmpty(t, first.GetMeta().Cursor, "a full page continues")
	second, secondIDs := page(first.GetMeta().Cursor)
	require.Len(t, secondIDs, 2, "the rest of the primary account's categories")
	require.Empty(t, second.GetMeta().Cursor, "and then the read is exhausted")
	for _, id := range append(firstIDs, secondIDs...) {
		require.True(t, self[id], "%s is not the primary account's", id)
		delete(self, id)
	}
	require.Empty(t, self, "every primary account category once")
}

func TestBeingAddedOpensTheClientsRowsOnAnotherReplica(t *testing.T) {
	mountBoundaryReads(t)
	a, b, _, _, _ := twoReplicaEngines(t)
	seedHierarchy(t, a)
	seedBoundaryCast(t, a)
	seedBoardFor(t, a, "board-client", "client-owner", "client")

	readOnB := func() bool {
		t.Helper()
		return rootsVisibleTo(t, b, ownSession(t, b, "dev", auth.RoleDeveloper), `query boardsAll()`)["board-client"]
	}
	require.False(t, readOnB(), "dev reads no board of an account dev is not in")

	_, err := accessChange(t, a, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"dev"}, "role": "developer"})
	require.NoError(t, err)
	require.True(t, readOnB(), "the next read on the other replica, with no wait and no restart, opens the account's board")

	_, err = accessChange(t, a, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"dev"}, "remove": true})
	require.NoError(t, err)
	require.False(t, readOnB(), "and the next read after the removal closes it again: no cached answer outlives it")
}

// The four places where a person the boundary judges stops being answered as
// an organization operator. The boundary predicate cuts a client account a
// person is not in, so those four are seen only when the person IS in the
// account and the account's own decision refuses them. A client's deny on its
// own group binds a primary person it placed, in decisions about that account
// (TestAClientGroupsDenyBindsThePrimaryOwnerInThatAccountAndNowhereElse);
// here it must bind their reads of the account's organization-owned rows too,
// which are its groups (organizationOwnedConcept):
//
//	(a) a page of cachedGroups leaves the account's groups out in SQL, so every
//	    page but the last comes back full (accountScopeComparisonBase's member
//	    path, which asks organizationReadAllows per account);
//	(b) the row gate refuses the account's group (rowAuthzAdmitsMode's
//	    organization arm, the same organizationReadAllows);
//	(c) a page read before the deny is not answered from the cache after it,
//	    because the key carries the person's decision per account
//	    (organizationAuthorizationFingerprint). cachedGroups asks the cache to
//	    keep its pages, which it does for no read of an identity kind
//	    otherwise.
//
// organizationReadAllows asks about the account's data, so that is what the
// client denies. Over two engines: the deny is written on A and every read is
// made on B, whose cache nothing written on A invalidates. The capability
// catalog is the compiled one, under which the cluster owner reads data by
// role (clientGroupWorld's fake catalog grants no data read).
func TestAClientsDenyOnItsOwnGroupBindsAPlacedPrimaryPersonsReads(t *testing.T) {
	mountBoundaryReads(t)
	a, b, _, _, _ := twoReplicaEngines(t)
	seedAccountOwnedBy(t, a, "primary-owner", auth.RoleOwner, "self", "Primary")
	seedHierarchy(t, a)
	previousGrants, previousMembers := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	b.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(previousGrants); auth.SetMembershipSource(previousMembers) })
	// Names alternate between the two accounts in cachedGroups's order.
	self := map[string]bool{}
	for i := 0; i < 15; i++ {
		id := fmt.Sprintf("h%02d-client", 2*i)
		seedGroup(t, a, id, id, "custom", "client")
		if i < 12 {
			id := fmt.Sprintf("h%02d-self", 2*i+1)
			self[id] = true
			seedGroup(t, a, id, id, "custom", "self")
		}
	}
	// A page of ten, so that the read is paginated over the rows above.
	b.config.MaxWindow = 10
	admit(t, a, "primary-owner")
	reader := func() context.Context { return ownSession(t, b, "primary-owner", auth.RoleOwner) }
	page := func(cursor string) (ids []string, next string) {
		t.Helper()
		res, err := b.Execute(ContextWithCursor(reader(), cursor), `query cachedGroups()`)
		require.NoError(t, err)
		for _, id := range res.Bundle.GetRootIds() {
			ids = append(ids, BareShortId(id))
		}
		return ids, res.GetMeta().Cursor
	}
	hasClientGroup := func(ids []string) bool {
		for _, id := range ids {
			if strings.HasSuffix(id, "-client") {
				return true
			}
		}
		return false
	}
	hits := func() float64 { return metrics.ResultCacheQueryReadValue("cachedGroups", true) }

	// Before the deny the placed person reads the account's groups, and the
	// first page is cached on B.
	first, _ := page("")
	require.True(t, hasClientGroup(first), "precondition: the account the person is placed in shows them its groups")
	require.True(t, gateAdmitsStored(t, b, reader(), conceptIdentityGroup, "h00-client"), "precondition: the gate admits the account's group")
	b.cache.cache.Wait() // the cache takes an entry in asynchronously
	before := hits()
	page("")
	require.Equal(t, before+1, hits(), "precondition: the first page is answered from B's cache")

	// The client denies reading its data to its own group, on A.
	writeGrant(t, a, auth.SubjectKindGroup, "acct-client", auth.VerbRead, auth.ResourceData, auth.GrantDeny)
	require.False(t, decideAbout(t, b, "primary-owner", auth.RoleOwner, "client", auth.VerbRead, auth.ResourceData).Held,
		"precondition: on B the account's deny keeps the placed person out of its data")

	// (c) The page cached before the deny is not the answer after it.
	before = hits()
	page("")
	require.Equal(t, before, hits(), "(c) the first page read before the deny was answered from the cache after it")

	// (b) The gate refuses the account's group.
	require.False(t, gateAdmitsStored(t, b, reader(), conceptIdentityGroup, "h00-client"), "(b) the row gate admits a group of an account whose own decision refuses the person")

	// (a) Every page leaves the account's groups out and every page but the
	// last is full.
	cursor, pages := "", 0
	for {
		ids, next := page(cursor)
		pages++
		require.False(t, hasClientGroup(ids), "(a) page %d carries a group of the account that denied the person: %v", pages, ids)
		for _, id := range ids {
			delete(self, id)
		}
		if next == "" {
			break
		}
		require.Len(t, ids, 10, "(a) page %d is short but continues: the account's groups were cut after the window", pages)
		cursor = next
	}
	require.Empty(t, self, "(a) a primary account group was never listed")
}

func TestAnExpansionNamesNoRowOfAClientThePersonIsNotIn(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedRowIn(t, e, catalogCategory, "category-client", "", "", "client", map[string]any{"name": "Client category"})
	seedRowIn(t, e, catalogListing, "listing-self", "", "", "self", map[string]any{"categoryId": catalogCategory + ":category-client"})

	read := func(user string, role auth.Role) (nodes, edges, roots map[string]bool) {
		t.Helper()
		res, err := e.Execute(ownSession(t, e, user, role), `query listingsAll()`)
		require.NoError(t, err)
		nodes, edges, roots = map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, n := range res.Bundle.GetNodes() {
			nodes[BareShortId(n.GetId())] = true
		}
		for _, edge := range res.Bundle.GetEdges() {
			edges[BareShortId(edge.GetFromId())] = true
			edges[BareShortId(edge.GetToId())] = true
		}
		for _, id := range res.Bundle.GetRootIds() {
			roots[BareShortId(id)] = true
		}
		return nodes, edges, roots
	}

	// Control: a person in the account is shown the category the listing expands to.
	ownerNodes, ownerEdges, _ := read("primary-owner", auth.RoleOwner)
	require.True(t, ownerNodes["listing-self"] && ownerNodes["category-client"] && ownerEdges["category-client"],
		"the expansion reaches the category for a person in its account, so the cut below is the boundary's")

	nodes, edges, roots := read("dev", auth.RoleDeveloper)
	require.True(t, nodes["listing-self"], "dev reads the primary account's listing")
	require.False(t, nodes["category-client"], "the bundle holds no node of an account dev is not in")
	require.False(t, edges["category-client"], "nor an edge naming it")
	require.False(t, roots["category-client"], "nor a root id naming it")
}

// Nobody is in an archived client account (clientAccountRoles counts active
// accounts only), so a place it gave stops opening its rows when it is
// archived.
func TestAnArchivedClientAccountsRowsAreReadByNobodyFromThePrimarySide(t *testing.T) {
	mountCatalogKinds(t)
	e := boundaryCast(t)
	placeStaff(t, e, "third", "primary-owner", auth.AccountViewer)
	// A board, which the account's people read through the tier's account
	// arm: a private row of client-owner's is no row of a Viewer's, the
	// cluster owner included (client_boundary_cluster_owner.go).
	seedBoardFor(t, e, "board-third", "client-owner", "third")
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	require.True(t, rootsVisibleTo(t, e, owner(), rawRead(catalogBoard))["board-third"],
		"while the account is active, the cluster owner it admitted reads its board")

	// The account's row, stored again as archived.
	time.Sleep(2 * time.Millisecond)
	seedAuthorityFixture(t, e, conceptAccount, "third", map[string]any{"ownerUserId": "client-owner", "name": "Third", "status": "archived", "domainStatus": "unverified"})

	for _, person := range []struct {
		user string
		role auth.Role
	}{{"dev", auth.RoleDeveloper}, {"primary-owner", auth.RoleOwner}, {"own2", auth.RoleOwner}} {
		ctx := func() context.Context { return ownSession(t, e, person.user, person.role) }
		require.False(t, rootsVisibleTo(t, e, ctx(), rawRead(catalogBoard))["board-third"], "%s reads a row of an archived client account", person.user)
		require.False(t, gateAdmitsStored(t, e, ctx(), catalogBoard, "board-third"), "the gate for %s", person.user)
	}
	require.True(t, rootsVisibleTo(t, e, auth.ContextWithSystemActor(context.Background(), "boundary-reads"), rawRead(catalogBoard))["board-third"],
		"the cluster acting for itself still reads it")
}

func TestAOneRowReadByIdOfAClientsRowIsRefusedOutsideTheAccount(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedBoardFor(t, e, "board-client", "client-owner", "client")
	logStatements(e.database())
	const id = catalogBoard + ":board-client"
	query := `query boardById(boardId: "board-client")`

	refused, statements := readNaming(t, e, ownSession(t, e, "dev", auth.RoleDeveloper), id, query)
	requireFunctionScan(t, statements, id, "")
	require.Empty(t, refused.Bundle.GetRootIds(), "a judged person outside the account reads nothing through the one-row path")
	require.Len(t, statements, 1, "the refusal is the scan's own WHERE clause: no candidate came back to be rechecked")

	admitted, statements := readNaming(t, e, ownSession(t, e, "primary-owner", auth.RoleOwner), id, query)
	requireFunctionScan(t, statements, id, "")
	require.Equal(t, []string{id}, admitted.Bundle.GetRootIds(), "a person in the account reads it through the same path")
}

// An invitation's accountId relationship names `account`, which in the
// identity concepts' file binds v1:identity:account, so the engine stores the
// account an invitation is for as v1:identity:account:<id>. The boundary's
// SQL half matches that spelling as the row gate does, bare id against bare
// id: otherwise every invitation recorded under an account, the primary
// account's included, would be cut in SQL from a judged reader and admitted
// by the gate, and primary staff's own lists of pending invitations would
// lose them.
func TestAnInvitationRecordedUnderAnAccountIsReadThroughBothHalves(t *testing.T) {
	e := boundaryCast(t)
	const invitation = "v1:identity:invitation"
	issue := func(ctx context.Context, id, account string) {
		t.Helper()
		call, err := langparser.RenderCall("createUserInvitation", map[string]any{
			"invitationId": id, "email": id + "@example.test", "tokenHash": "hash-" + id, "expiresAt": "2030-01-01T00:00:00Z",
			"inviterId": "primary-owner", "inviterName": "primary-owner@example.test", "role": "viewer",
			"groupIds": []string{"acct-" + account}, "accountId": account,
		})
		require.NoError(t, err)
		_, err = e.Execute(ctx, "mutation "+call)
		require.NoError(t, err, "issuing %s", id)
	}
	// As the identity node issues them: the inviter's own session, stamped
	// internal origin for the one write (createUserInvitation is @serverOnly).
	// "third" has not placed the primary owner, so its invitation is filed by
	// the cluster acting for itself, as an owner invitation is.
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	issue(auth.ContextWithInternalOrigin(owner()), "inv-self", "self")
	issue(auth.ContextWithInternalOrigin(owner()), "inv-client", "client")
	issue(auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "account-owner-invitation")), "inv-third", "third")
	require.Equal(t, "v1:identity:account:client", storedVersionOf(t, e, invitation, "inv-client")["accountId"],
		"precondition: the engine stores the identity domain's spelling")

	stored := []string{"inv-self", "inv-client", "inv-third"}
	want := map[string]bool{"inv-self": true, "inv-client": true}
	for _, reader := range []struct {
		name string
		ctx  func() context.Context
	}{
		{"the primary owner in their own session", owner},
		{"the primary owner borrowed", func() context.Context { return borrowedRequest(e, "primary-owner") }},
	} {
		ctx := reader.ctx
		require.Equal(t, want, boundaryRowsSelectedBySQL(t, e, ctx(), invitation, stored), "%s: the SQL half", reader.name)
		require.Equal(t, want, boundaryRowsAdmittedByTheGate(t, e, ctx(), invitation, stored), "%s: the row gate", reader.name)
	}

	// The reads primary staff make: the pending list and the one by id, each cut
	// in SQL.
	pending := rootsVisibleTo(t, e, owner(), `query pendingUserInvitations()`)
	require.Equal(t, want, pending, "the pending list holds the invitations of the accounts the primary owner is in, and no other")
	for _, id := range stored {
		byID := rootsVisibleTo(t, e, owner(), fmt.Sprintf(`query invitationById(invitationId: %s)`, langparser.QuoteString(invitation+":"+id)))
		require.Equal(t, want[id], byID[id], "invitationById %s", id)
	}

	// A judged person in no client account reads the primary account's only, in
	// the pending list and in the list of one account.
	for name, ctx := range map[string]context.Context{
		"a primary developer": ownSession(t, e, "dev", auth.RoleDeveloper), "a primary admin": ownSession(t, e, "adm", auth.RoleAdmin),
	} {
		require.Equal(t, map[string]bool{"inv-self": true}, rootsVisibleTo(t, e, ctx, `query pendingUserInvitations()`), "%s in no client account", name)
		require.Equal(t, map[string]bool{"inv-self": true}, rootsVisibleTo(t, e, ctx, `query invitationsForAccount(accountId: "v1:identity:account:self")`), "%s, of the primary account", name)
		require.Empty(t, rootsVisibleTo(t, e, ctx, `query invitationsForAccount(accountId: "v1:identity:account:client")`), "%s, of a client's", name)
	}

	// Nobody the boundary does not judge is cut by it.
	member := func() context.Context { return ownSession(t, e, "member", clientOwnerRole) }
	all := map[string]bool{"inv-self": true, "inv-client": true, "inv-third": true}
	require.Equal(t, all, boundaryRowsSelectedBySQL(t, e, member(), invitation, stored), "a client's own member: the SQL half")
	require.Equal(t, all, boundaryRowsAdmittedByTheGate(t, e, member(), invitation, stored), "a client's own member: the row gate")

	// The kind leaves its rows to the queries that state who may call them, so
	// that member may not call one, and a raw read has rows for nobody.
	for _, statement := range []string{`query pendingUserInvitations()`, `query invitationsForAccount(accountId: "v1:identity:account:client")`} {
		_, err := e.Execute(member(), statement)
		require.ErrorContains(t, err, "requires the create on admission capability", statement)
	}
	for name, ctx := range map[string]context.Context{
		"the primary owner": owner(), "a primary developer": ownSession(t, e, "dev", auth.RoleDeveloper), "a client's own member": member(),
	} {
		require.Empty(t, rootsVisibleTo(t, e, ctx, rawRead(invitation)), "the raw read of %s", name)
	}
}
