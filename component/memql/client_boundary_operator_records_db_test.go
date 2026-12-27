package memql

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/stretchr/testify/require"
)

// The pure cluster-owner tier inside a client account
// (client_boundary_cluster_owner.go). The kinds that declare
// @rowAuthz(clusterOwner), with or without a read floor (here the catalog's
// supplier and offer, and its dispatch), stay with the owner ROLE acting as
// themselves, inside and outside client accounts, whether or not a client
// placed them and at whatever role: for that person those kinds are exempt from
// the client boundary's read and write halves and from the hold that keeps a
// judged person inside a client account to the role it gave them. "The owner
// role" is read from the person's STORED role, so a demoted owner whose session
// still says owner gets nothing. Everything else is as built: a client member's
// private row (the owned tier with the cluster-owner second arm) keeps the
// boundary and the hold, a primary developer's read floor stays under the
// boundary, and a client's own people gain nothing.
//
// THE CAST is boundaryCast's: primary-owner (the cluster owner, a Developer of
// "client" after the transfer, the owner of "other"), own2 (a second
// owner-role person in no client account), dev and adm (primary staff in no
// account), the client's own people (client-owner, its Owner; developer-a,
// developer-b and member, its Viewers; all with the cluster role viewer), and
// "third", a client account nobody from the primary side is in. THE KINDS are
// the catalog's (catalogCast): a supplier (the tier with a read floor), an
// offer under it and a dispatch under a group (the tier alone); a member's bin
// and sheet are their own rows, and a board an account's.

// The stamp asks an account a person's write names before placement does
// (callerMayWriteAccount); on an operator record it gives the owner role the
// answer placement gives.
func TestTheStampLetsTheOwnerRoleNameAClientAccountOnAnOperatorRecord(t *testing.T) {
	mountCatalogKinds(t)
	e, _, db, _, _ := twoReplicaEngines(t)
	f := stampFixtureOn(t, e, db, "stamp-operator-record")
	owner := "stamp-oprec-owner-" + f.suffix
	seedPrincipal(t, f.engine, owner, auth.RoleOwner)
	seedCastOwner(t, e)
	offer := func() map[string]any {
		return map[string]any{"supplierId": "stamp-oprec-supplier-" + f.suffix, "number": "Q-1", "status": "draft", "accountId": f.beta}
	}
	stored := f.mustInsert(f.person(owner, auth.RoleOwner), catalogOffer, f.id("offer"), offer())
	require.Equal(t, f.beta, f.accountOf(catalogOffer, stored), "the offer is filed under the account the owner named")

	// An item is no operator record: the account it names is still held to
	// the accounts the owner is in.
	item := itemPayload()
	item["accountIds"] = []string{f.beta}
	_, err := f.insert(f.person(owner, auth.RoleOwner), catalogItem, f.id("item"), item)
	require.ErrorContains(t, err, "organization_forbidden")

	// Demoted, with a session that still says owner: the stored role decides.
	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, f.engine, owner, auth.RoleAdmin)
	_, err = f.insert(f.person(owner, auth.RoleOwner), catalogOffer, f.id("offer"), offer())
	require.ErrorContains(t, err, "organization_forbidden")
}

// operatorRecords writes, recorded under account, a supplier, an offer of that
// supplier and a dispatch of the account's own group, every field each kind
// requires present so a write the rules admit over them validates, and returns
// the stored ids by kind.
func operatorRecords(t *testing.T, e *MemQLEngine, account string) map[string][]string {
	t.Helper()
	supplier, offer, dispatch := "supplier-"+account, "offer-"+account, "dispatch-"+account
	seedRowIn(t, e, catalogSupplier, supplier, "", "", account, map[string]any{"name": "Supplier of " + account})
	seedRowIn(t, e, catalogOffer, offer, "", "", account, map[string]any{"supplierId": supplier, "number": "Q-" + account, "status": "draft"})
	seedRowIn(t, e, catalogDispatch, dispatch, "", "", account, map[string]any{"groupId": conceptIdentityGroup + ":acct-" + account, "status": "queued"})
	return map[string][]string{catalogSupplier: {supplier}, catalogOffer: {offer}, catalogDispatch: {dispatch}}
}

// allOf is every id rows holds, as a read's answer.
func allOf(rows map[string][]string) map[string]bool {
	out := map[string]bool{}
	for _, stored := range rows {
		for _, id := range stored {
			out[id] = true
		}
	}
	return out
}

// byIdRead is the raw read bound to one row by its id.
func byIdRead(concept, id string) string {
	return fmt.Sprintf(`concept==%s && id==%s`, langparser.QuoteString(concept), langparser.QuoteString(id))
}

// otherDispatchStatus is the dispatch status a write changes status to.
func otherDispatchStatus(status any) string {
	if status == "sent" {
		return "queued"
	}
	return "sent"
}

// changesOperatorRecords renames account's supplier and sets its dispatch's
// status, each through the raw insert, as ctx, and requires each to be stored.
// status must differ from the dispatch's stored status, so the stored value
// shows the write.
func changesOperatorRecords(t *testing.T, e *MemQLEngine, ctx func() context.Context, who, account, name, status string) {
	t.Helper()
	require.NoError(t, writeOn(e, ctx(), rawInsertOf(t, catalogSupplier, "supplier-"+account, map[string]any{"name": name})), "%s changes %s's supplier", who, account)
	require.Equal(t, name, storedVersionOf(t, e, catalogSupplier, "supplier-"+account)["name"], "%s: the supplier's name", who)
	require.NotEqual(t, status, storedVersionOf(t, e, catalogDispatch, "dispatch-"+account)["status"], "fixture: the status %s writes is not the stored one", who)
	require.NoError(t, writeOn(e, ctx(), rawInsertOf(t, catalogDispatch, "dispatch-"+account, map[string]any{"status": status})), "%s changes %s's dispatch", who, account)
	require.Equal(t, status, storedVersionOf(t, e, catalogDispatch, "dispatch-"+account)["status"], "%s: the dispatch's status", who)
}

// refusedOperatorRecords requires both writes of changesOperatorRecords to be
// refused, and nothing stored.
func refusedOperatorRecords(t *testing.T, e *MemQLEngine, ctx func() context.Context, who, account string) {
	t.Helper()
	name := storedVersionOf(t, e, catalogSupplier, "supplier-"+account)["name"]
	require.Error(t, writeOn(e, ctx(), rawInsertOf(t, catalogSupplier, "supplier-"+account, map[string]any{"name": "Renamed by " + who})), "%s changed %s's supplier", who, account)
	require.Equal(t, name, storedVersionOf(t, e, catalogSupplier, "supplier-"+account)["name"])
	status := storedVersionOf(t, e, catalogDispatch, "dispatch-"+account)["status"]
	require.Error(t, writeOn(e, ctx(), rawInsertOf(t, catalogDispatch, "dispatch-"+account, map[string]any{"status": otherDispatchStatus(status)})), "%s changed %s's dispatch", who, account)
	require.Equal(t, status, storedVersionOf(t, e, catalogDispatch, "dispatch-"+account)["status"])
}

// operatorCredential is the operator credential's actor: the operator subject,
// the owner role, and the operator claim its key carries.
func operatorCredential() context.Context {
	claims := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
	return auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), claims), auth.FallbackFromClaims(claims))
}

func TestTheOwnerRoleReadsAndChangesAClientsOperatorRecordsWithNoPlace(t *testing.T) {
	e := catalogCast(t)
	rows := operatorRecords(t, e, "third")
	seedRowIn(t, e, catalogBin, "bin-third", "ownerUserId", userRef("member"), "third", map[string]any{"name": "A member's bin"})
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	require.Empty(t, inAccountOf(t, e, "third", "primary-owner"), "fixture: no place in third")

	// Through the SQL half and the row gate, which must agree (readsOf), a
	// read bound to one id, and the unbound browse.
	require.Equal(t, allOf(rows), readsOf(t, e, owner, "the primary owner, not placed", rows))
	require.True(t, rootsVisibleTo(t, e, owner(), byIdRead(catalogSupplier, "supplier-third"))["supplier-third"], "the supplier, by id")
	require.True(t, rootsVisibleTo(t, e, owner(), byIdRead(catalogDispatch, "dispatch-third"))["dispatch-third"], "the dispatch, by id")
	require.True(t, rootsVisibleTo(t, e, owner(), rawRead(catalogOffer))["offer-third"], "the unbound browse of the offers")

	// They change the supplier and the dispatch, the escape the tier gives the
	// cluster owner applying.
	changesOperatorRecords(t, e, owner, "the primary owner, not placed", "third", "Renamed by the primary owner", "sent")

	// A second owner-role person is the owner role too. Where the organization has an owner of its
	// own nobody is that: own2 is a developer there, whatever their session still says.
	own2 := func() context.Context { return ownSession(t, e, "own2", auth.RoleOwner) }
	if castHasTwoOwners {
		require.Empty(t, readsOf(t, e, own2, "own2", rows))
		refusedOperatorRecords(t, e, own2, "own2", "third")
	} else {
		require.Equal(t, allOf(rows), readsOf(t, e, own2, "own2", rows))
		changesOperatorRecords(t, e, own2, "own2", "third", "Renamed by own2", "queued")
	}

	// Only these kinds: a member's private bin in the same account is still
	// behind the boundary, for reading and for changing.
	bin := map[string][]string{catalogBin: {"bin-third"}}
	require.Empty(t, readsOf(t, e, owner, "the primary owner, a member's bin", bin))
	require.ErrorIs(t, writeOn(e, owner(), renameBinCall(t, "bin-third", "Renamed")), ErrOrganizationRowForbidden)
	require.Equal(t, "A member's bin", storedVersionOf(t, e, catalogBin, "bin-third")["name"])
}

func TestTheOwnerRolePlacedAsAViewerStillReadsAndChangesThem(t *testing.T) {
	e := catalogCast(t)
	rows := operatorRecords(t, e, "client")
	demoteToViewer(t, e)
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }

	require.Equal(t, allOf(rows), readsOf(t, e, owner, "the primary owner, a Viewer", rows))
	require.True(t, rootsVisibleTo(t, e, owner(), byIdRead(catalogSupplier, "supplier-client"))["supplier-client"])
	// A Viewer changes none of the account's data, and placement holds a new
	// row to accounts the writer is in at Member or above: neither binds them
	// on these kinds, nor does the hold of the tier's escape.
	changesOperatorRecords(t, e, owner, "the primary owner, a Viewer", "client", "Renamed by a Viewer", "sent")
	changesOperatorRecords(t, e, func() context.Context { return auth.ContextWithInternalOrigin(owner()) }, "a Viewer's server code", "client", "Renamed by a Viewer's server code", "queued")
	require.NoError(t, writeOn(e, owner(), rawInsertOf(t, catalogSupplier, "supplier-viewer", map[string]any{
		"name": "A Viewer's supplier", "accountId": "client",
	})), "a Viewer files a new operator record in the account")
	require.Equal(t, "client", bareAccount(storedVersionOf(t, e, catalogSupplier, "supplier-viewer")["accountId"]))
}

// Placement, for a new operator record of an account they are not in. The stamp
// leaves an account that server code names to the code's author, so a write
// under internal origin is decided by the placement rule; the stamp's own check
// is TestTheStampLetsTheOwnerRoleNameAClientAccountOnAnOperatorRecord's.
func TestTheOwnerRoleFilesANewOperatorRecordInAClientAccountWithNoPlace(t *testing.T) {
	e := catalogCast(t)
	supplier := func(id, account string) string {
		return rawInsertOf(t, catalogSupplier, id, map[string]any{"name": "Supplier " + id, "accountId": account})
	}
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	placed := func() context.Context { return auth.ContextWithInternalOrigin(owner()) }
	require.NoError(t, writeOn(e, placed(), supplier("supplier-owner", "third")))
	require.Equal(t, "third", bareAccount(storedVersionOf(t, e, catalogSupplier, "supplier-owner")["accountId"]))
	require.NoError(t, writeOn(e, owner(), supplier("supplier-own-session", "third")), "and in their own session, the stamp asked first")
	require.Equal(t, "third", bareAccount(storedVersionOf(t, e, catalogSupplier, "supplier-own-session")["accountId"]))

	// Only operator records: a board is the account's data, and the owner
	// files none in an account that has not added them.
	board := rawInsertOf(t, catalogBoard, "board-owner-third", map[string]any{
		"ownerUserId": "primary-owner", "title": "board-owner-third", "status": "draft", "accountId": "third",
	})
	require.ErrorIs(t, writeOn(e, owner(), board), ErrClientAccountNotJoined)
	require.Nil(t, storedVersionOf(t, e, catalogBoard, "board-owner-third"))

	// Demoted, with a session that still says owner: placement, decided by the
	// stored role, holds the row to the accounts they are in, and in their own
	// session the stamp refuses it first.
	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, e, "primary-owner", auth.RoleAdmin)
	require.ErrorIs(t, writeOn(e, placed(), supplier("supplier-demoted", "third")), ErrClientAccountNotJoined)
	require.Nil(t, storedVersionOf(t, e, catalogSupplier, "supplier-demoted"))
	require.ErrorContains(t, writeOn(e, owner(), supplier("supplier-demoted-own", "third")),
		"organization_forbidden: you are not a member of the account this v1:catalog:supplier row names")
	require.Nil(t, storedVersionOf(t, e, catalogSupplier, "supplier-demoted-own"))
}

// A badge is not the owner role acting (primaryOwnerActs), whoever wears it. In a client
// account that has not added them it reads and changes no operator record, through whichever
// read, and the server files none there in its name. The same person's own session does all
// of it, and the server does for them without a badge.
func TestAnOwnersBadgeReachesNoOperatorRecordOfAnAccountTheyAreNotIn(t *testing.T) {
	e := catalogCast(t)
	rows := operatorRecords(t, e, "third")
	supplier := func(id string) string {
		return rawInsertOf(t, catalogSupplier, id, map[string]any{"name": "Supplier " + id, "accountId": "third"})
	}
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	require.Equal(t, allOf(rows), readsOf(t, e, owner, "the primary owner, in their own session", rows))

	for _, terminal := range []string{"developer", "admin", "writer"} {
		badge := func() context.Context { return badgeAt(t, e, "primary-owner", terminal) }
		who := "an owner's badge at a terminal of the role " + terminal
		require.Empty(t, readsOf(t, e, badge, who, rows))
		require.False(t, rootsVisibleTo(t, e, badge(), byIdRead(catalogSupplier, "supplier-third"))["supplier-third"], "%s: the supplier, by id", who)
		require.False(t, rootsVisibleTo(t, e, badge(), rawRead(catalogOffer))["offer-third"], "%s: the unbound browse of the offers", who)
		refusedOperatorRecords(t, e, badge, who, "third")

		filed := "supplier-by-a-badge-" + terminal
		require.ErrorIs(t, writeOn(e, auth.ContextWithInternalOrigin(badge()), supplier(filed)), ErrClientAccountNotJoined, who)
		require.Error(t, writeOn(e, badge(), supplier(filed)), who)
		require.Nil(t, storedVersionOf(t, e, catalogSupplier, filed), who)
	}

	require.Equal(t, allOf(rows), readsOf(t, e, owner, "the primary owner, in their own session again", rows))
	changesOperatorRecords(t, e, owner, "the primary owner, in their own session", "third", "Renamed in their own session", "sent")
	for id, filed := range map[string]context.Context{
		"supplier-own-session": auth.ContextWithInternalOrigin(owner()),
		"supplier-for-them":    auth.ContextWithInternalOrigin(borrowedRequest(e, "primary-owner")),
	} {
		require.NoError(t, writeOn(e, filed, supplier(id)), id)
		require.Equal(t, "third", bareAccount(storedVersionOf(t, e, catalogSupplier, id)["accountId"]), id)
	}
}

// Placed at any role, they hold that role and nothing more on a client member's
// private row; the operator records stay theirs at every role.
func TestAtEveryPlaceTheOwnerHoldsOnlyItsRoleOnAMembersPrivateRow(t *testing.T) {
	e := catalogCast(t)
	rows := operatorRecords(t, e, "client")
	seedRowIn(t, e, catalogBin, "bin-member", "ownerUserId", userRef("member"), "client", map[string]any{"name": "A member's bin"})
	seedRowIn(t, e, catalogSheet, "sheet-member", "ownerUserId", userRef("member"), "client", map[string]any{"title": "A member's sheet", "body": "private"})
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	bin := map[string][]string{catalogBin: {"bin-member"}}

	for i, place := range []struct {
		role auth.AccountRole
		err  error
	}{
		{auth.AccountViewer, ErrClientAccountViewer},
		{auth.AccountMember, ErrClientAccountRoleBinds},
		{auth.AccountDeveloper, ErrClientAccountRoleBinds},
		{auth.AccountAdmin, ErrClientAccountRoleBinds},
	} {
		_, err := accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"primary-owner"}, "role": string(place.role)})
		require.NoError(t, err)
		require.Equal(t, place.role, inAccountOf(t, e, "client", "primary-owner"), "fixture: the account made them %s", place.role)

		require.Empty(t, readsOf(t, e, owner, "the primary owner, "+string(place.role)+", a member's bin", bin))
		require.ErrorIs(t, writeOn(e, owner(), renameBinCall(t, "bin-member", "Renamed")), place.err, "the bin, as %s", place.role)
		require.ErrorIs(t, writeOn(e, owner(), rawInsertOf(t, catalogSheet, "sheet-member", map[string]any{"title": "Changed"})), place.err, "the sheet, as %s", place.role)

		require.Equal(t, allOf(rows), readsOf(t, e, owner, "the primary owner, "+string(place.role), rows))
		changesOperatorRecords(t, e, owner, "the primary owner, "+string(place.role), "client", "Renamed as "+string(place.role), []string{"sent", "queued", "sent", "queued"}[i])
	}
	require.Equal(t, "A member's bin", storedVersionOf(t, e, catalogBin, "bin-member")["name"])
	require.Equal(t, "A member's sheet", storedVersionOf(t, e, catalogSheet, "sheet-member")["title"])
}

// The read floor names a rank, and the owner role's exemption is for the owner
// role alone: a primary developer nobody placed reads no client's supplier
// through it.
func TestAPrimaryDeveloperWithNoPlaceStillReadsNoClientStore(t *testing.T) {
	e := catalogCast(t)
	rows := operatorRecords(t, e, "third")
	dev := func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }
	require.Empty(t, readsOf(t, e, dev, "dev, not placed", rows))
	require.False(t, rootsVisibleTo(t, e, dev(), byIdRead(catalogSupplier, "supplier-third"))["supplier-third"])
	require.False(t, rootsVisibleTo(t, e, dev(), rawRead(catalogSupplier))["supplier-third"])
	refusedOperatorRecords(t, e, dev, "dev, not placed", "third")
	// The primary account's supplier is read from the floor.
	seedRowIn(t, e, catalogSupplier, "supplier-self", "", "", "self", map[string]any{"name": "Supplier of self"})
	require.True(t, rootsVisibleTo(t, e, dev(), byIdRead(catalogSupplier, "supplier-self"))["supplier-self"])
}

func TestAClientsOwnOwnerReachesNoOperatorRecord(t *testing.T) {
	e := catalogCast(t)
	rows := operatorRecords(t, e, "client")
	clientOwner := func() context.Context { return ownSession(t, e, "client-owner", clientOwnerRole) }
	require.Equal(t, auth.AccountOwner, inAccountOf(t, e, "client", "client-owner"), "fixture: the account's own Owner")
	require.Empty(t, readsOf(t, e, clientOwner, "the client's own Owner", rows))
	require.False(t, rootsVisibleTo(t, e, clientOwner(), byIdRead(catalogSupplier, "supplier-client"))["supplier-client"])
	refusedOperatorRecords(t, e, clientOwner, "the client's own Owner", "client")

	// A token that still says owner, for a person whose row says viewer, is
	// judged by the boundary and is no owner role to the exemption: the stored
	// role is not the owner's. In "other", an account the person is not in,
	// it reads and changes nothing. (In their own accounts such a token keeps
	// what the role on the context reaches there, the read floor among them,
	// which is the stated limit of the read floor and not this rule's.)
	other := operatorRecords(t, e, "other")
	claims := map[string]any{"sub": conceptIdentityUser + ":client-owner", "role": string(auth.RoleOwner)}
	stale := func() context.Context {
		return contextWithAccountScopeMemo(auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), claims), auth.FallbackFromClaims(claims)), e)
	}
	require.Empty(t, readsOf(t, e, stale, "the client's Owner with a token that says owner", other))
	refusedOperatorRecords(t, e, stale, "the client's Owner with a token that says owner", "other")
}

// "The owner role" is the person's stored role, read once per request as the
// boundary reads it, in their own session and in a borrow of them alike: a
// person demoted from owner whose session still says owner gets nothing, and a
// read cached while they were the owner is not served to them after.
func TestADemotedOwnerWhoseSessionStillSaysOwnerGetsNothing(t *testing.T) {
	e := catalogCast(t)
	rows := operatorRecords(t, e, "third")
	clientRows := operatorRecords(t, e, "client")
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	borrowedServer := func() context.Context { return auth.ContextWithInternalOrigin(borrowedRequest(e, "primary-owner")) }
	call := byIdRead(catalogSupplier, "supplier-third")
	hits := func() float64 { return metrics.ResultCacheQueryReadValue(metrics.AdhocQueryLabel, true) }

	// The owner: read twice, the second answered from the cache. A borrow of
	// them, under internal origin, changes the dispatch.
	require.True(t, rootsVisibleTo(t, e, owner(), call)["supplier-third"])
	e.cache.cache.Wait() // the cache takes an entry in asynchronously
	start := hits()
	require.True(t, rootsVisibleTo(t, e, owner(), call)["supplier-third"])
	require.Equal(t, start+1, hits(), "precondition: the read is answered from the cache")
	require.NoError(t, writeOn(e, borrowedServer(), rawInsertOf(t, catalogDispatch, "dispatch-third", map[string]any{"status": "sent"})), "a borrow of the owner")
	keyAsOwner := keyOf(e, owner(), mustPlan(t, e, call))

	// Demoted to admin; their session still carries the owner role.
	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, e, "primary-owner", auth.RoleAdmin)
	require.NotEqual(t, keyAsOwner, keyOf(e, owner(), mustPlan(t, e, call)), "the key moved with the stored role")
	start = hits()
	require.False(t, rootsVisibleTo(t, e, owner(), call)["supplier-third"], "demoted, they read no client supplier, and the entry cached before was not served")
	require.Equal(t, start, hits(), "the demoted read was not answered from the cache")
	require.Empty(t, readsOf(t, e, owner, "the demoted owner", rows))
	refusedOperatorRecords(t, e, owner, "the demoted owner", "third")
	require.Error(t, writeOn(e, borrowedServer(), rawInsertOf(t, catalogDispatch, "dispatch-third", map[string]any{"status": "queued"})), "a borrow of the demoted owner")
	require.Equal(t, "sent", storedVersionOf(t, e, catalogDispatch, "dispatch-third")["status"])
	// Where they are placed (a Developer of client) they hold that role: no
	// dispatch of the account, the tier being the cluster owner's alone.
	require.False(t, readsOf(t, e, owner, "the demoted owner in client", map[string][]string{catalogDispatch: clientRows[catalogDispatch]})["dispatch-client"])

	// The owner again: the next request reads it.
	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, e, "primary-owner", auth.RoleOwner)
	require.True(t, rootsVisibleTo(t, e, owner(), call)["supplier-third"])
	require.Equal(t, allOf(rows), readsOf(t, e, owner, "the owner again", rows))
}

// mustPlan is the parsed plan of one call, for its cache signature.
func mustPlan(t *testing.T, e *MemQLEngine, call string) *QueryPlan {
	t.Helper()
	plan, err := e.parseWithFunctions(call, e.functions)
	require.NoError(t, err)
	return plan
}

// Nobody the boundary does not judge sees a change.
func TestTheClusterAndTheOperatorCredentialStillReachEveryOperatorRecord(t *testing.T) {
	e := catalogCast(t)
	rows := operatorRecords(t, e, "third")
	for _, actor := range []struct {
		name string
		ctx  func() context.Context
	}{
		{"the operator credential", operatorCredential},
		{"the cluster acting for itself", func() context.Context { return auth.ContextWithSystemActor(context.Background(), "operator-records") }},
		{"a server actor holding the owner role", edgePublishContext},
	} {
		require.Equal(t, allOf(rows), readsOf(t, e, actor.ctx, actor.name, rows))
	}
	changesOperatorRecords(t, e, operatorCredential, "the operator credential", "third", "Renamed by the operator credential", "sent")
	changesOperatorRecords(t, e, edgePublishContext, "a server actor holding the owner role", "third", "Renamed by a server actor", "queued")
}

// Two replicas over one Postgres agree: the stored role is read per request, so
// a demotion written on one is the answer on the other at its next request,
// and the other's cache does not serve the answer it gave before.
func TestTwoReplicasAgreeOnTheOwnerRolesOperatorRecords(t *testing.T) {
	mountCatalogKinds(t)
	a, b, _, _, _ := twoReplicaEngines(t)
	seedHierarchy(t, a)
	seedBoundaryCast(t, a)
	operatorRecords(t, a, "third")
	call := byIdRead(catalogSupplier, "supplier-third")
	readOnB := func() bool {
		t.Helper()
		return rootsVisibleTo(t, b, ownSession(t, b, "primary-owner", auth.RoleOwner), call)["supplier-third"]
	}
	require.True(t, readOnB(), "the owner role reads a client's supplier on the other replica")
	require.True(t, readOnB())

	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, a, "primary-owner", auth.RoleAdmin)
	require.False(t, readOnB(), "demoted on one replica, the other's next read does not open it")

	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, a, "primary-owner", auth.RoleOwner)
	require.True(t, readOnB(), "and the owner again is the answer at the next read")
	require.NoError(t, writeOn(b, ownSession(t, b, "primary-owner", auth.RoleOwner), rawInsertOf(t, catalogSupplier, "supplier-third", map[string]any{"name": "Renamed on the other replica"})))
	require.Equal(t, "Renamed on the other replica", storedVersionOf(t, a, catalogSupplier, "supplier-third")["name"])
}
