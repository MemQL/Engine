package memql

import (
	"context"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// tierRowsSelectedBySQL compiles the read a bound query over concept carries
// (the tier enforceRowAuthzOnPlan injects, with the boundary's and the rule's
// nodes beside it), through the plan path's rewrite and lowered for ctx the way
// evaluateExpressionSetWithContext lowers a read, and returns the bare ids,
// among stored, that the compiled filter selects.
func tierRowsSelectedBySQL(t *testing.T, e *MemQLEngine, ctx context.Context, concept string, stored []string) map[string]bool {
	t.Helper()
	plan := &QueryPlan{Root: &constantBoolExpression{value: true}, BoundConcept: concept}
	require.NoError(t, enforceRowAuthzOnPlan(plan))
	require.True(t, plan.RowAuthzInjected, "%s declares a tier", concept)
	require.NoError(t, rewriteFilterFieldRefs(plan.Root))
	ctx = contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, e), e)
	expr, err := resolveActorReferences(ctx, plan.Root)
	require.NoError(t, err)
	expr = e.resolveCanonicalIdComparisons(ctx, expr)
	expr = e.canonicalizeRelationshipComparisons(ctx, expr, concept)
	expr = e.lowerAccountScope(ctx, e.lowerRankScope(ctx, expr))
	filter, ok := e.tryCompileCombinedFilter(ctx, expr, concept)
	require.True(t, ok, "the injected tier for %s must compile to one SQL filter, or a page is cut after the scan", concept)
	ids := make([]string, 0, len(stored))
	for _, id := range stored {
		ids = append(ids, concept+":"+id)
	}
	var rows []memorynodes.MemoryNode
	q := e.database().NewSelect().Model(&rows).Where("concept = ?", concept).Where("id IN (?)", bun.In(ids))
	if filter.sql != "" {
		q = q.Where(filter.sql, filter.args...)
	}
	require.NoError(t, q.Scan(ctx))
	out := map[string]bool{}
	for _, row := range rows {
		out[BareShortId(row.ID)] = true
	}
	return out
}

// tierRowsAdmittedByTheGate is the bare ids, among stored, the row gate of a
// filtered read admits over the rows as stored (gateAdmitsStored).
func tierRowsAdmittedByTheGate(t *testing.T, e *MemQLEngine, ctx context.Context, concept string, stored []string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, id := range stored {
		if gateAdmitsStored(t, e, ctx, concept, id) {
			out[id] = true
		}
	}
	return out
}

// clusterOwnerArmRows writes the rows this file reads, each owned by member
// where its kind has an owner: for each kind, one recorded under "client", one
// under the primary account and one recording none, and for the items one
// shared with "client" by its list. It returns the stored ids by kind.
func clusterOwnerArmRows(t *testing.T, e *MemQLEngine) map[string][]string {
	t.Helper()
	for _, row := range []struct{ id, account string }{{"bin-client", "client"}, {"bin-self", "self"}, {"bin-none", ""}} {
		seedRowIn(t, e, catalogBin, row.id, "ownerUserId", userRef("member"), row.account, map[string]any{"name": row.id})
	}
	for _, row := range []struct{ id, account string }{{"offer-client", "client"}, {"offer-self", "self"}, {"offer-none", ""}} {
		seedRowIn(t, e, catalogOffer, row.id, "", "", row.account, map[string]any{"supplierId": "supplier-of-" + row.id, "number": row.id, "status": "draft"})
	}
	for _, row := range []struct {
		id, account string
		list        []string
	}{{"item-client", "client", nil}, {"item-client-shared", "", []string{"client"}}, {"item-self", "self", nil}, {"item-none", "", nil}} {
		extra := map[string]any{"status": "open", "title": row.id}
		if row.list != nil {
			extra["accountIds"] = row.list
		}
		seedRowIn(t, e, catalogItem, row.id, "ownerUserId", userRef("member"), row.account, extra)
	}
	return map[string][]string{
		catalogBin:   {"bin-client", "bin-self", "bin-none"},
		catalogOffer: {"offer-client", "offer-self", "offer-none"},
		catalogItem:  {"item-client", "item-client-shared", "item-self", "item-none"},
	}
}

// clientRecorded is the subset of a read's answer recorded under "client", or
// shared with it by an item's list.
func clientRecorded(read map[string]bool) map[string]bool {
	out := map[string]bool{}
	for id, ok := range read {
		if ok && (id == "bin-client" || id == "offer-client" || id == "item-client" || id == "item-client-shared") {
			out[id] = true
		}
	}
	return out
}

// readsOf is what ctx reads of the rows, through the SQL half and the row gate,
// after requiring that the two halves agree on every kind.
func readsOf(t *testing.T, e *MemQLEngine, ctx func() context.Context, who string, rows map[string][]string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for concept, stored := range rows {
		bySQL := tierRowsSelectedBySQL(t, e, ctx(), concept, stored)
		byGate := tierRowsAdmittedByTheGate(t, e, ctx(), concept, stored)
		require.Equal(t, sortedIDs(byGate), sortedIDs(bySQL), "%s, %s: the SQL half and the row gate disagree, so a page would come back short or a row would leak", who, concept)
		for id := range bySQL {
			out[id] = true
		}
	}
	return out
}

func TestAPlacedPrimaryPersonReadsWhatAClientsOwnMemberAtTheSameRoleReads(t *testing.T) {
	e := catalogCast(t)
	rows := clusterOwnerArmRows(t, e)
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }

	// What a client's own person reads of the client's rows at Member and at
	// Viewer, and what the primary owner reads placed at the same role. A
	// member's private bin and item and the account's offers are no row of
	// theirs; the item the list shares with the account is read through the
	// tier's account arm.
	wantClient := map[string]bool{"item-client-shared": true}
	// The offer is an OPERATOR RECORD (the pure cluster-owner tier), which
	// stays with the owner role at whatever role the account gave them and
	// with no place at all (client_boundary_operator_records_db_test.go). So
	// the primary owner reads of the client's rows what its own member at their
	// role reads, and the account's offer besides.
	wantOwnerRole := map[string]bool{"item-client-shared": true, "offer-client": true}
	// The primary account's rows and rows that record no account: the
	// cluster-owner arm applies to them. A client's own person is no cluster
	// owner and reads none of them.
	wantPrimary := map[string]bool{"bin-self": true, "bin-none": true, "offer-self": true, "offer-none": true, "item-self": true, "item-none": true}

	_, err := accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"primary-owner", "developer-b"}, "role": "member"})
	require.NoError(t, err)
	require.Equal(t, auth.AccountMember, inAccountOf(t, e, "client", "primary-owner"), "fixture: the account made them a Member")
	require.Equal(t, auth.AccountMember, inAccountOf(t, e, "client", "developer-b"), "fixture: and its own developer-b")
	clientMember := readsOf(t, e, func() context.Context { return ownSession(t, e, "developer-b", clientOwnerRole) }, "a client's own Member", rows)
	require.Equal(t, wantClient, clientMember, "precondition: what a client's own Member reads")
	asMember := readsOf(t, e, owner, "the primary owner, a Member", rows)
	require.Equal(t, wantOwnerRole, clientRecorded(asMember), "placed as a Member, they read of the client's rows what its own Member reads, and the account's offer")
	for id := range wantPrimary {
		require.True(t, asMember[id], "the primary owner reads %s, a row of the primary account or of none", id)
	}

	_, err = accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"primary-owner"}, "role": "viewer"})
	require.NoError(t, err)
	require.Equal(t, auth.AccountViewer, inAccountOf(t, e, "client", "primary-owner"), "fixture: the account made them a Viewer")
	require.Equal(t, auth.AccountViewer, inAccountOf(t, e, "client", "developer-a"), "fixture: developer-a is its own Viewer")
	clientViewer := readsOf(t, e, func() context.Context { return ownSession(t, e, "developer-a", clientOwnerRole) }, "a client's own Viewer", rows)
	require.Equal(t, wantClient, clientViewer, "precondition: what a client's own Viewer reads")
	asViewer := readsOf(t, e, owner, "the primary owner, a Viewer", rows)
	require.Equal(t, wantOwnerRole, clientRecorded(asViewer), "placed as a Viewer, they read of the client's rows what its own Viewer reads, and the account's offer")
	for id := range wantPrimary {
		require.True(t, asViewer[id], "a Viewer of a client account still reads %s", id)
	}

	// The same person borrowed by the server: a borrow carries the writer
	// role, which has no cluster-owner arm, so it reads the shared item
	// through the account arm and nothing else.
	require.Equal(t, wantClient, readsOf(t, e, func() context.Context { return borrowedRequest(e, "primary-owner") }, "the primary owner borrowed", rows))

	// Nobody the boundary does not judge sees a change: the operator
	// credential and the cluster acting for itself read every row.
	every := map[string]bool{}
	for _, stored := range rows {
		for _, id := range stored {
			every[id] = true
		}
	}
	require.Equal(t, every, readsOf(t, e, operatorCredential, "the operator credential", rows))
	require.Equal(t, every, readsOf(t, e, func() context.Context { return auth.ContextWithSystemActor(context.Background(), "arm-reads") }, "the cluster acting for itself", rows))

	// An owner-role person in no client account: the boundary refuses the
	// client's people's rows, and the arm still opens the primary account's.
	// The account's offer is the owner role's, theirs too.
	own2 := readsOf(t, e, func() context.Context { return ownSession(t, e, "own2", auth.RoleOwner) }, "own2", rows)
	if castHasTwoOwners {
		// Stored as a developer, and with no role in an organization that has an owner of its own,
		// they read none of its rows, none that record no account, and no offer of a client's.
		require.Empty(t, own2, "a session that still says owner opens a row")
		return
	}
	require.Equal(t, map[string]bool{"offer-client": true}, clientRecorded(own2))
	for id := range wantPrimary {
		require.True(t, own2[id], "own2 reads %s", id)
	}
}

func TestAPlacedPrimaryPersonChangesWhatAClientsOwnMemberAtTheSameRoleChanges(t *testing.T) {
	e := catalogCast(t)
	for _, row := range []struct{ id, owner, account string }{
		{"bin-client", "member", "client"}, {"bin-client-viewer", "member", "client"}, {"bin-own-client", "primary-owner", "client"},
		{"bin-self", "member", "self"}, {"bin-none", "member", ""},
		{"bin-client-operator", "member", "client"}, {"bin-client-edge", "member", "client"}, {"bin-client-server", "member", "client"},
	} {
		seedRowIn(t, e, catalogBin, row.id, "ownerUserId", userRef(row.owner), row.account, map[string]any{"name": "Bin " + row.id})
	}
	seedRowIn(t, e, catalogSupplier, "supplier-client", "", "", "client", map[string]any{"name": "Supplier of client"})
	seedRowIn(t, e, catalogOffer, "offer-client", "", "", "client", map[string]any{"supplierId": "supplier-client", "number": "Q-1", "status": "draft"})
	seedRowIn(t, e, catalogSheet, "sheet-client", "ownerUserId", userRef("member"), "client", map[string]any{"title": "Member's sheet", "body": "private"})
	rename := func(ctx context.Context, id, name string) error { return writeOn(e, ctx, renameBinCall(t, id, name)) }
	nameOf := func(id string) any { return storedVersionOf(t, e, catalogBin, id)["name"] }
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	clientMember := func() context.Context { return ownSession(t, e, "developer-b", clientOwnerRole) }

	_, err := accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"primary-owner", "developer-b"}, "role": "member"})
	require.NoError(t, err)

	// A row of the client's that is not theirs: refused to both, by the tier,
	// as a client's own Member is refused it. They are told the cluster-owner
	// escape does not apply in the account; nothing is written.
	require.Error(t, rename(clientMember(), "bin-client", "By a client's own Member"), "precondition: a client's own Member does not rename another member's bin")
	require.ErrorIs(t, rename(owner(), "bin-client", "By the primary owner, a Member"), ErrClientAccountRoleBinds)
	require.Equal(t, "Bin bin-client", nameOf("bin-client"))
	require.Error(t, writeOn(e, clientMember(), rawInsertOf(t, catalogOffer, "offer-client", map[string]any{"status": "sent"})), "precondition: nor an offer of the account")
	require.Equal(t, "draft", storedVersionOf(t, e, catalogOffer, "offer-client")["status"])
	// The offer is an operator record (the pure cluster-owner tier), which
	// stays with the owner role at whatever role the account gave them
	// (client_boundary_operator_records_db_test.go): the escape applies to it,
	// as on the primary account's rows.
	require.NoError(t, writeOn(e, owner(), rawInsertOf(t, catalogOffer, "offer-client", map[string]any{"status": "sent"})))
	require.Equal(t, "sent", storedVersionOf(t, e, catalogOffer, "offer-client")["status"])
	// A sheet is on the owner-only tier, which has no read arm: the escape
	// would let them change it blind, by its id.
	require.Error(t, writeOn(e, clientMember(), rawInsertOf(t, catalogSheet, "sheet-client", map[string]any{"title": "Changed"})), "precondition: nor another member's sheet")
	require.ErrorIs(t, writeOn(e, owner(), rawInsertOf(t, catalogSheet, "sheet-client", map[string]any{"title": "Changed"})), ErrClientAccountRoleBinds)
	require.Equal(t, "Member's sheet", storedVersionOf(t, e, catalogSheet, "sheet-client")["title"])

	// Their own row in the account stays theirs to change, as a client's own
	// Member's does.
	require.NoError(t, rename(owner(), "bin-own-client", "Mine, renamed"))
	require.Equal(t, "Mine, renamed", nameOf("bin-own-client"))

	// On the primary account and on a row with no account the escape applies.
	// A client's own person is no cluster owner and has no escape.
	require.NoError(t, rename(owner(), "bin-self", "Renamed in the primary account"))
	require.NoError(t, rename(owner(), "bin-none", "Renamed with no account"))
	require.Equal(t, "Renamed in the primary account", nameOf("bin-self"))
	require.Error(t, rename(clientMember(), "bin-none", "By a client's own Member"))

	// Nobody the boundary does not judge sees a change: the operator
	// credential and the server's own owner-role actor rename the client's
	// bin, and so does trusted Go stamping internal origin for one write of
	// the placed Member (the guard keeps that escape; the boundary and the
	// role still bind them, a Member may change the account's data).
	require.NoError(t, rename(operatorCredential(), "bin-client-operator", "By the operator credential"))
	require.NoError(t, rename(edgePublishContext(), "bin-client-edge", "By the edge publisher"))
	require.NoError(t, rename(auth.ContextWithInternalOrigin(owner()), "bin-client-server", "By their server code"))

	// As a Viewer the role refuses first, in the Viewer's words, internal
	// origin included, and their own row is still theirs.
	_, err = accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"primary-owner"}, "role": "viewer"})
	require.NoError(t, err)
	require.ErrorIs(t, rename(owner(), "bin-client-viewer", "By a Viewer"), ErrClientAccountViewer)
	require.ErrorIs(t, rename(auth.ContextWithInternalOrigin(owner()), "bin-client-viewer", "By a Viewer's server code"), ErrClientAccountViewer)
	require.Equal(t, "Bin bin-client-viewer", nameOf("bin-client-viewer"))
	require.NoError(t, rename(owner(), "bin-own-client", "Mine, as a Viewer"))
}

// The arm's lowered answer turns on two facts about the caller: whether the
// boundary judges them, and the role on the context. The result cache key
// carries both (the `boundary:` term is there exactly when the boundary judges
// the caller, and the `actor:` term names the role), so a cached read follows
// the arm without a term of its own. This test changes the judged answer alone:
// one person, on a context whose role the boundary does not take for theirs
// (a stand-in, so their stored role decides), with every other key term held
// still. No constructor makes an owner-role stand-in; it is built here to
// isolate the key.
//
// On an operator record (an offer is one) a third fact decides: whether the
// judged person acts in the owner role by their stored role
// (primaryOwnerActs), which the `boundary:` term carries too. So the stored
// role goes writer (not judged), developer (judged, held) and owner (judged,
// the owner role's), and each answer has a key of its own.
func TestTheClusterOwnerArmsKeyMovesWithTheJudgedAnswer(t *testing.T) {
	mountBoundaryReads(t)
	e := boundaryCast(t)
	seedPrincipal(t, e, "flip", auth.RoleWriter)
	placeStaff(t, e, "client", "flip", auth.AccountMember)
	seedRowIn(t, e, catalogOffer, "offer-flip", "", "", "client", map[string]any{"supplierId": "supplier-flip", "number": "Q-1", "status": "draft"})
	call := `query offerById(offerId: "v1:catalog:offer:offer-flip")`
	flip := func() context.Context {
		return contextWithAccountScopeMemo(auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "flip", Role: auth.RoleOwner, RoleStandIn: true}), e)
	}
	hits := func() float64 { return metrics.ResultCacheQueryReadValue("offerById", true) }
	plan, err := e.parseWithFunctions(call, e.functions)
	require.NoError(t, err)

	// Stored as a writer, flip is not judged: the arm applies, and the
	// owner-role context reads the client's offer through it.
	require.False(t, e.humanContentOperator(flip()), "precondition: a writer's stand-in is not judged")
	unjudged := keyOf(e, flip(), plan)
	require.True(t, rootsVisibleTo(t, e, flip(), call)["offer-flip"], "not judged, the arm opens the offer")
	e.cache.cache.Wait() // the cache takes an entry in asynchronously
	start := hits()
	require.True(t, rootsVisibleTo(t, e, flip(), call)["offer-flip"])
	require.Equal(t, start+1, hits(), "precondition: the read is answered from the cache")

	// The stored role becomes a developer's: the same context is judged now,
	// placed in "client", and the arm does not apply to the client's offer.
	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, e, "flip", auth.RoleDeveloper)
	require.True(t, e.humanContentOperator(flip()), "precondition: an operator's stand-in is judged by the stored role")
	judged := keyOf(e, flip(), plan)
	require.NotEqual(t, unjudged, judged, "the key moved with the judged answer")
	start = hits()
	require.False(t, rootsVisibleTo(t, e, flip(), call)["offer-flip"], "judged, the arm does not open the client's offer, and the entry cached before was not served")
	require.Equal(t, start, hits(), "the judged read was not answered from the cache")

	// And an owner's: the offer is an operator record, which stays with the
	// owner role, so the arm applies again; the key moved once more, and
	// neither earlier entry answers.
	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, e, "flip", auth.RoleOwner)
	require.True(t, e.humanContentOperator(flip()))
	asOwner := keyOf(e, flip(), plan)
	require.NotEqual(t, judged, asOwner, "the key moved with the owner role's answer")
	require.NotEqual(t, unjudged, asOwner)
	start = hits()
	require.True(t, rootsVisibleTo(t, e, flip(), call)["offer-flip"], "the owner role reads the client's offer")
	require.Equal(t, start, hits(), "not answered from an entry cached for another answer")
}

// A read floor still reaches inside a client account: it names a rank, not the
// cluster owner, and the rule withdraws only the cluster-owner arm and escape.
// A stated limit, pinned so that changing it is a decision: a primary
// developer the account made a Viewer reads its supplier from the developer
// floor of the supplier kind, which the account's own Viewer does not, in SQL
// and in the row gate alike. (The primary owner reads it at every role and
// with no place, by another rule: a supplier is an operator record, which
// stays with the owner role; client_boundary_operator_records_db_test.go.)
func TestAReadFloorStillReachesInsideAClientAccount(t *testing.T) {
	e := catalogCast(t)
	seedRowIn(t, e, catalogSupplier, "supplier-client", "", "", "client", map[string]any{"name": "Supplier of client"})
	placeStaff(t, e, "client", "dev", auth.AccountViewer)
	require.Equal(t, auth.AccountViewer, inAccountOf(t, e, "client", "dev"), "fixture: the account made dev a Viewer")
	stored := []string{"supplier-client"}
	for _, reader := range []struct {
		name string
		ctx  func() context.Context
		want bool
	}{
		{"a primary developer, a Viewer", func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }, true},
		{"the account's own Viewer", func() context.Context { return ownSession(t, e, "developer-a", clientOwnerRole) }, false},
	} {
		require.Equal(t, reader.want, tierRowsSelectedBySQL(t, e, reader.ctx(), catalogSupplier, stored)["supplier-client"], "%s: the SQL half", reader.name)
		require.Equal(t, reader.want, tierRowsAdmittedByTheGate(t, e, reader.ctx(), catalogSupplier, stored)["supplier-client"], "%s: the row gate", reader.name)
	}
}
