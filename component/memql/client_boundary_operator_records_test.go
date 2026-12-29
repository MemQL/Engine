package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
)

// The owner role's operator records, with no database
// (client_boundary_cluster_owner.go). A stored role is stated with
// withStoredRole; a stored role nobody stated cannot be read on these engines,
// which is a read that failed. client_boundary_operator_records_db_test.go
// holds what the rule does to reads and writes against a database. The kinds
// are the catalog kinds (mountCatalogKinds): an offer is an operator record, a
// bin a person's own row.

func TestOnlyAPureClusterOwnerTierKindIsAnOperatorRecord(t *testing.T) {
	mountCatalogKinds(t)
	// Two shapes no catalog kind declares, registered for this test alone: the
	// pure tier on a kind that states its own account, and the owned tier with
	// a read floor.
	const stated, floored = "v1:operatorfixture:stated", "v1:operatorfixture:floored"
	before := memorynodes.All()
	memorynodes.MergeAll(map[string]*memorynodes.Concept{
		stated: {Name: stated, NodeType: memorynodes.NodeTypeObject,
			RowAuthz:  &langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner},
			BelongsTo: &langparser.BelongsToDecl{Scope: langparser.BelongsToAccount, Shared: true, Stated: true}},
		floored: {Name: floored, NodeType: memorynodes.NodeTypeObject,
			RowAuthz:  &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId", ClusterOwnerBypass: true, Account: "accountId", RankFloor: "developer"},
			BelongsTo: &langparser.BelongsToDecl{Scope: langparser.BelongsToAccount, Stated: true}},
	})
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })

	for concept, want := range map[string]bool{
		catalogSupplier: true,  // the cluster-owner tier with a read floor
		catalogOffer:    true,  // under its supplier
		catalogDispatch: true,  // under a group
		stated:          true,  // a kind that states its own account
		catalogBin:      false, // the owned tier with the cluster-owner arm
		catalogItem:     false, // the same, shared by its list
		catalogSheet:    false, // the owned tier alone
		floored:         false, // owned, with a read floor
		catalogBoard:    false, // an organization kind
		catalogCategory: false, // declares no tier
		conceptAccount:  false, // administration, no boundary kind
	} {
		require.Equal(t, want, operatorRecordConcept(concept), "%s", concept)
	}
}

func TestTheOwnerRoleIsTheStoredRole(t *testing.T) {
	authtest.RolesDecide(t)
	mountCatalogKinds(t)
	in := map[string]map[string]auth.AccountRole{"u": {"acme": auth.AccountViewer}}
	const offer, bin = catalogOffer, catalogBin
	allowed := "acme self v1:accounts:account:acme v1:accounts:account:self v1:identity:account:acme v1:identity:account:self"

	// The owner's own session, their row saying owner: an operator record is
	// not cut and the cluster-owner arm is not held on it; a client member's
	// bin is still cut and held.
	owner := boundaryTestSession(t, "u", auth.RoleOwner, in)
	withStoredRole(t, owner, "u", auth.RoleOwner)
	e := contentEngine(owner)
	require.True(t, e.primaryOwnerActs(owner))
	require.Equal(t, "const(true)", boundaryShape(e.contentPredicate(owner, offer)))
	require.Equal(t, "const(true)", boundaryShape(e.clusterOwnerArmPredicate(owner, offer)))
	require.NotEqual(t, "const(true)", boundaryShape(e.contentPredicate(owner, bin)))
	require.NotEqual(t, "const(true)", boundaryShape(e.clusterOwnerArmPredicate(owner, bin)))

	// The same session after a demotion: the session still says owner, the
	// row does not, and nothing is exempt.
	demoted := boundaryTestSession(t, "u", auth.RoleOwner, in)
	withStoredRole(t, demoted, "u", auth.RoleAdmin)
	require.False(t, e.primaryOwnerActs(demoted))
	require.Equal(t, "accountId in ["+allowed+"] orNone", boundaryShape(e.contentPredicate(demoted, offer)))
	require.NotEqual(t, "const(true)", boundaryShape(e.clusterOwnerArmPredicate(demoted, offer)))

	// A borrow of them (a writer's stand-in): their row decides, as in their
	// own session. The tier then reads the writer's role, which has no arm.
	borrowed := auth.ContextWithUserActor(boundaryTestRequest(in), "u")
	withStoredRole(t, borrowed, "u", auth.RoleOwner)
	require.True(t, e.primaryOwnerActs(borrowed))
	require.Equal(t, "const(true)", boundaryShape(e.contentPredicate(borrowed, offer)))
	borrowedDemoted := auth.ContextWithUserActor(boundaryTestRequest(in), "u")
	withStoredRole(t, borrowedDemoted, "u", auth.RoleDeveloper)
	require.False(t, e.primaryOwnerActs(borrowedDemoted))

	// A session whose own role is lower is not acting in the owner role, and
	// asks for no stored role to say so.
	developer := boundaryTestSession(t, "u", auth.RoleDeveloper, in)
	require.False(t, e.primaryOwnerActs(developer))
	require.False(t, storedRoleAsked(developer, "u"), "a developer's own session asked for the stored role")

	// Nobody the boundary does not judge is asked: a client's own person, the
	// operator credential, the cluster acting for itself.
	viewer := boundaryTestSession(t, "u", auth.Role("viewer"), in)
	require.False(t, e.primaryOwnerActs(viewer))
	require.False(t, storedRoleAsked(viewer, "u"))
	claims := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
	operator := contextWithAccountScopeMemo(auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), claims), auth.FallbackFromClaims(claims)), e)
	require.False(t, e.primaryOwnerActs(operator))
	system := auth.ContextWithSystemActor(boundaryTestRequest(in), "sweep")
	require.False(t, e.primaryOwnerActs(system))
}

// A badge acts with its terminal's role at most, and no terminal lends the owner's
// (auth.UsableBadgeCeiling). So whoever wears one does not act as the owner, on an operator
// record as anywhere: the boundary and the hold cut it for them as for that role. Their
// stored role is not even asked for to say so.
func TestABadgeDoesNotActInTheOwnerRole(t *testing.T) {
	authtest.RolesDecide(t)
	mountCatalogKinds(t)
	in := map[string]map[string]auth.AccountRole{"u": {"acme": auth.AccountDeveloper}}
	for _, terminal := range []auth.Role{auth.RoleDeveloper, auth.RoleAdmin, auth.RoleWriter} {
		badge := badgeOn(t, boundaryTestRequest(in), "u", auth.RoleOwner, string(terminal))
		e := contentEngine(badge)
		require.False(t, e.primaryOwnerActs(badge), "%s", terminal)
		require.False(t, storedRoleAsked(badge, "u"), "%s: the stored role was asked for", terminal)

		withStoredRole(t, badge, "u", auth.RoleOwner)
		require.True(t, e.humanContentOperator(badge), "%s: the boundary judges them", terminal)
		require.False(t, e.primaryOwnerActs(badge), "%s", terminal)
		require.False(t, e.ownerKeepsOperatorRecord(badge, catalogOffer), "%s", terminal)
		require.Contains(t, boundaryShape(e.contentPredicate(badge, catalogOffer)), "accountId in [acme self ", "%s", terminal)

		// The server's own code for them has the same badge.
		require.False(t, e.primaryOwnerActs(auth.ContextWithInternalOrigin(badge)), "%s", terminal)
	}
	// With the owner's role on it, it is a badge all the same.
	badge := badgeOn(t, boundaryTestRequest(in), "u", auth.RoleOwner, "developer")
	ac, _ := auth.AccessFromContext(badge)
	actor := *ac
	actor.Role = auth.RoleOwner
	badge = auth.ContextWithAccess(badge, &actor)
	withStoredRole(t, badge, "u", auth.RoleOwner)
	e := contentEngine(badge)
	require.False(t, e.primaryOwnerActs(badge))
	require.NotEqual(t, "const(true)", boundaryShape(e.clusterOwnerArmPredicate(badge, catalogOffer)))
}

// In the owner's own session the judged test reads nothing, and their allowed
// set must not come to depend on the read the owner role's question makes:
// asked first, a read that fails withholds the exemption and nothing else.
// (With a read the judged test needed, off their session, the existing rule
// holds: a failed read gives the marked account alone,
// TestAFailedRoleReadOpensNothing.)
func TestAFailedOwnerRoleReadInTheOwnSessionNarrowsNothing(t *testing.T) {
	authtest.RolesDecide(t)
	mountCatalogKinds(t)
	in := map[string]map[string]auth.AccountRole{"u": {"acme": auth.AccountDeveloper}}
	own := boundaryTestSession(t, "u", auth.RoleOwner, in)
	e := contentEngine(own)

	require.False(t, e.primaryOwnerActs(own), "the read fails on this engine: no exemption")
	require.True(t, storedRoleAsked(own, "u"), "the owner role's own session asks for its stored role")
	require.True(t, e.storedRoleReadFailed(own, "u"))
	require.Equal(t, []string{"acme", "self"}, e.approvedOperatorAccounts(own), "the set the sign-in vouches for, as if nothing had been read")
	require.NotEqual(t, "const(true)", boundaryShape(e.contentPredicate(own, catalogOffer)), "and the boundary cuts the operator record")
}
