package memql

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// The pure cluster-owner tier inside a client account
// (client_boundary_cluster_owner.go). The kinds that declare
// @rowAuthz(clusterOwner), with or without a read floor (here the catalog's
// supplier and offer, and its dispatch), stay with the owner ROLE acting as
// himself, inside and outside client accounts, whether or not a client placed
// him and at whatever role: for him they are exempt from the client boundary's
// read and write halves and from the hold that keeps a judged person inside a
// client account to the role it gave them. "The owner role" is read from the
// person's STORED role, so a demoted owner whose session still says owner gets
// nothing. Everything else is as built: a client member's private row (the
// owned tier with the cluster-owner second arm) keeps the boundary and the
// hold, a primary developer's read floor stays under the boundary, and a
// client's own people gain nothing.

// The stamp asks an account a person's write names before placement does
// (callerMayWriteAccount); on an operator record it gives the owner role the
// answer placement gives.
func TestTheStampLetsTheOwnerRoleNameAClientAccountOnAnOperatorRecord(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-operator-record")
	owner := "stamp-oprec-owner-" + f.suffix
	seedPrincipal(t, f.engine, owner, auth.RoleOwner)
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
