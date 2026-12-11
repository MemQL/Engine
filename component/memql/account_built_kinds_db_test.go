package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOrganizationKindsAreTheSharedOwnedKinds(t *testing.T) {
	mountCatalogKinds(t)
	require.True(t, organizationKind(catalogBoard), "%s is a shared, owned kind of an account", catalogBoard)
	for _, concept := range []string{
		"v1:platform:siteAccessCode", "v1:platform:siteAccessSession",
		conceptAccount, conceptIdentityGroup, conceptIdentityGroupMembership,
		catalogBookmark, catalogItem,
	} {
		require.False(t, organizationKind(concept), "%s is not an organization kind", concept)
	}
	var kinds []string
	for _, concept := range sortedConceptNames() {
		if organizationKind(concept) {
			kinds = append(kinds, concept)
		}
	}
	t.Logf("organizationKind is true for %d kinds: %v", len(kinds), kinds)
}
