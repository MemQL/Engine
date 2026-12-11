package memql

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	lang "github.com/MemQL/Engine/component/language/parser"
	memqldsl "github.com/MemQL/Engine/dsl"
)

func TestRegisterOrganizationOwnedRequiresAnAppConceptAndBaseResource(t *testing.T) {
	const item = "v1:ledger:entry"
	for _, name := range []string{"", "entry", "v2:ledger:entry", "v1::entry", "v1:identity:group", "v1:ledger:entry:one", "v1:le dger:entry", "v1:ledger:bad!name"} {
		t.Cleanup(func() { UnregisterOrganizationOwned(name) })
		require.Panics(t, func() { RegisterOrganizationOwned(name, "app:ledger") }, name)
	}
	for _, resource := range []string{"", "data", "app:*", "app:", "app:ledger/entries", "app:ledger entry", "app:cluster", "app:ledger:other"} {
		require.Panics(t, func() { RegisterOrganizationOwned(item, resource) }, resource)
	}
	RegisterOrganizationOwned(item, "app:ledger")
	t.Cleanup(func() { UnregisterOrganizationOwned(item) })
	require.Panics(t, func() { RegisterOrganizationOwned(item, "app:second") })
	require.True(t, HasOrganizationBoundary(item))
	require.False(t, HasOrganizationBoundary("v1:ledger:other"))
	require.True(t, HasOrganizationBoundary(conceptIdentityGroup))
}

func TestRegisteredOrganizationConceptMustLoadWithCompatibleAccountAndRowRules(t *testing.T) {
	const name = "v1:ledger:entry"
	RegisterOrganizationOwned(name, "app:ledger")
	t.Cleanup(func() { UnregisterOrganizationOwned(name) })
	require.ErrorContains(t, CheckOrganizationOwned(nil), name)
	for _, tc := range []struct {
		name   string
		stated bool
		tier   lang.RowAuthzTier
		prop   string
		ok     bool
	}{
		{"matching contract", true, lang.RowAuthzOwned, "string", true},
		{"engine-managed account", false, lang.RowAuthzOwned, "string", false},
		{"public tier bypasses the organization", true, lang.RowAuthzPublic, "string", false},
		{"missing tier", true, "", "string", false},
		{"wrong account field type", true, lang.RowAuthzOwned, "number", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := stubConcept(name)
			c.BelongsTo = &lang.BelongsToDecl{Scope: lang.BelongsToAccount, Stated: tc.stated}
			if tc.tier != "" {
				c.RowAuthz = &lang.RowAuthzDecl{Tier: tc.tier, Owner: "ownerUserId"}
			}
			c.Schemas["definition"] = json.RawMessage(`{"type":"object","properties":{"ownerUserId":{"type":"string"},"accountId":{"type":"` + tc.prop + `"}}}`)
			err := CheckOrganizationOwned(guardTestRegistry{name: c})
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, name)
			}
		})
	}
}

func TestDisabledPackKeepsItsLoadedOrganizationRowsProtected(t *testing.T) {
	const name = "v1:journal:entry"
	RegisterOrganizationOwned(name, "app:journal")
	t.Cleanup(func() { UnregisterOrganizationOwned(name) })
	old := memqldsl.DisabledPackDomains()
	t.Cleanup(func() { memqldsl.SetDisabledPackDomains(old) })
	memqldsl.SetDisabledPackDomains([]string{"journal"})
	require.True(t, HasOrganizationBoundary(name))
	require.Contains(t, organizationReadResources(), "app:journal")
	require.ErrorContains(t, CheckOrganizationOwned(nil), name)
	// Behavioral constructs are disabled, but concepts are still loaded.
	require.ErrorContains(t, CheckOrganizationOwned(guardTestRegistry{name: stubConcept(name)}), name)
}

func TestUnwiredOrganizationGuardHasNoAuthority(t *testing.T) {
	for _, w := range []*GuardedWrite{nil, {}} {
		require.False(t, w.OrganizationCapable("self", "execute", "app:ledger/entries"))
	}
}

// An app read is checked for every account it owns rows in, even when the
// caller's global role distinguishes no such resource.
func TestRegisteredAppReadIsEnumeratedWithoutAGlobalPair(t *testing.T) {
	a, b := clientGroupWorld(t)
	admit(t, a, "adm")
	requireInGroup(t, b, "adm", "acct-client")
	const concept = "v1:journal:entry"
	const resource = "app:journal"
	RegisterOrganizationOwned(concept, resource)
	t.Cleanup(func() { UnregisterOrganizationOwned(concept) })
	want := func() bool {
		for _, decision := range b.ResolveOrganizationDecisionsFor(context.Background(), "adm", auth.RoleAdmin, nil) {
			if BareShortId(decision.AccountID) == "client" && decision.Verb == auth.VerbRead && decision.Resource == resource {
				return true
			}
		}
		return false
	}
	require.True(t, want(), "standing must enumerate the registered account read without a global pair")
	UnregisterOrganizationOwned(concept)
	require.False(t, want(), "the bare Engine has no such account read")
}
