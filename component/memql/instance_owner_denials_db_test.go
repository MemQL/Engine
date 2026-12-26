package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// WHOEVER OWNS THE INSTANCE IS DENIED NOTHING ON IT OR IN THE ORGANIZATION once that has an owner of
// its own. The organization's managers put people in its groups by the places that they have there,
// and the Instance Owner can have any or none. What was denied to such a group, or to them before
// they owned the instance, takes nothing from them. It binds everybody else, them as well where they
// came with a badge, and inside a client account it binds them like anybody there.
func TestNothingThatWasDeniedBindsWhoeverOwnsTheInstance(t *testing.T) {
	e, other, places := organizationCast(t)
	installAppsCatalog(t)
	grants, members := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	other.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(grants); auth.SetMembershipSource(members) })

	seedGroup(t, e, "team", "Team", "custom", "self")
	seedGroup(t, e, "board", "Board", "custom", "")
	for _, who := range []string{"operator", "recipient", "trusted-developer"} {
		seedMembership(t, e, "team", who, "active")
		seedMembership(t, e, "board", who, "active")
		writeGrant(t, e, auth.SubjectKindUser, who, auth.VerbUpdate, auth.ResourceData, auth.GrantDeny)
	}
	writeGrant(t, e, auth.SubjectKindGroup, "acct-self", auth.VerbRead, "app:first", auth.GrantDeny)
	writeGrant(t, e, auth.SubjectKindGroup, "team", auth.VerbRead, "app:second", auth.GrantDeny)
	writeGrant(t, e, auth.SubjectKindGroup, "board", auth.VerbRead, "app:fourth", auth.GrantDeny)
	denied := []auth.VerbResource{{Verb: auth.VerbUpdate, Resource: auth.ResourceData}, {Verb: auth.VerbRead, Resource: "app:first"},
		{Verb: auth.VerbRead, Resource: "app:second"}, {Verb: auth.VerbRead, Resource: "app:fourth"}}
	holds := func(t *testing.T, who string, role auth.Role, want bool) {
		t.Helper()
		for _, right := range denied {
			require.Equal(t, want, decideOn(t, other, who, role, right.Verb, right.Resource).Held, "%s, %v on the instance", who, right)
			require.Equal(t, want, decideAbout(t, other, who, role, "self", right.Verb, right.Resource).Held, "%s, %v in the organization", who, right)
		}
	}
	holds(t, "operator", auth.RoleOwner, false) // one person owns both

	takesIn(t, e, places)
	seedMembership(t, e, "acct-self", "trusted-developer", "active")
	holds(t, "operator", auth.RoleOwner, true)
	givesPlace(t, e, auth.AccountMember, "operator")
	holds(t, "operator", auth.RoleOwner, true)
	holds(t, "trusted-developer", auth.RoleDeveloper, false)
	holds(t, "recipient", storedRole(t, e, "recipient"), false)
	for _, right := range denied {
		require.False(t, other.OrganizationCapable(badgeAt(t, other, "operator", "developer"), "self", right.Verb, right.Resource), "with a badge, %v", right)
		require.True(t, other.OrganizationCapable(borrowedOn(other, "operator"), "self", right.Verb, right.Resource), "what runs in their name, %v", right)
	}

	seedAccountOwnedBy(t, e, "client-owner", clientOwnerRole, "client", "Client")
	seedGroup(t, e, "acct-client", "Client", "account", "client")
	placeStaff(t, e, "client", "operator", auth.AccountDeveloper)
	require.True(t, decideAbout(t, other, "operator", auth.RoleOwner, "client", auth.VerbRead, "app:second").Held)
	writeGrant(t, e, auth.SubjectKindGroup, "acct-client", auth.VerbRead, "app:second", auth.GrantDeny)
	require.False(t, decideAbout(t, other, "operator", auth.RoleOwner, "client", auth.VerbRead, "app:second").Held)
	holds(t, "operator", auth.RoleOwner, true)

	// While it cannot be read whether the organization has an owner of its own, what was denied stands.
	other.database().AddQueryHook(&readThatFails{})
	unread := 0
	for at := int64(1); ; at++ {
		failing := &readThatFails{}
		failing.at.Store(at)
		listening, failures := auth.ContextWithReadFailures(context.WithValue(requestOn(other, "operator", auth.RoleOwner), readThatFailsKey{}, failing))
		held := other.OrganizationCapable(listening, "self", auth.VerbRead, "app:first")
		if failing.seen.Load() < at {
			break
		}
		if !held {
			unread++
			require.Error(t, failures.Err(), "while read %d fails", at)
		}
	}
	require.NotZero(t, unread)
}
