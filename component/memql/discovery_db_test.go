package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/stretchr/testify/require"
)

func discoveryPerson(id string, role auth.Role, account string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: id, Role: role})
	ctx = auth.ContextWithClaims(ctx, map[string]any{"sub": id, "sid": "current"})
	return auth.ContextWithSessionAccount(ctx, id, auth.SessionAccount{Account: account, SetBy: auth.SessionAccountChosen})
}

func TestDiscoveryPreservesOwnershipState(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx := discoveryPerson("operator", auth.RoleOwner, "self")
	action := func(name string) OwnershipView {
		v, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: name})
		require.NoError(t, err)
		return v
	}
	offers := func() []OwnershipOffer { v, err := other.OwnershipOffers(ctx); require.NoError(t, err); return v }
	require.ElementsMatch(t, []OwnershipOffer{{Action: "claim"}, {Action: "defer"}, {Action: "assign", Scope: "organization"}}, offers())
	action("claim")
	_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "organization", Email: "recipient@example.test", Digest: "test-value"})
	require.NoError(t, err)
	require.Equal(t, []OwnershipOffer{{Action: "cancel", Scope: "organization"}}, offers())
	_, err = e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=jsonb_set(jsonb_set(state,'{Preference,Next}', '"2020-01-01T00:00:00Z"'),'{Pending,Expires}', '"2020-01-01T00:00:00Z"') WHERE account_id='self'`)
	require.NoError(t, err)
	read := func() string {
		var s string
		require.NoError(t, e.database().QueryRowContext(ctx, "SELECT xmin::text || state::text FROM identity_ownership WHERE account_id='self'").Scan(&s))
		return s
	}
	before := read()
	for range 2 {
		got := offers()
		require.Contains(t, got, OwnershipOffer{Action: "snooze"})
		require.Contains(t, got, OwnershipOffer{Action: "disable"})
		require.NotContains(t, got, OwnershipOffer{Action: "cancel", Scope: "organization"})
	}
	require.Equal(t, before, read(), "discovery must not write, even for expired invitations")
	require.True(t, action("home").Reminder, "discovery consumed a due reminder")
	action("disable")
	require.Contains(t, offers(), OwnershipOffer{Action: "enable"})
}

func TestDiscoveryManagedOwnership(t *testing.T) {
	e, _ := ownerFixture(t, "recipient@example.test")
	v, err := e.OwnershipOffers(discoveryPerson("operator", auth.RoleOwner, "self"))
	require.NoError(t, err)
	require.ElementsMatch(t, []OwnershipOffer{{Action: "assign", Scope: "organization", Bound: true}, {Action: "defer"}}, v)
	v, err = e.OwnershipOffers(discoveryPerson("staff", auth.RoleDeveloper, "self"))
	require.NoError(t, err)
	require.Empty(t, v)
}

func TestDiscoverySessionBoundary(t *testing.T) {
	e, _ := ownerFixture(t, "")
	restoreGrantResolution(t)
	e.InstallGrantResolution()
	ctx := discoveryPerson("operator", auth.RoleOwner, "self")
	s, err := e.DiscoverySession(ctx)
	require.NoError(t, err)
	require.Equal(t, "self", s.Account.AccountID)
	require.Equal(t, "operator", s.Person)
	require.NotEmpty(t, s.Revision)
	for _, invalid := range []context.Context{
		context.Background(), auth.ContextWithInternalOrigin(ctx),
		discoveryPerson("operator", auth.RoleOwner, "other"),
		discoveryPerson("operator", auth.RoleOwner, ""),
		discoveryPerson("staff", auth.RoleOwner, "self"),
		auth.ContextWithClaims(ctx, map[string]any{"sub": "operator", "sid": "current", "pat_id": "key"}),
		auth.ContextWithClaims(ctx, map[string]any{"sub": "operator", "sid": "current", "class": auth.RoleTestClass}),
		auth.ContextWithClaims(ctx, map[string]any{"sub": "operator"}),
	} {
		_, err := e.DiscoverySession(invalid)
		require.Error(t, err)
	}
}

// Somebody whose role holds in one account alone reads nothing of the cluster's
// data, so the stream runs no call of theirs. They are told of none, also in that
// account, where another person of it is.
func TestDiscoveryTellsNothingToARoleOfOneAccount(t *testing.T) {
	e := sessionAccountCast(t)
	restoreGrantResolution(t)
	e.InstallGrantResolution()
	installScopedRole(t, "client-lead", "client")
	told := func(person string, role auth.Role) (names []string) {
		seedPrincipal(t, e, person, role)
		seedMembership(t, e, "acct-client", person, "active")
		ctx := discoveryPerson(person, role, "client")
		require.True(t, e.OrganizationCapable(ctx, "client", auth.VerbRead, auth.ResourceData), person)
		e.Functions().Range(func(name string, _ *Function) bool {
			if _, ok := e.DiscoverableFunction(ctx, name); ok {
				names = append(names, name)
			}
			return true
		})
		return names
	}
	require.NotEmpty(t, told("onlooker", auth.RoleReader))
	require.Empty(t, told("lead", "client-lead"))
}

// A query's gate speaks for the kinds of its own tree. One that a mounted folder
// brings over a kind of another tree reads it like a query that states nothing, so
// the account its caller is in has a say in it.
func TestDiscoveryAsksTheAccountAboutAQueryOfAnotherTree(t *testing.T) {
	authtest.RolesDecide(t)
	mountFolders(t, map[string]map[string]string{"annex": {"queries.memql": `use identity.concepts.{ invitation }

/// Every open invitation.
@requiresCapability("create", "admission")
query invitation invitationsThere {
  filter  row => row.status == "pending"
}
`}})
	e, _, _ := readMergeTestEngine(t)
	restoreGrantResolution(t)
	e.InstallGrantResolution()
	seedAccountOwnedBy(t, e, "host", auth.RoleAdmin, "theirs", "Theirs")
	seedAccountOwnedBy(t, e, "guest", auth.RoleReader, "a-guests", "A guest's")
	for account, looks := range map[string]bool{"theirs": true, "a-guests": false} {
		ctx := discoveryPerson("host", auth.RoleAdmin, account)
		require.Equal(t, looks, e.OrganizationCapable(ctx, account, auth.VerbRead, auth.ResourceData), account)
		_, told := e.DiscoverableFunction(ctx, "pendingUserInvitations")
		require.True(t, told, account)
		_, told = e.DiscoverableFunction(ctx, "annex.invitationsThere")
		require.Equal(t, looks, told, account)
	}
}

func TestDiscoveryRejectsAStaleAccountAfterSwitch(t *testing.T) {
	e := sessionAccountCast(t)
	restoreGrantResolution(t)
	e.InstallGrantResolution()
	person := "primary-owner"
	ctx := signedIn(t, e, person, auth.RoleOwner, "sid-discovery", nil)
	bound := func(account string) context.Context {
		return auth.ContextWithSessionAccount(ctx, person, auth.SessionAccount{Account: account, SetBy: auth.SessionAccountChosen})
	}
	old := bound("self")
	_, err := e.DiscoverySession(old)
	require.NoError(t, err)
	require.Empty(t, storedSessionAccountRows(t, e, "sid-discovery"))
	_, err = callAccountBuiltin(e, ctx, `accountSwitch(accountId: "client")`)
	require.NoError(t, err)
	_, err = e.DiscoverySession(old)
	require.ErrorIs(t, err, ErrCapabilityNotHeld)
	s, err := e.DiscoverySession(bound("client"))
	require.NoError(t, err)
	require.Equal(t, "client", s.Account.AccountID)
	require.Equal(t, "client", lastAccountOf(t, e, person))
	require.Len(t, activitiesOfSession(t, e, "sid-discovery"), 1)
}
