package memql

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// discoveryAssistant is the context of a call an assistant makes for a person,
// in the account their connection works in, as a door's stream builds it.
func discoveryAssistant(person string, role auth.Role, account string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: person, Role: role})
	ctx = auth.ContextWithClaims(ctx, map[string]any{"sub": person, "sid": "connection", "class": auth.ForwardedClassAssistant})
	ctx = auth.ContextWithAssistantSession(ctx, auth.AssistantCaller{UserID: person, SessionID: "connection", Label: "helper", Account: account})
	return auth.ContextWithSessionAccount(ctx, person, auth.SessionAccount{Account: account, SetBy: auth.SessionAccountConnection})
}

// discoveryKeeper is an engine with two people who are in the accounts a1 and
// a2: keeper, and visitor, who may write nothing.
func discoveryKeeper(t *testing.T) *MemQLEngine {
	t.Helper()
	e := sessionAccountCast(t)
	restoreGrantResolution(t)
	e.InstallGrantResolution()
	seedPrincipal(t, e, "keeper", auth.RoleWriter)
	seedPrincipal(t, e, "visitor", auth.RoleReader)
	for _, account := range []string{"a1", "a2"} {
		seedGroup(t, e, "acct-"+account, account, "account", account)
		seedMembership(t, e, "acct-"+account, "keeper", "active")
		seedMembership(t, e, "acct-"+account, "visitor", "active")
	}
	return e
}

// AN ASSISTANT IS ANSWERED AS ITS PERSON, in the account their connection works
// in: who they are there, and what they may do, whoever is to do it. An app can
// then say what the person can do themselves, signed in. What is run for an
// assistant is another question, and not asked here (app/ASSISTANT_DOOR.md).
func TestDiscoveryAnswersForAnAssistantSession(t *testing.T) {
	owned := func(t *testing.T) *MemQLEngine {
		e, _ := ownerFixture(t, "")
		restoreGrantResolution(t)
		e.InstallGrantResolution()
		_, err := e.Ownership(t.Context(), OwnershipRequest{Actor: "operator", Action: "claim"})
		require.NoError(t, err)
		return e
	}
	for name, c := range map[string]struct {
		engine          func(*testing.T) *MemQLEngine
		person          string
		role            auth.Role
		account         string
		shown, withheld []string
	}{
		// A query, a mutation and a logic. The next three are a query, a mutation
		// and a builtin that take more than this role. createNode and
		// updateNodeHealth ask for nothing themselves, and their kind lets the
		// cluster's owner alone write. A builtin that states no right, as help does,
		// is shown to nobody.
		"a writer in an account": {discoveryKeeper, "keeper", auth.RoleWriter, "a2",
			[]string{"accountById", "updateMyName", "governanceCanCreatePrincipal"},
			[]string{"grantsForSubject", "createClientAccount", "setUserDisplayName", "createNode", "updateNodeHealth", "help", "nope"}},
		// What writes takes a role that may write, whoever asks.
		"a reader in an account": {discoveryKeeper, "visitor", auth.RoleReader, "a2",
			[]string{"accountById"},
			[]string{"updateMyName", "governanceCanCreatePrincipal", "createClientAccount", "help", "nope"}},
		"the owner": {owned, "operator", auth.RoleOwner, "self",
			[]string{"accountById", "updateMyName", "governanceCanCreatePrincipal", "grantsForSubject", "createClientAccount", "setUserDisplayName", "createNode", "updateNodeHealth"},
			[]string{"help", "nope"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := c.engine(t)
			own, assistant := discoveryPerson(c.person, c.role, c.account), discoveryAssistant(c.person, c.role, c.account)
			theirs, err := e.DiscoverySession(own)
			require.NoError(t, err)
			require.Equal(t, c.person, theirs.Person)
			require.Equal(t, c.account, theirs.Account.AccountID)
			require.Equal(t, c.role, theirs.Role)
			got, err := e.DiscoverySession(assistant)
			require.NoError(t, err)
			require.Equal(t, theirs, got)

			for _, function := range append(c.shown, c.withheld...) {
				_, shown := e.DiscoverableFunction(own, function)
				require.Equal(t, slices.Contains(c.shown, function), shown, "%s, asked by the person", function)
				_, its := e.DiscoverableFunction(assistant, function)
				assert.Equal(t, shown, its, "%s, asked by their assistant", function)
			}
		})
	}
}

// What is no assistant's call, and what is not in the account the connection
// was made for, is shown nothing. In an account the person is not in, no more is
// shown than what the cluster keeps, which no account is asked about.
func TestDiscoveryRefusesWhatIsNoAssistantSession(t *testing.T) {
	e := discoveryKeeper(t)
	ctx := discoveryAssistant("keeper", auth.RoleWriter, "a2")
	actor := func(change func(*auth.AccessContext)) context.Context {
		ac := auth.AccessContext{UserId: "keeper", Role: auth.RoleWriter}
		change(&ac)
		return auth.ContextWithAccess(ctx, &ac)
	}
	unmarked := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "keeper", Role: auth.RoleWriter})
	unmarked = auth.ContextWithClaims(unmarked, map[string]any{"sub": "keeper", "sid": "connection", "class": auth.ForwardedClassAssistant})
	unmarked = auth.ContextWithSessionAccount(unmarked, "keeper", auth.SessionAccount{Account: "a2", SetBy: auth.SessionAccountConnection})

	restored, err := auth.ContextWithPersistedOwner(ctx, conceptIdentityUser+":keeper", map[string]any{"roleCeiling": string(auth.RoleWriter), "credentialClass": auth.ForwardedClassUser},
		auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
			return map[string]any{"role": string(auth.RoleWriter)}, nil
		}), nil))
	require.NoError(t, err)

	_, err = e.DiscoverySession(ctx)
	require.NoError(t, err)
	// groupById is about what is an account's, accountById about what the cluster
	// keeps.
	for _, function := range []string{"groupById", "accountById"} {
		_, shown := e.DiscoverableFunction(ctx, function)
		require.True(t, shown, function)
	}
	for name, refused := range map[string]context.Context{
		"an assistant's token that came in through no door": unmarked,
		"an account the person is not in":                   discoveryAssistant("keeper", auth.RoleWriter, "other"),
		"no account":                                        discoveryAssistant("keeper", auth.RoleWriter, ""),
		"another account of the person's":                   auth.ContextWithSessionAccount(ctx, "keeper", auth.SessionAccount{Account: "a1", SetBy: auth.SessionAccountConnection}),
		"server code within the call":                       auth.ContextWithInternalOrigin(ctx),
		"somebody else's authority within the call":         actor(func(ac *auth.AccessContext) { ac.UserId = "primary-owner"; ac.Role = auth.RoleOwner }),
		"the instance as the person":                        actor(func(ac *auth.AccessContext) { ac.Synthetic = true }),
		"an actor of no rank":                               actor(func(ac *auth.AccessContext) { ac.Unranked = true }),
		"work carried on for the person":                    actor(func(ac *auth.AccessContext) { ac.RoleStandIn = true }),
		"work restored in the person's name":                restored,
	} {
		_, err := e.DiscoverySession(refused)
		assert.ErrorIs(t, err, ErrCapabilityNotHeld, name)
		_, shown := e.DiscoverableFunction(refused, "groupById")
		assert.False(t, shown, name)
		_, shown = e.DiscoverableFunction(refused, "accountById")
		assert.Equal(t, name == "an account the person is not in", shown, name)
	}
	_, err = e.DiscoverySession(discoveryAssistant("keeper", auth.RoleOwner, "a2"))
	assert.ErrorIs(t, err, ErrCapabilityNotHeld, "a role the person no longer has")
}

// WHO OWNS THE INSTANCE IS THE PERSON'S OWN BUSINESS. Their session is offered
// what it may do about it, and an assistant of theirs is not.
func TestAnAssistantIsOfferedNoOwnership(t *testing.T) {
	e, _ := ownerFixture(t, "")
	restoreGrantResolution(t)
	e.InstallGrantResolution()
	offers, err := e.OwnershipOffers(discoveryPerson("operator", auth.RoleOwner, "self"))
	require.NoError(t, err)
	require.NotEmpty(t, offers)

	assistant := discoveryAssistant("operator", auth.RoleOwner, "self")
	_, err = e.DiscoverySession(assistant)
	require.NoError(t, err)
	offers, err = e.OwnershipOffers(assistant)
	assert.ErrorIs(t, err, ErrCapabilityNotHeld)
	assert.Empty(t, offers)
	plan, err := e.OwnershipPlan(assistant)
	assert.ErrorIs(t, err, ErrCapabilityNotHeld)
	assert.Equal(t, OwnershipPlan{}, plan)
}
