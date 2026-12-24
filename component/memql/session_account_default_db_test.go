package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// THE SESSION'S ACCOUNT AS THE DEFAULT FOR A NEW ROW. These tests hold only
// which account a NEW row records; the session's account narrows no read.

func sessionOf(ctx context.Context, user, account, setBy string) context.Context {
	return auth.ContextWithSessionAccount(ctx, user, auth.SessionAccount{Account: account, SetBy: setBy})
}

func TestTheCallActsInTheSessionsAccount(t *testing.T) {
	f := newCallAccountFixture(t, "sessacct-acts")
	multi := "multi-" + f.suffix
	// Beta is the oldest membership, so without a binding the call acts in beta.
	seedMembership(t, f.engine, f.gBeta, multi, "active")
	betweenMembershipWrites()
	seedMembership(t, f.engine, f.gAcme, multi, "active")
	actor := rankActorCtx(multi, auth.RoleWriter)
	require.Equal(t, f.beta, f.engine.CallAccount(actor))

	for _, setBy := range []string{auth.SessionAccountDefault, auth.SessionAccountChosen, auth.SessionAccountDoor,
		auth.SessionAccountWork, auth.SessionAccountForwarded, auth.SessionAccountConnection} {
		bound := sessionOf(actor, multi, f.acme, setBy)
		require.Equal(t, f.acme, f.engine.CallAccount(bound), "bound by %s", setBy)
	}
	// The canonical spelling of the account is the same account.
	require.Equal(t, f.acme, f.engine.CallAccount(sessionOf(actor, multi, "v1:accounts:account:"+f.acme, auth.SessionAccountChosen)))
}

func TestAnEmptySessionAccountFallsThroughToTheRule(t *testing.T) {
	f := newCallAccountFixture(t, "sessacct-empty")
	multi := "multi-" + f.suffix
	seedMembership(t, f.engine, f.gBeta, multi, "active")
	betweenMembershipWrites()
	seedMembership(t, f.engine, f.gAcme, multi, "active")
	bound := sessionOf(rankActorCtx(multi, auth.RoleWriter), multi, "", auth.SessionAccountDefault)
	require.Equal(t, f.beta, f.engine.CallAccount(bound), "no account bound: the oldest membership still decides")

	// A person in none: the day-one rule still answers for them.
	loner := "loner-" + f.suffix
	require.Equal(t, "self", f.engine.CallAccount(sessionOf(rankActorCtx(loner, auth.RoleWriter), loner, "", auth.SessionAccountDefault)))
}

func TestAnEntryPointsStatementStillWinsOverTheSession(t *testing.T) {
	f := newCallAccountFixture(t, "sessacct-stated")
	multi := "multi-" + f.suffix
	seedMembership(t, f.engine, f.gBeta, multi, "active")
	seedMembership(t, f.engine, f.gAcme, multi, "active")
	ctx := sessionOf(rankActorCtx(multi, auth.RoleWriter), multi, f.acme, auth.SessionAccountChosen)
	ctx = auth.ContextWithCallAccount(ctx, f.beta)
	require.Equal(t, f.beta, f.engine.CallAccount(ctx))
}

func TestASessionAccountBoundForAnotherPersonIsIgnored(t *testing.T) {
	f := newCallAccountFixture(t, "sessacct-other")
	multi, other := "multi-"+f.suffix, "other-"+f.suffix
	seedMembership(t, f.engine, f.gBeta, multi, "active")
	betweenMembershipWrites()
	seedMembership(t, f.engine, f.gAcme, multi, "active")
	seedPrincipal(t, f.engine, multi, auth.RoleWriter)
	// Bound for somebody else, then the actor is multi: the binding is ignored.
	ctx := sessionOf(rankActorCtx(multi, auth.RoleWriter), other, f.acme, auth.SessionAccountChosen)
	require.Equal(t, f.beta, f.engine.CallAccount(ctx))
	// Borrowed authority replaces the actor: the other person's binding is not inherited.
	bound := sessionOf(context.Background(), other, f.acme, auth.SessionAccountChosen)
	require.Equal(t, f.beta, f.engine.CallAccount(auth.ContextWithUserActor(bound, multi)))
}

// The session's account says which account a new row records and nothing
// more: it is no authorization scope. A person in two accounts whose session is
// bound to one still reads their rows in both.
func TestTheSessionsAccountNarrowsNoRead(t *testing.T) {
	mountCatalogKinds(t)
	e := sessionAccountCast(t)
	seedRowIn(t, e, catalogSheet, "sheet-client", "ownerUserId", userRef("client-owner"), "client", map[string]any{"title": "Client", "body": "In client"})
	seedRowIn(t, e, catalogSheet, "sheet-third", "ownerUserId", userRef("client-owner"), "third", map[string]any{"title": "Third", "body": "In third"})
	accounts := personAccountsOf(t, e, "client-owner")
	require.Contains(t, accountIDsOf(accounts), "client")
	require.Contains(t, accountIDsOf(accounts), "third")

	// The session is bound to client, and the binding only carries that fact:
	// it does not turn the account into an authorization scope. Both rows remain
	// visible through the ordinary read path.
	ctx := sessionOf(ownSession(t, e, "client-owner", clientOwnerRole), "client-owner", "client", auth.SessionAccountChosen)
	visible := rootsVisibleTo(t, e, ctx, rawRead(catalogSheet))
	require.True(t, visible["sheet-client"], "the bound account's row must be visible")
	require.True(t, visible["sheet-third"], "the other account's row must remain visible")
}
