package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// A node that stops has no database from one moment to the next (SetDatabaseGetter). Whatever
// asked whether there is one goes on with the one it was given, or refuses.
func TestADatabaseThatIsGoneFromOneQuestionToTheNextIsNotUsed(t *testing.T) {
	installSeededCatalog(t)
	e := boundaryCast(t)
	seedAcceptedInvitation(t, e, "accepted", "client", auth.AccountMember, "client-owner", "stranger", nil)
	db := e.database()
	t.Cleanup(func() { e.SetDatabaseGetter(func() *bun.DB { return db }) })

	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	bare := func() context.Context { return context.Background() }
	memo := func() context.Context { return contextWithAccountScopeMemo(context.Background(), e) }
	for _, ctx := range []context.Context{bare(), memo()} {
		answers := 0
		e.SetDatabaseGetter(func() *bun.DB {
			if answers++; answers > 1 {
				return nil
			}
			return db
		})
		state, err := e.accountAccessFor(ctx, "client")
		require.NoError(t, err, "it goes on with the one it was given")
		require.NotNil(t, state)
		_, err = e.accountAccessFor(bare(), "client")
		require.EqualError(t, err, "account authority is unavailable")
	}
	for name, asks := range map[string]func(){
		"an account":                 func() { _, _ = e.accountAccessFor(bare(), "client") },
		"an account, in a request":   func() { _, _ = e.accountAccessFor(memo(), "client") },
		"an account's roster":        func() { _, _ = e.accountAccessOperation(owner(), map[string]any{"accountId": "client"}, false) },
		"a developer's peers":        func() { e.resolveDeveloperPeers(bare(), &auth.AccessContext{UserId: "adm", Role: auth.RoleAdmin}) },
		"the accounts of an owner":   func() { e.ownedAccountScope(ownSession(t, e, "client-owner", clientOwnerRole)) },
		"an invitation, on opening":  func() { _ = e.AccountInvitationAcceptable(bare(), "none") },
		"an invitation, accepted":    func() { _ = e.AcceptAccountInvitation(bare(), "accepted", "stranger") },
		"an invitation's account":    func() { _, _ = e.AccountInvitationAccountName(bare(), "none") },
		"a change of owner":          func() { _, _ = e.PreviewAccountOwnerChange(owner(), "client", "member") },
		"a place in an account":      func() { _ = e.PlaceAccountlessPerson(owner(), "stranger", "client", auth.AccountMember) },
		"the pass over the accounts": func() { _, _ = e.RunAccountRequiredPass(bare()) },
		"who is in no account":       func() { _, _ = e.accountlessPeopleAfter(bare(), nil) },
		"who was there on day one":   func() { _, _, _ = e.readDayOneListed(bare(), "member") },
		"who made an account":        func() { _ = e.placeAccountCreator(bare(), "client", "adm") },
		"an address that was shown": func() {
			_, _ = e.AddressShown(bare(), "member", AddressShownBy{Address: "member@client.example", How: "letter"})
		},
		"the account of a record": func() { _, _, _ = e.RecordedAccountOfRow(bare(), conceptIdentityGroup, "crew") },
		"a group that moves": func() {
			_ = e.validateOrganizationTransfer(ownSession(t, e, "client-owner", clientOwnerRole), conceptIdentityGroup, "crew",
				map[string]any{"accountId": "client"}, map[string]any{"accountId": "other"})
		},
		"the newest version of a row": func() { _, _ = e.latestRowVersion(bare(), conceptAccount, "client") },
		"a session's account":         func() { _, _ = e.SessionAccountFor(bare(), "a-session", "member", "") },
		"another account":             func() { _, _, _ = e.SwitchSessionAccount(bare(), "a-session", "member", "client") },
		"the account used last":       func() { _, _ = e.LastAccount(bare(), "member") },
		"a row that says who may do what": func() {
			_ = e.refuseUntilAddressIsShown(owner(), conceptIdentityGroup, "crew", nil, map[string]any{"name": "Crew"}, writeMeta{})
		},
		"the owners of the instance": func() {
			_, _ = e.Ownership(bare(), OwnershipRequest{Actor: "primary-owner", Action: "home"})
		},
		"a read": func() { _, _ = e.Execute(owner(), "concept==v1:identity:group") },
		"one more way in": func() {
			_ = e.limitWaysIn(bare(), conceptIdentityAuthSession, nil, map[string]any{"userId": "member"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			for answers, asked := 0, 0; asked >= answers; answers++ { // until every one is answered
				asked = 0
				e.SetDatabaseGetter(func() *bun.DB {
					if asked++; asked > answers {
						return nil
					}
					return db
				})
				require.NotPanics(t, asks, "the database is gone after %d answers", answers)
			}
		})
	}

	e.SetDatabaseGetter(func() *bun.DB { return nil })
	var unread *BuiltinRefusal
	require.ErrorAs(t, e.refuseUntilAddressIsShown(owner(), conceptIdentityGroup, "crew", nil, map[string]any{"name": "Crew"}, writeMeta{}), &unread)
	require.EqualValues(t, 14, unread.Status, "whoever stores it is told to try again")
	require.NoError(t, e.refuseUntilAddressIsShown(owner(), conceptIdentityAuditEvent, "an-entry", nil, map[string]any{}, writeMeta{}), "a row that says nothing of who may do what")
}
