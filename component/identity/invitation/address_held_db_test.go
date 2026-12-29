package invitation_test

// address_held_db_test.go -- somebody invites an address that is a person's on the instance
// already, against a REAL engine. Whether a client's manager is told no more than they may
// know hangs on two things that a double has not: the manager cannot read that person
// themselves, and the invitation finds them all the same.

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
)

// keptEvents is an audit trail that a test reads.
type keptEvents struct{ reasons []string }

func (k *keptEvents) Log(_ context.Context, event identity.AuditEvent) {
	k.reasons = append(k.reasons, event.FailureReason)
}

func TestAnAddressThatSomebodyHasIsNotInvited(t *testing.T) {
	eng, db := realEngine(t)
	store := &identity.Store{Engine: eng, Logger: discardLogger()}
	system := identity.ContextWithSystemCredentialActor(context.Background())
	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	address := func(name string) string { return "held-" + name + "-" + stamp + "@example.test" }
	person := func(name, role string) string {
		t.Helper()
		id := "v1:identity:user:held-" + name + "-" + stamp
		require.NoError(t, authtest.FromBefore(func() error {
			return store.CreateUserOnFirstLogin(system, id, name, address(name), role, false, identity.UserProfileSeed{})
		}))
		t.Cleanup(func() {
			_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, id)
			require.NoError(t, err)
		})
		return id
	}
	client := person("client", "viewer")
	person("primary", "owner")
	person("active", "viewer")
	_, err := eng.Execute(auth.ContextWithInternalOrigin(system),
		`mutation updateUser(userId: "`+person("away", "viewer")+`", payload: {active: false, suspendedAt: "2026-05-02T08:00:00Z", suspendedReason: "left"})`)
	require.NoError(t, err)
	account := "held-acme-" + stamp
	dbtest.SeedClientAccount(t, db.DB, account, "Acme", client[len("v1:identity:user:"):])

	trail := &keptEvents{}
	svc, err := adminops.New(&adminops.Service{
		Engine: eng, Audit: trail, Logger: discardLogger(), Holders: store, InvitationPage: true,
		IdentityBaseURL:     func(context.Context) string { return "https://identity.example.test" },
		SendInvitationEmail: func(context.Context, adminops.InvitationEmail) error { return nil },
	})
	require.NoError(t, err)
	// A client's manager, in their own session: a viewer of the instance.
	manager := auth.ContextWithClaims(auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: client, PrimaryEmail: address("client"), Role: "viewer",
	}), &auth.TokenInfo{Subject: client}), map[string]any{"sub": client})
	for whom, reason := range map[string]string{
		"nobody": "", "active": "address_in_use", "away": "account_suspended",
		"primary": "address_in_use", // who looks after the instance
	} {
		trail.reasons = nil
		in := adminops.PersonInvitation{Email: address(whom), Role: "member", AccountId: account}
		checked := svc.CheckInvitation(manager, in)
		require.True(t, checked.OK, "%s: %s", whom, checked.ErrorMessage)
		require.Empty(t, trail.reasons, "a question is on the trail")

		invited := svc.InvitePerson(manager, in)
		require.Equal(t, []string{reason}, trail.reasons, whom)
		if reason != "" {
			require.Equal(t, "address_not_possible", invited.Reason, whom)
			require.Equal(t, "identity admin: this address cannot be invited", invited.ErrorMessage)
			continue
		}
		require.True(t, invited.OK, invited.ErrorMessage)
		t.Cleanup(func() {
			_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, "v1:identity:invitation:"+invited.InvitationID)
			require.NoError(t, err)
		})
	}
}
