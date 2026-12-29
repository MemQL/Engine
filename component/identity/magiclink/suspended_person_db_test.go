package magiclink

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// A LINK MAILED TO AN ADDRESS THAT SOMEBODY HAS IN OTHER LETTERS MAKES NOBODY NEW, an invitation
// or not. Nothing is written but the entry in the audit trail, which names whose the address is.
func TestALinkToSomebodysAddressInOtherLettersMakesNobodyNew(t *testing.T) {
	authtest.RolesDecide(t)
	c := newStepUpCast(t)
	person, audit := "r4-in-use-"+c.stamp, &mlCapturingAudit{}
	address, theirs := person+"@example.test", strings.ToUpper(person)+"@example.test"
	c.verifier.Audit = audit
	require.NoError(t, authtest.FromBefore(func() error {
		return c.store.CreateUserOnFirstLogin(c.system, person, "Person", theirs, "developer", false, identity.UserProfileSeed{})
	}))
	token, invited := c.invite(t, adminops.UserInvitation{Email: address, Role: "admin", AccountId: "self"})
	link := c.link(t, address, token)

	_, err := c.verifier.Finish(c.system, FinishInput{RequestId: link})
	require.ErrorIs(t, err, identity.ErrAddressInUse)
	row, err := c.store.LookupMagicLinkById(c.system, link)
	require.NoError(t, err)
	require.True(t, row.ConsumedAt.IsZero(), "a refused link was consumed")
	require.Len(t, audit.events, 1)
	entry := audit.events[0]
	require.Equal(t, []any{"magic_link_consume", identity.AuditOutcomeFailure, "address_in_use", theirs, person},
		[]any{entry.Action, entry.Outcome, entry.FailureReason, entry.TargetEmail, memqlengine.BareShortId(entry.TargetId)})
	require.Equal(t, "pending", c.invitationNow(t, invited.ID).Status)
	people, err := c.store.UsersByEmailIncludingInactive(c.system, address)
	require.NoError(t, err)
	require.Len(t, people, 1, "the people with that address")
	require.Empty(t, c.placed)
}

// A LINK MAILED TO SOMEBODY WHO IS SUSPENDED MAKES NOBODY NEW. It was asked for before the
// suspension, once by itself and once under an invitation. Whoever follows it reads the mailbox,
// so they are told that an administrator can let them in again. Nothing is written but the
// entry in the audit trail, and the same link signs the same person in, as who they were, once
// the suspension is lifted.
func TestALinkOfASuspendedPersonWaitsForTheSuspensionToBeLifted(t *testing.T) {
	authtest.RolesDecide(t)
	c := newStepUpCast(t)
	person, audit := "r4-suspended-"+c.stamp, &mlCapturingAudit{}
	address := person + "@example.test"
	c.verifier.Audit = audit
	require.NoError(t, authtest.FromBefore(func() error {
		return c.store.CreateUserOnFirstLogin(c.system, person, "Suspended", address, "developer", false, identity.UserProfileSeed{})
	}))
	token, invited := c.invite(t, adminops.UserInvitation{Email: address, Role: "admin", AccountId: "self"})
	returning, err := c.issuer.Issue(c.system, IssueInput{Email: address, AdminSession: true, ExistingUser: true})
	require.NoError(t, err)
	links := []string{returning.RequestId, c.link(t, address, token)}

	suspended := c.svc.SetUserSuspended(c.asOwner, person, true, "left")
	require.True(t, suspended.OK, suspended.ErrorMessage)
	for i, link := range links {
		_, err := c.verifier.Finish(c.system, FinishInput{RequestId: link})
		require.ErrorIs(t, err, identity.ErrPersonSuspended)
		require.ErrorContains(t, err, "an administrator can let its person in again")
		row, err := c.store.LookupMagicLinkById(c.system, link)
		require.NoError(t, err)
		require.True(t, row.ConsumedAt.IsZero(), "a refused link was consumed")
		require.Len(t, audit.events, i+1)
		entry := audit.events[i]
		require.Equal(t, []any{"magic_link_consume", identity.AuditOutcomeFailure, "account_suspended", address},
			[]any{entry.Action, entry.Outcome, entry.FailureReason, entry.TargetEmail})
		require.Equal(t, person, memqlengine.BareShortId(entry.TargetId))
	}
	require.Equal(t, "pending", c.invitationNow(t, invited.ID).Status)
	people, err := c.store.UsersByEmailIncludingInactive(c.system, address)
	require.NoError(t, err)
	require.Len(t, people, 1, "the people with that address")
	require.Empty(t, c.placed)

	lifted := c.svc.SetUserSuspended(c.asOwner, person, false, "")
	require.True(t, lifted.OK, lifted.ErrorMessage)
	for _, link := range links {
		signedIn, err := c.verifier.Finish(c.system, FinishInput{RequestId: link})
		require.NoError(t, err)
		require.False(t, signedIn.NewUser)
		require.Equal(t, person, memqlengine.BareShortId(signedIn.UserId))
	}
	require.Equal(t, "developer", c.user(t, address).Role)
}

// A LETTER SHOWS WHOSE THE ADDRESS IS, also when it is followed for a client of the instance.
// For somebody whom the link of an invitation had let in, all that was before it ends before
// there is a code, and the code is good.
func TestALetterForAClientEndsTheAccessFromBeforeIt(t *testing.T) {
	c := newStepUpCast(t)
	person := "fm10-by-link-" + c.stamp
	address := person + "@example.test"
	require.NoError(t, authtest.FromBefore(func() error {
		return c.store.CreateUserOnFirstLogin(c.system, person, "Person", address, "viewer", false, identity.UserProfileSeed{LetInBy: "v1:identity:invitation:i1"})
	}))
	t.Cleanup(func() {
		_, err := c.db.ExecContext(c.system, `DELETE FROM "MemoryNodes" WHERE (concept = 'v1:identity:authSession' AND payload->>'userId' = ?)
			OR (concept = 'v1:identity:auditEvent' AND payload->>'targetId' = ?)`, person, person)
		require.NoError(t, err)
	})
	require.NoError(t, c.store.CreateAuthSession(c.system, person, person, identity.HashSessionToken("t"), "bff_exchange", person, "", "Before", "2099-01-01T00:00:00Z"))
	link, err := c.issuer.Issue(c.system, IssueInput{Email: address, AdminSession: true, ExistingUser: true})
	require.NoError(t, err)

	signedIn, err := c.verifier.Finish(c.system, FinishInput{RequestId: link.RequestId, SourceIP: "203.0.113.7", UserAgent: "a browser"})
	require.NoError(t, err)
	require.Equal(t, person, memqlengine.BareShortId(signedIn.UserId))
	now := c.user(t, address)
	require.Equal(t, "i1", now.LetInBy)
	require.False(t, now.AddressNotShown())
	session, err := c.store.LookupAuthSessionById(c.system, person)
	require.NoError(t, err)
	require.False(t, session.RevokedAt.IsZero(), "a session from before goes on")
	var by, ip, agent string
	require.NoError(t, c.db.QueryRowContext(c.system, `SELECT payload->'detail'->>'by', payload->>'sourceIP', payload->>'userAgent' FROM "MemoryNodes"
		WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = 'address_shown' AND payload->>'targetId' = ?`, person).Scan(&by, &ip, &agent))
	require.Equal(t, []string{"letter", "203.0.113.7", "a browser"}, []string{by, ip, agent})
}

// It is a sign-in like any other, so it calls off what waits for a recovery key of the person.
func TestALetterForAClientCallsARecoveryOff(t *testing.T) {
	c := newStepUpCast(t)
	person := "recovers-" + c.stamp
	address := person + "@example.test"
	require.NoError(t, authtest.FromBefore(func() error {
		return c.store.CreateUserOnFirstLogin(c.system, person, "Person", address, "viewer", false, identity.UserProfileSeed{})
	}))
	system := identity.ContextWithSystemCredentialActor(c.system)
	keys := &recoverykey.Store{Engine: c.store.Engine}
	require.NoError(t, keys.Create(system, "key-of-"+person, person, "hash-"+c.stamp, "system:identity-svc", "", recoverykey.DefaultLabel))
	t.Cleanup(func() {
		_, err := c.db.ExecContext(c.system, `DELETE FROM "MemoryNodes" WHERE concept = 'v1:identity:identity' AND payload->>'userId' = ?`, person)
		require.NoError(t, err)
	})
	use := memqlengine.RecoveryKeyUse{KeyID: "key-of-" + person, Ways: memqlengine.WaysIn{Letters: true}, Now: time.Now()}
	asked, err := c.eng.AskToUseRecoveryKey(c.system, use)
	require.NoError(t, err)
	require.False(t, asked.Opens)
	link, err := c.issuer.Issue(c.system, IssueInput{Email: address, AdminSession: true, ExistingUser: true})
	require.NoError(t, err)

	signedIn, err := c.verifier.Finish(c.system, FinishInput{RequestId: link.RequestId})
	require.NoError(t, err)
	require.NotEmpty(t, signedIn.UserId)
	use.Now = use.Now.Add(time.Hour)
	asked, err = c.eng.AskToUseRecoveryKey(c.system, use)
	require.NoError(t, err)
	require.False(t, asked.CalledOffAt.IsZero(), "the recovery waits on")
}
