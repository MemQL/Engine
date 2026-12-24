package magiclink

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// A LINK MAILED TO AN ADDRESS THAT SOMEBODY HAS IN OTHER LETTERS MAKES NOBODY NEW, an invitation
// or not. Nothing is written but the entry in the audit trail, which names whose the address is.
func TestALinkToSomebodysAddressInOtherLettersMakesNobodyNew(t *testing.T) {
	c := newStepUpCast(t)
	person, audit := "r4-in-use-"+c.stamp, &mlCapturingAudit{}
	address, theirs := person+"@example.test", strings.ToUpper(person)+"@example.test"
	c.verifier.Audit = audit
	require.NoError(t, c.store.CreateUserOnFirstLogin(c.system, person, "Person", theirs, "developer", false, identity.UserProfileSeed{}))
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
	c := newStepUpCast(t)
	person, audit := "r4-suspended-"+c.stamp, &mlCapturingAudit{}
	address := person + "@example.test"
	c.verifier.Audit = audit
	require.NoError(t, c.store.CreateUserOnFirstLogin(c.system, person, "Suspended", address, "developer", false, identity.UserProfileSeed{}))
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
