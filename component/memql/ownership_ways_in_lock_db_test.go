package memql

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// A WAY IN THAT IS USED WHILE AN OWNER ROLE IS HANDED OVER ENDS ALL THE SAME.
//
// Every use of a badge or a recovery key writes its row as it was read, and holds the row's
// versions meanwhile. The handover waits for that. Whichever of the two comes first, the
// way in is over when both are done: a use that comes second is refused, and one that came
// first is kept in the row that ends.
func TestAWayInInUseEndsWithAHandover(t *testing.T) {
	const used = "2026-12-24T10:00:00Z"
	for name, use := range map[string]struct {
		kind, madeBy, statement, field string
		dropped                        bool // one more use, which nobody has to know of
	}{
		"a badge": {"badge", "registeredBy",
			`mutation touchBadgeLastUsed(identityId: %q, credentials: {keyHash: "h", registeredBy: "staff", lastUsedAt: "` + used + `"})`, "lastUsedAt", true},
		"a recovery key": {"recovery_key", "mintedBy",
			`mutation claimRecoveryKey(identityId: %q, claimedAt: "` + used + `", claimedFromIP: "")`, "claimedAt", false},
	} {
		for _, first := range []string{"the handover", "the use"} {
			t.Run(name+", "+first+" comes first", func(t *testing.T) {
				e, _ := ownerFixture(t, "")
				ctx, db := context.Background(), e.database()
				holds := map[string]any{"keyHash": "h", use.madeBy: "staff"}
				if use.kind == "recovery_key" {
					holds["boundOwnerUserId"] = "recipient"
				}
				seedAuthorityFixture(t, e, conceptIdentityIdentity, "in-use", map[string]any{
					"active": true, "userId": "recipient", "identityType": use.kind, "label": "a key", "credentials": holds})
				_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "organization", Email: "recipient@example.test", Subject: "recipient", Digest: "proof"})
				require.NoError(t, err)

				does := map[string]func() error{
					"the handover": func() error {
						_, err := e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
						return err
					},
					"the use": func() error {
						_, err := e.Execute(systemKeyWriter(), fmt.Sprintf(use.statement, "in-use"))
						return err
					},
				}
				ended := map[string]chan error{}
				start := func(what string) {
					ended[what] = make(chan error, 1)
					go func() { ended[what] <- does[what]() }()
					waitUntilQueued(t, db, len(ended), conceptIdentityIdentity+":in-use")
				}
				second := "the use"
				if first == second {
					second = "the handover"
				}
				release := holdsVersions(t, db, conceptIdentityIdentity, "in-use")
				start(first)
				start(second)
				release()
				require.NoError(t, <-ended["the handover"])
				if err := <-ended["the use"]; use.dropped && second == "the use" {
					require.True(t, IsRowVersionChanged(err), "%v", err)
				} else {
					require.NoError(t, err)
				}

				key := storedVersionOf(t, e, conceptIdentityIdentity, "in-use")
				require.Equal(t, false, key["active"], "it signs somebody in as the owner of the organization")
				if first == "the use" {
					require.Equal(t, used, key["credentials"].(map[string]any)[use.field], "the use is not in the row that ended")
				}
			})
		}
	}
}

// Handovers, uses of the ways in that they end, somebody else's address being shown, an
// invitation accepted, and changes of the people's own rows, all at the same moment and on
// two nodes. Each takes locks of the others. Nobody waits for good, the owner changes in
// every round, and no way in from before is good after it.
func TestHandoversAndUsesAtTheSameMomentAllEnd(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "claim"})
	require.NoError(t, err) // nobody accepts an invitation into an organization without an owner
	from, to := "operator", "recipient"
	for round := range 10 {
		letInByLink(t, e, "invited", nil)
		var keys []string
		for i, uid := range []string{to, to, "invited"} {
			keys = append(keys, fmt.Sprintf("round-%d-%d", round, i))
			seedAuthorityFixture(t, e, conceptIdentityIdentity, keys[i], map[string]any{
				"active": true, "userId": uid, "identityType": "badge", "label": "a badge", "credentials": map[string]any{"keyHash": "h", "registeredBy": "adm"}})
		}
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: from, Action: "invite", Scope: "organization", Email: to + "@example.test", Subject: to, Digest: "proof"})
		require.NoError(t, err)
		invitation := fmt.Sprintf("round-%d", round)
		seedAcceptedInvitation(t, e, invitation, "self", auth.AccountMember, "operator", "invited", nil)

		answers := make(chan error, 100)
		var all sync.WaitGroup
		start := func(does func() error) { all.Go(func() { answers <- does() }) }
		says := func(node *MemQLEngine, statement string, args ...any) {
			start(func() error {
				if _, err := node.Execute(systemKeyWriter(), fmt.Sprintf(statement, args...)); !IsRowVersionChanged(err) {
					return err
				}
				return nil // somebody else came first
			})
		}
		for i := range 4 {
			for _, key := range keys {
				says(e, `mutation touchBadgeLastUsed(identityId: %q, credentials: {keyHash: "h", registeredBy: "adm", lastUsedAt: "2026-12-24T10:00:0%dZ"})`, key, i)
				says(other, `mutation updateIdentity(identityId: %q, payload: {label: "named %d"})`, key, i)
			}
			says(other, `mutation updateUser(userId: %q, payload: {displayName: "named %d"})`, to, i)
		}
		start(func() error { _, err := other.AddressShown(ctx, "invited", fromLetter); return err })
		start(func() error { return e.AcceptAccountInvitation(ctx, invitation, "invited") })
		start(func() error {
			view, err := e.Ownership(ctx, OwnershipRequest{Actor: to, Action: "accept", Digest: "proof"})
			if err == nil && !view.Organization {
				return fmt.Errorf("round %d: %s does not own the organization", round, to)
			}
			return err
		})
		all.Wait()
		close(answers)
		for err := range answers {
			require.NoError(t, err, "round %d", round)
		}
		for _, key := range keys {
			require.Equal(t, false, storedVersionOf(t, e, conceptIdentityIdentity, key)["active"], key)
		}
		if from, to = to, "recipient"; from == to {
			to = "staff"
		}
	}
}

// A row that today's rules do not store cannot be written back as ended, and the role stays
// where it is. The error is no refusal of whoever accepts. It says which kind of way in it is
// and which row, for whoever runs the node, and names nobody.
func TestAWayInThatCannotBeEndedIsNamedByItsKind(t *testing.T) {
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	key := func(kind string, holds map[string]any) map[string]any {
		return map[string]any{"active": true, "userId": "recipient", "identityType": kind, "label": "a key", "credentials": holds}
	}
	for name, is := range map[string]struct {
		concept, kind string
		payload       map[string]any
	}{
		"a badge that names no maker":        {conceptIdentityIdentity, "a badge", key("badge", map[string]any{"keyHash": "h"})},
		"a recovery key that says not whose": {conceptIdentityIdentity, "a recovery key", key("recovery_key", map[string]any{"keyHash": "h", "mintedBy": "staff"})},
		"a link that names no maker":         {conceptIdentityEnrolmentToken, "a link for a passkey", map[string]any{"userId": "recipient", "tokenHash": "h", "expiresAt": soon}},
		"a link whose end is no time":        {conceptIdentityEnrolmentToken, "a link for a passkey", map[string]any{"userId": "recipient", "issuedBy": "staff", "tokenHash": "h", "expiresAt": "soon"}},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := ownerFixture(t, "")
			seedAuthorityFixture(t, e, is.concept, "an-old-row", is.payload)
			ctx := context.Background()
			_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "organization", Email: "recipient@example.test", Subject: "recipient", Digest: "proof"})
			require.NoError(t, err)
			accept := OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"}
			_, err = e.Ownership(ctx, accept)
			require.ErrorContains(t, err, "ending "+is.kind+" that somebody else made ("+is.concept+":an-old-row)")
			require.False(t, OwnershipRefused(err))
			for _, who := range []string{"recipient", "staff", "operator"} {
				require.NotContains(t, err.Error(), who)
			}
			accept.Digest = "another"
			_, err = e.Ownership(ctx, accept)
			require.True(t, OwnershipRefused(err), "%v", err)
		})
	}
}
