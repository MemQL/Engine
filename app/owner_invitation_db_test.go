package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/memql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signInMailer is a mail adapter that carries sign-in emails only, as one
// built before owner invitations.
type signInMailer string

func (m signInMailer) IntegrationName() string                   { return string(m) }
func (signInMailer) Capabilities() []memql.IntegrationCapability { return nil }
func (signInMailer) BrowserSignInDelivery(*Wiring) (magiclink.Delivery, error) {
	return func(context.Context, string, string, string, time.Duration) error { return nil }, nil
}

// invitationMailer writes owner invitations too.
type invitationMailer struct{ signInMailer }

// mailedInvitations are the invitations handed to invitationMailer, which
// refuses them while refusesInvitations is set.
var (
	mailedInvitations  = make(chan magiclink.OwnerInvitation, 1)
	refusesInvitations atomic.Bool
)

func (invitationMailer) OwnerInvitationDelivery(*Wiring) (magiclink.OwnerInvitationDelivery, error) {
	return func(_ context.Context, in magiclink.OwnerInvitation) error {
		if refusesInvitations.Load() {
			return errors.New("the mail service refused the letter")
		}
		mailedInvitations <- in
		return nil
	}, nil
}

// letterMailer writes an owner what else there is to tell them.
type letterMailer struct{ invitationMailer }

// ownerLetter is a letter that was handed to letterMailer.
type ownerLetter struct{ from, to, subject, text string }

var (
	mailedLetters  = make(chan ownerLetter, 8)
	refusesLetters atomic.Bool
)

func (letterMailer) OwnerLetterDelivery(*Wiring) (magiclink.OwnerLetterDelivery, error) {
	return func(_ context.Context, from, to, subject, text string) error {
		if refusesLetters.Load() {
			return errors.New("the mail service refused the letter")
		}
		mailedLetters <- ownerLetter{from, to, subject, text}
		return nil
	}, nil
}

func init() {
	for _, mailer := range []memql.IntegrationProvider{signInMailer("signInMailer"), invitationMailer{"invitationMailer"}, letterMailer{invitationMailer{"letterMailer"}}} {
		memql.RegisterPlugin(mailer.IntegrationName(), func(memql.PluginContext) (memql.IntegrationProvider, error) {
			if os.Getenv("MEMQL_IDENTITY_BROWSER_PROVIDER") != mailer.IntegrationName() {
				return nil, nil
			}
			return mailer, nil
		})
	}
}

// signInSender has the next nodes send their sign-in emails with an adapter,
// or with nothing when it is "".
func signInSender(t *testing.T, name string) {
	t.Helper()
	origin, from := nodesShellOrigin, "signin@example.test"
	if name == "" {
		origin, from = "", ""
	}
	t.Setenv("MEMQL_IDENTITY_BROWSER_PROVIDER", name)
	t.Setenv("MEMQL_IDENTITY_BROWSER_ORIGIN", origin)
	t.Setenv("MEMQL_IDENTITY_BROWSER_FROM", from)
}

func withoutClaimMailbox(t *testing.T) {
	t.Helper()
	for _, name := range []string{"ADDR", "CA_FILE", "USERNAME", "PASSWORD", "FROM"} {
		t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_"+name, "")
	}
}

// confirmOwnership sends an ownership request as the shell does: asked once,
// the node answers with a challenge, and the passkey's answer completes it. It
// returns the person's handle, which a new person's passkey only learns here.
func confirmOwnership(t *testing.T, address, token string, passkey *nodesPasskey, handle string, request map[string]any) string {
	t.Helper()
	handle, status, body := answerOwnership(t, address, token, passkey, handle, request)
	require.Equal(t, http.StatusOK, status, string(body))
	return handle
}

// answerOwnership is confirmOwnership with whatever the node answers at last.
func answerOwnership(t *testing.T, address, token string, passkey *nodesPasskey, handle string, request map[string]any) (string, int, []byte) {
	t.Helper()
	if request["action"] == "accept" && request["former"] == nil && auth.PlacesDecide() { // the former Owner is the Manager, and nobody else
		_, seen := ownershipOnNode(t, address, "", map[string]any{"action": "review", "proof": request["proof"]})
		var is struct {
			Revision string
			Manager  any
		}
		_ = json.Unmarshal(seen, &is) // a refusal is the acceptance's too
		request["revision"], request["former"] = is.Revision, map[string]any{"is": "manager"}
		if is.Manager != nil {
			request["manager"] = map[string]any{"is": "gone"}
		}
	}
	status, body := ownershipOnNode(t, address, token, request)
	require.Equal(t, http.StatusOK, status, string(body))
	var asked struct {
		Challenge string
		Create    bool
		Options   struct {
			PublicKey struct {
				Challenge string
				User      struct{ ID string }
			}
		}
	}
	require.NoError(t, json.Unmarshal(body, &asked))
	passkey.origin = nodesShellOrigin
	defer func() { passkey.origin = nodesIdentityOrigin }()
	request["challenge"] = asked.Challenge
	if asked.Create {
		id, err := base64.RawURLEncoding.DecodeString(asked.Options.PublicKey.User.ID)
		require.NoError(t, err)
		handle = string(id)
		request["credential"] = passkey.create(t, asked.Options.PublicKey.Challenge)
	} else {
		request["credential"] = passkey.assert(t, asked.Options.PublicKey.Challenge, handle)
	}
	status, body = ownershipOnNode(t, address, token, request)
	return handle, status, body
}

// AN INSTANCE THAT HAS ITS OWNER NEEDS NO CLAIM MAILBOX WHEN THE SENDER OF ITS
// SIGN-IN EMAILS WRITES OWNER INVITATIONS TOO.
//
// The organization is handed over through that sender, from the owner's
// request on one sign-in node to a new person's acceptance on another.
func TestAClaimedInstanceInvitesItsOwnersThroughTheSignInSender(t *testing.T) {
	rolesDecide(t)
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	_, passkey, handle := olderInstance(t, ctx)
	run := runNodeProgram(ctx, "owner-roles", "separate")
	require.Equal(t, 0, run.code, run.output)
	ownerInvitations(t, true)
	withoutClaimMailbox(t)

	for name, mailer := range map[string]string{
		"with no sign-in sender":                   "",
		"with one that does not write invitations": "signInMailer",
	} {
		t.Run(name+" the mailbox is still needed", func(t *testing.T) {
			signInSender(t, mailer)
			run := runNodeProgram(ctx)
			require.Equal(t, 1, run.code, run.output)
			require.Contains(t, run.output, "the claim mailbox is not configured")
		})
	}
	signInSender(t, "invitationMailer")
	t.Run("half a mailbox is refused", func(t *testing.T) {
		t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_FROM", "sender@example.test")
		run := runNodeProgram(ctx)
		require.Equal(t, 1, run.code, run.output)
	})
	if t.Failed() {
		return
	}

	addresses := make([]string, 2)
	var node *App
	var log *lockedBuffer
	for i := range addresses {
		addresses[i] = loopbackAddress(t)
		nodeEnv(t, "identity", addresses[i])
		t.Setenv("MEMQL_NODE_ID", "invitations-"+string(rune('a'+i)))
		if a, logs := startNodeLogging(t, ctx, "sign-in", buildSignInNode); i == 0 {
			node, log = a, logs
		}
	}
	owner := passkeySignIn(t, ctx, addresses[0], passkey, handle, "owner")
	invite := func() map[string]any {
		return map[string]any{"action": "invite", "scope": "organization", "email": "next@example.test"}
	}

	// A letter the sender refuses: the owner is told, nothing stays open, and
	// the audit log and the node's log have it. What a provider answers stays
	// with its adapter.
	refusesInvitations.Store(true)
	_, status, body := answerOwnership(t, addresses[0], owner.AccessToken, passkey, handle, invite())
	refusesInvitations.Store(false)
	require.Equal(t, http.StatusServiceUnavailable, status, string(body))
	require.Contains(t, string(body), `"errorCode":"invitation_not_sent"`)
	require.NotEmpty(t, log.linesWith("invitation_not_sent"))
	require.Empty(t, log.linesWith("the mail service refused the letter"))
	require.Empty(t, log.linesWith("#handoff="))
	var failure, person, to, reason string
	require.Eventually(t, func() bool {
		return node.BunDB().QueryRowContext(ctx, `SELECT payload->>'outcome', payload->>'actorUserId', payload->>'targetEmail', payload->>'failureReason'
			FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = 'ownership_invite'`).Scan(&failure, &person, &to, &reason) == nil
	}, 5*time.Second, 50*time.Millisecond, "the refused letter is in the audit log")
	require.Equal(t, []string{"failure", "v1:identity:user:" + handle, "next@example.test", "delivery_failed"}, []string{failure, person, to, reason})
	status, body = ownershipOnNode(t, addresses[1], owner.AccessToken, map[string]string{"action": "read"})
	require.Equal(t, http.StatusOK, status, string(body))
	require.NotContains(t, string(body), "next@example.test")
	// The next invitation is free a minute later.
	_, err := node.BunDB().ExecContext(ctx, `UPDATE identity_ownership SET state = jsonb_set(state, '{LastSent}', '"2020-01-01T00:00:00Z"')`)
	require.NoError(t, err)

	// The address of somebody who is suspended is still theirs, so nobody new is made for
	// it: neither whom the owner invites, nor who accepts an invitation sent before that.
	server := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(ctx))
	store := &identity.Store{Engine: node.engine, Logger: node.Logger}
	suspends := func(person, address string) {
		t.Helper()
		require.NoError(t, authtest.FromBefore(func() error {
			return store.CreateUserOnFirstLogin(server, person, "Suspended", address, "viewer", false, identity.UserProfileSeed{})
		}))
		_, err := node.engine.Execute(server, rendered("mutation", "updateUser", map[string]any{"userId": person,
			"payload": map[string]any{"active": false, "suspendedAt": time.Now().UTC().Format(time.RFC3339Nano)}}))
		require.NoError(t, err)
	}
	refused := func(code, token string, request map[string]any) {
		t.Helper()
		status, body := ownershipOnNode(t, addresses[1], token, request)
		assert.Equal(t, http.StatusForbidden, status, string(body))
		assert.Contains(t, string(body), `"errorCode":"`+code+`"`)
	}
	suspends("suspended-before", "Suspended@example.test")
	refused("account_suspended", owner.AccessToken, map[string]any{"action": "invite", "scope": "organization", "email": "suspended@example.test"})
	// So it is with the address of somebody active who has it in other letters.
	require.NoError(t, authtest.FromBefore(func() error {
		return store.CreateUserOnFirstLogin(server, "in-other-letters", "Somebody", "Somebody@example.test", "viewer", false, identity.UserProfileSeed{})
	}))
	refused("address_in_use", owner.AccessToken, map[string]any{"action": "invite", "scope": "organization", "email": "somebody@example.test"})

	mailed := func() (invitation magiclink.OwnerInvitation, proof string) {
		t.Helper()
		select {
		case invitation = <-mailedInvitations:
		case <-time.After(5 * time.Second):
			t.Fatal("the invitation did not reach the sign-in sender")
		}
		proof, ok := strings.CutPrefix(invitation.Link, nodesShellOrigin+"/identity/setup#handoff=")
		require.True(t, ok, "the invitation opens the shell")
		invitation.Link = ""
		return invitation, proof
	}

	// Somebody whom the link of an invitation let in shows first that the address is theirs.
	// The owner is told so before their passkey is asked for, and the person before theirs.
	setsOfTheLinked := func(fields string) {
		t.Helper()
		_, err := node.BunDB().ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || ?::jsonb WHERE id = 'v1:identity:user:came-by-a-link'`, fields)
		require.NoError(t, err)
	}
	require.NoError(t, authtest.FromBefore(func() error {
		return store.CreateUserOnFirstLogin(server, "came-by-a-link", "Linked", "linked@example.test", "viewer", false, identity.UserProfileSeed{LetInBy: "an-invitation"})
	}))
	toTheLinked := func(scope string) map[string]any {
		return map[string]any{"action": "invite", "scope": scope, "email": "linked@example.test"}
	}
	for _, scope := range []string{"instance", "organization"} {
		refused("address_not_shown", owner.AccessToken, toTheLinked(scope))
	}
	setsOfTheLinked(`{"letInBy": ""}`)
	confirmOwnership(t, addresses[0], owner.AccessToken, passkey, handle, toTheLinked("instance"))
	_, toThem := mailed()
	setsOfTheLinked(`{"letInBy": "an-invitation"}`) // invited all the same, by a node that does not ask
	for _, action := range []string{"review", "accept"} {
		refused("address_not_shown", "", map[string]any{"action": action, "proof": toThem})
	}
	setsOfTheLinked(`{"addressShownAt": "2020-01-01T00:00:00Z"}`)
	status, body = ownershipOnNode(t, addresses[1], "", map[string]any{"action": "review", "proof": toThem})
	require.Equal(t, http.StatusOK, status, string(body))
	status, body = ownershipOnNode(t, addresses[1], owner.AccessToken, map[string]any{"action": "cancel"})
	require.Equal(t, http.StatusOK, status, string(body))
	_, err = node.BunDB().ExecContext(ctx, `UPDATE identity_ownership SET state = jsonb_set(state, '{LastSent}', '"2020-01-01T00:00:00Z"')`)
	require.NoError(t, err)

	confirmOwnership(t, addresses[0], owner.AccessToken, passkey, handle, invite())
	invitation, proof := mailed()
	var with, theirs string
	require.NoError(t, node.BunDB().QueryRowContext(ctx, `SELECT 'v1:identity:identity:' || (state->'Pending'->>'Passkey') FROM identity_ownership`).Scan(&with))
	require.NoError(t, node.BunDB().QueryRowContext(ctx, `SELECT DISTINCT id FROM "MemoryNodes" WHERE concept = 'v1:identity:identity' AND payload->>'identityType' = 'passkey'`).Scan(&theirs))
	require.Equal(t, theirs, with, "the invitation ends with the passkey that it was sent with")
	require.Equal(t, magiclink.OwnerInvitation{
		From: "signin@example.test", To: "next@example.test", Role: "Organization Owner", Lifetime: 24 * time.Hour,
	}, invitation)

	var passkeys, still int
	const countPasskeys = `SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:identity:identity'`
	require.NoError(t, node.BunDB().QueryRowContext(ctx, countPasskeys).Scan(&passkeys))
	suspends("suspended-since", "next@example.test")
	for _, action := range []string{"review", "accept"} {
		refused("account_suspended", "", map[string]any{"action": action, "proof": proof, "name": "Next Owner"})
	}
	require.NoError(t, node.BunDB().QueryRowContext(ctx, countPasskeys).Scan(&still))
	require.Equal(t, passkeys, still, "a refused acceptance left a passkey")
	_, err = node.engine.Execute(server, rendered("mutation", "deleteUserHard", map[string]any{"userId": "suspended-since"}))
	require.NoError(t, err, "a deleted account leaves its address to whoever comes next")

	next := newNodesPasskey(t)
	nextHandle := confirmOwnership(t, addresses[1], "", next, "", map[string]any{
		"action": "accept", "proof": proof, "name": "Next Owner",
	})
	nextOwner := passkeySignIn(t, ctx, addresses[1], next, nextHandle, "next")
	for token, want := range map[string][2]bool{owner.AccessToken: {true, false}, nextOwner.AccessToken: {false, true}} {
		status, body := ownershipOnNode(t, addresses[0], token, map[string]string{"action": "read"})
		require.Equal(t, http.StatusOK, status, string(body))
		var roles struct{ Instance, Organization bool }
		require.NoError(t, json.Unmarshal(body, &roles))
		require.Equal(t, want, [2]bool{roles.Instance, roles.Organization}, string(body))
	}
}

// The first owner proves an address through the claim mailbox, so an instance
// that still waits for one does not start without it.
func TestAnUnclaimedInstanceNeedsItsClaimMailbox(t *testing.T) {
	hostedInstance(t, "an instance nobody has claimed")
	t.Setenv("MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS", nodesShellOrigin)
	nodeEnv(t, "identity", loopbackAddress(t))
	ownerInvitations(t, true)
	signInSender(t, "invitationMailer")
	withoutClaimMailbox(t)
	run := runNodeProgram(context.Background())
	require.Equal(t, 1, run.code, run.output)
	require.Contains(t, run.output, "MEMQL_IDENTITY_BOOTSTRAP_SMTP_")
}
