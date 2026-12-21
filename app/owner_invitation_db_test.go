package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/memql"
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

// mailedInvitations are the invitations handed to invitationMailer.
var mailedInvitations = make(chan magiclink.OwnerInvitation, 1)

func (invitationMailer) OwnerInvitationDelivery(*Wiring) (magiclink.OwnerInvitationDelivery, error) {
	return func(_ context.Context, in magiclink.OwnerInvitation) error {
		mailedInvitations <- in
		return nil
	}, nil
}

func init() {
	for _, mailer := range []memql.IntegrationProvider{signInMailer("signInMailer"), invitationMailer{"invitationMailer"}} {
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
	require.Equal(t, http.StatusOK, status, string(body))
	return handle
}

// AN INSTANCE THAT HAS ITS OWNER NEEDS NO CLAIM MAILBOX WHEN THE SENDER OF ITS
// SIGN-IN EMAILS WRITES OWNER INVITATIONS TOO.
//
// The organization is handed over through that sender, from the owner's
// request on one sign-in node to a new person's acceptance on another.
func TestAClaimedInstanceInvitesItsOwnersThroughTheSignInSender(t *testing.T) {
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
	for i := range addresses {
		addresses[i] = loopbackAddress(t)
		nodeEnv(t, "identity", addresses[i])
		t.Setenv("MEMQL_NODE_ID", "invitations-"+string(rune('a'+i)))
		startNode(t, ctx, "sign-in", buildSignInNode)
	}
	owner := passkeySignIn(t, ctx, addresses[0], passkey, handle, "owner")
	confirmOwnership(t, addresses[0], owner.AccessToken, passkey, handle, map[string]any{
		"action": "invite", "scope": "organization", "email": "next@example.test",
	})
	var invitation magiclink.OwnerInvitation
	select {
	case invitation = <-mailedInvitations:
	case <-time.After(5 * time.Second):
		t.Fatal("the invitation did not reach the sign-in sender")
	}
	proof, ok := strings.CutPrefix(invitation.Link, nodesShellOrigin+"/identity/setup#handoff=")
	require.True(t, ok, "the invitation opens the shell")
	invitation.Link = ""
	require.Equal(t, magiclink.OwnerInvitation{
		From: "signin@example.test", To: "next@example.test", Role: "Organization Owner", Lifetime: 24 * time.Hour,
	}, invitation)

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
