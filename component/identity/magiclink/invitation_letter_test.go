package magiclink

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
)

// Whoever is invited gets the link by the sender of the sign-in emails, and an instance
// without one, or whose adapter writes no invitations, sends none.
func TestAnInvitationIsEmailed(t *testing.T) {
	ctx, cfg := context.Background(), mailingInstance()
	const link = "https://identity.example.test/invitation?code=the-secret"
	letter := identity.InvitationLetter{Invitation: "i1", Role: "member",
		ApprovalLink: identity.ApprovalLink{URL: link, For: "kit@example.test", Until: time.Now().Add(72*time.Hour - time.Minute)}}

	t.Run("by an adapter", func(t *testing.T) {
		var got []OwnerInvitation
		var answer error
		send := InvitationLetters(cfg, signInAdapter(t), func(_ context.Context, in OwnerInvitation) error {
			got = append(got, in)
			return answer
		})
		require.NotNil(t, send)
		require.NoError(t, send(ctx, letter))
		want := []OwnerInvitation{{From: "signin@example.test", To: "kit@example.test", Role: "a member", Link: link, Lifetime: 72 * time.Hour}}
		require.Equal(t, want, got)
		for says, roles := range map[string][]string{
			"a member with the role “Post”":                          {"Post"},
			"a member with the roles “Post”, “'Desk'” and “Another”": {"Post", "“Desk”", "Another\n"},
		} {
			got = nil
			with := letter
			with.Roles = roles
			require.NoError(t, send(ctx, with))
			require.Equal(t, says, got[0].Role)
		}
		got = want
		for name, spoil := range map[string]func(*identity.InvitationLetter){
			"no plain address":    func(l *identity.InvitationLetter) { l.For = "Kit <kit@example.test>" },
			"an owner's role":     func(l *identity.InvitationLetter) { l.Role = "owner" },
			"another site's link": func(l *identity.InvitationLetter) { l.URL = "https://identity.example.test.evil.test/invitation" },
			"one that is over":    func(l *identity.InvitationLetter) { l.Until = time.Now() },
		} {
			bad := letter
			spoil(&bad)
			require.Error(t, send(ctx, bad), name)
		}
		require.Equal(t, want, got, "a refused letter reached the adapter")
		answer = errors.New("the provider said " + link)
		err := send(ctx, letter)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "the-secret")
	})
	t.Run("from the sign-in mailbox", func(t *testing.T) {
		sender, took := signInMailboxHere(t)
		send := InvitationLetters(cfg, sender, nil)
		require.NotNil(t, send)
		require.NoError(t, send(ctx, letter))
		mail := takeMail(t, took)
		require.Equal(t, []string{"<signin@example.test>", "<kit@example.test>"}, []string{mail.from, mail.to})
		require.Contains(t, mail.message, "Subject: You are invited to become a member\n")
		require.Contains(t, mail.message, "within 72 hours")
		require.Contains(t, mail.message, link)
		with := letter
		with.Roles = []string{"Post", "Desk"}
		require.NoError(t, send(ctx, with))
		mail = takeMail(t, took)
		require.Contains(t, mail.message, "Subject: You are invited to become a member\n")
		require.Contains(t, mail.message, "become a member with the roles")
		require.Contains(t, mail.message, "Post")
		require.Contains(t, mail.message, "Desk")
	})
	require.Nil(t, InvitationLetters(cfg, nil, nil))
	require.Nil(t, InvitationLetters(cfg, signInAdapter(t), nil))
}
