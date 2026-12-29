package magiclink

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth/authtest"
)

// Whoever has to hear of a recovery key reads when it opens, and what stops it before that. The
// letter goes the way of every letter to an owner, and an instance that has none of them sends
// none.
func TestALetterAboutARecoveryKey(t *testing.T) {
	authtest.RolesDecide(t)
	ctx := context.Background()
	cfg := mailingInstance()
	opens := time.Date(2026, 5, 6, 9, 8, 7, 0, time.FixedZone("", 2*60*60))
	own := RecoveryLetter{To: "owner@example.test", Own: true, Owns: "instance", OpensAt: opens}

	t.Run("by an adapter", func(t *testing.T) {
		mailSettings(t, "BOOTSTRAP", nil)
		type letter struct{ from, to, subject, text string }
		var got []letter
		var answer error
		send, err := RecoveryLetters(cfg, signInAdapter(t), func(_ context.Context, from, to, subject, text string) error {
			got = append(got, letter{from, to, subject, text})
			return answer
		})
		require.NoError(t, err)
		require.NoError(t, send(ctx, own))
		require.NoError(t, send(ctx, RecoveryLetter{To: "other@example.test", Owns: "organization", OpensAt: opens}))
		require.NoError(t, send(ctx, RecoveryLetter{To: "other@example.test", OpensAt: opens}))
		require.Equal(t, []letter{
			{"signin@example.test", "owner@example.test", "Somebody used your recovery key",
				`Somebody came to https://identity.example.test/recover with your recovery key. As far as this instance knows, you can still sign in without it. So the key opens nothing before 6 May 2026, 07:08 UTC.

If it was you, come back with the same key after that. It adds a new passkey for you, and ends everything that you are signed in with.

If it was not you, sign in before that time, at https://identity.example.test/passkeys or where you always do. That calls it off. Then make a new recovery key, which ends this one.
`},
			{"signin@example.test", "other@example.test", "Somebody used the recovery key of the Organization Owner",
				`Somebody came to https://identity.example.test/recover with the recovery key of the Organization Owner. As far as this instance knows, that person can still sign in without it. So the key opens nothing before 6 May 2026, 07:08 UTC. After that it signs in whoever has it as that person.

Ask them now whether it was them. If it was not, they sign in before that time, which calls it off.
`},
			{"signin@example.test", "other@example.test", "Somebody used the recovery key of somebody who signs in there",
				`Somebody came to https://identity.example.test/recover with the recovery key of somebody who signs in there. As far as this instance knows, that person can still sign in without it. So the key opens nothing before 6 May 2026, 07:08 UTC. After that it signs in whoever has it as that person.

The audit log says who it is. Ask them now whether it was them. If it was not, they sign in before that time, which calls it off.
`},
		}, got)
		got = nil
		require.NoError(t, send(ctx, RecoveryLetter{To: "owner@example.test", About: "way-back"}))
		require.NoError(t, send(ctx, RecoveryLetter{To: "owner@example.test", About: "way-back-link", Link: "https://os.example.test/identity/enroll#code=c", OpensAt: opens}))
		for _, left := range []int{12, 1, 0} {
			require.NoError(t, send(ctx, RecoveryLetter{To: "owner@example.test", About: "take-over", DaysLeft: left, OpensAt: opens}))
		}
		for i, says := range []string{"in 12 days.", "in one day.", "now, whenever they confirm it, until 6 May 2026, 07:08 UTC."} {
			require.Equal(t, "The Manager asked to become the Owner", got[2+i].subject)
			require.Contains(t, got[2+i].text, says)
			require.Contains(t, got[2+i].text, "sign in once, even if MemQL is open in a window")
			key, manager := strings.Index(got[2+i].text, "use your recovery key at https://identity.example.test/recover"), strings.Index(got[2+i].text, "ask the Manager")
			require.True(t, 0 < key && key < manager, "the recovery key comes first")
		}
		require.NoError(t, send(ctx, RecoveryLetter{To: "owner@example.test", About: "taken-over"}))
		require.Equal(t, "Somebody else owns the instance now", got[5].subject)
		require.Contains(t, got[5].text, "You are its Manager from now on, without the permissions for money")
		for i, late := range []RecoveryLetter{{Own: true}, {Owns: "instance"}} {
			late.To, late.OpensAt, late.Opened = "owner@example.test", opens, true
			require.NoError(t, send(ctx, late))
			require.Contains(t, got[6+i].text, "Since 6 May 2026, 07:08 UTC it ")
			require.NotContains(t, got[6+i].text, "before")
		}
		require.NoError(t, send(ctx, RecoveryLetter{To: "owner@example.test", About: "manager-named", Name: "Ada"}))
		require.Equal(t, "Your invitation was accepted", got[len(got)-1].subject)
		require.Contains(t, got[len(got)-1].text, "Ada accepted your invitation and is the Manager of https://identity.example.test now.")
		got = got[:2]
		require.Equal(t, []letter{
			{"signin@example.test", "owner@example.test", "You are being helped back in",
				`The Manager of https://identity.example.test says that you cannot sign in there. A day after this letter another one comes to this address, with a link that adds a passkey for you. Nobody else gets that link.

If you can sign in, do so before that, at https://identity.example.test/passkeys or where you always do. That stops it.
`},
			{"signin@example.test", "owner@example.test", "Your link for a new passkey",
				`This link adds a passkey for you at https://identity.example.test. It works once, and until 6 May 2026, 07:08 UTC. Never forward it.

https://os.example.test/identity/enroll#code=c

If you can sign in without it, do so at https://identity.example.test/passkeys or where you always do. That ends the link.
`},
		}, got)
		got = got[:0]
		require.NoError(t, send(ctx, RecoveryLetter{To: "next@example.test", About: "manager", Link: "https://os.example.test/identity/setup#manager=k", OpensAt: opens}))
		require.Equal(t, []letter{{"signin@example.test", "next@example.test", "You are invited to be the Manager",
			`The Owner of https://identity.example.test invites you to be its Manager. The Manager looks after the people and the apps, and can help the Owner back in if they can't sign in.

Look at it here, and accept with a passkey, until 6 May 2026, 07:08 UTC. It works once. Never forward this link.

https://os.example.test/identity/setup#manager=k

If you did not expect this, do nothing.
`}}, got)
		got = got[:0]
		require.Error(t, send(ctx, RecoveryLetter{To: "Owner <owner@example.test>", OpensAt: opens}))
		require.Empty(t, got)
		answer = errors.New("no such mailbox: owner@example.test")
		err = send(ctx, own)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "@", "what a provider answers stays with its adapter")
	})
	t.Run("from the sign-in mailbox", func(t *testing.T) {
		mailSettings(t, "BOOTSTRAP", nil)
		sender, took := signInMailboxHere(t)
		send, err := RecoveryLetters(cfg, sender, nil)
		require.NoError(t, err)
		require.NoError(t, send(ctx, own))
		mail := takeMail(t, took)
		require.Equal(t, []string{"<signin@example.test>", "<owner@example.test>"}, []string{mail.from, mail.to})
		require.Contains(t, mail.message, "Subject: Somebody used your recovery key\n")
		require.Contains(t, mail.message, "nothing before 6 May 2026, 07:08 UTC.")
	})
	for name, signIn := range map[string]func(*testing.T) Sender{
		"with an adapter that takes none": signInAdapter,
		"with no sign-in sender":          func(*testing.T) Sender { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			took := claimMailboxHere(t)
			send, err := RecoveryLetters(cfg, signIn(t), nil)
			require.NoError(t, err)
			require.NoError(t, send(ctx, own))
			mail := takeMail(t, took)
			require.Equal(t, []string{"<claims@example.test>", "<owner@example.test>"}, []string{mail.from, mail.to})
			require.Contains(t, mail.message, "Subject: Somebody used your recovery key\n")

			mailSettings(t, "BOOTSTRAP", nil)
			send, err = RecoveryLetters(cfg, signIn(t), nil)
			require.NoError(t, err)
			require.Nil(t, send)
			t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_FROM", "claims@example.test")
			_, err = RecoveryLetters(cfg, signIn(t), nil)
			require.Error(t, err, "half a mailbox is a mistake")
		})
	}
}
