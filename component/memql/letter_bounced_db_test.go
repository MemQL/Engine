package memql

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth/authtest"
)

// cameBack has the program say that a letter came back, the nth of those that went out.
func cameBack(t *testing.T, e *MemQLEngine, nth int, now time.Time) {
	t.Helper()
	var letter string
	require.NoError(t, e.database().QueryRow(`SELECT id FROM identity_letter WHERE settled = 'sent' ORDER BY settled_at OFFSET ? LIMIT 1`, nth).Scan(&letter))
	for _, first := range []bool{true, false} { // whoever says so again changes nothing
		counts, err := e.IdentityLetterBounced(context.Background(), letter, now)
		require.NoError(t, err)
		require.Equal(t, first, counts)
	}
}

// A LETTER THAT CAME BACK DOESN'T COUNT, also when that is heard long after it was sent: the days
// that it had counted for are taken back.
func TestALetterThatCameBackDoesNotCount(t *testing.T) {
	ctx := context.Background()
	t.Run("one of the first, heard on the last day", func(t *testing.T) {
		e, other, now := askedForIt(t)
		day := func(n int) time.Time { return now.Add(time.Duration(n) * 24 * time.Hour) }
		weekly(t, e, now, 0, 7, 14, 21, 28, 30)
		require.True(t, waysBackOf(t, e, "manager", day(30))[0].Ready)
		cameBack(t, other, 2, day(30))
		way := waysBackOf(t, e, "manager", day(31))[0]
		require.Equal(t, []any{24, false, ""}, []any{way.Days, way.Ready, way.ReadyUntil})
		require.ErrorIs(t, e.TakeOver(ctx, asksFor(day(31))), ErrWayBackTooEarly)
		weekly(t, e, now, 37)
		require.ErrorIs(t, e.TakeOver(ctx, asksFor(day(37).Add(-time.Second))), ErrWayBackTooEarly)
		require.NoError(t, e.TakeOver(ctx, asksFor(day(37))))
	})
	t.Run("the last one", func(t *testing.T) {
		e, _, now := askedForIt(t)
		day := func(n int) time.Time { return now.Add(time.Duration(n) * 24 * time.Hour) }
		weekly(t, e, now, 0, 7)
		cameBack(t, e, 1, day(7).Add(time.Hour))
		way := waysBackOf(t, e, "manager", day(8).Add(-time.Second))[0]
		require.Equal(t, []any{7, true, day(0).Format(time.RFC3339)}, []any{way.Days, way.LetterOwed, way.LetterAt})
		require.Empty(t, lettersOf(t, e, day(8).Add(-time.Second)), "not one after the other")
		weekly(t, e, now, 8)
		require.Equal(t, 9, waysBackOf(t, e, "manager", day(10))[0].Days)
	})
	t.Run("the only one", func(t *testing.T) {
		e, _, now := askedForIt(t)
		weekly(t, e, now, 0)
		cameBack(t, e, 0, now.Add(time.Hour))
		way := waysBackOf(t, e, "manager", now.Add(2*time.Hour))[0]
		require.Equal(t, []any{0, true, ""}, []any{way.Days, way.LetterOwed, way.LetterAt})
		weekly(t, e, now, 1)
	})
	t.Run("before anybody stored that it went", func(t *testing.T) {
		e, _, now := askedForIt(t)
		letters := lettersOf(t, e, now)
		require.Len(t, letters, 1)
		counts, err := e.IdentityLetterBounced(ctx, letters[0].ID, now)
		require.NoError(t, err)
		require.True(t, counts)
		require.NoError(t, e.SettleIdentityLetter(ctx, letters[0], now))
		require.Empty(t, waysBackOf(t, e, "manager", now.Add(time.Hour))[0].LetterAt)
		weekly(t, e, now, 1)
	})
	t.Run("one that nobody knows", func(t *testing.T) {
		e, _, now := askedForIt(t)
		counts, err := e.IdentityLetterBounced(ctx, "nothing", now)
		require.NoError(t, err)
		require.False(t, counts)
	})
}

// The day before a link starts again with the next letter. When the link was out already, or its
// own letter came back, the way is over and the link gives nothing.
func TestALetterOfALinkThatCameBack(t *testing.T) {
	for name, tc := range map[string]struct {
		link bool // it went out
		nth  int
	}{"before the link": {}, "after the link": {true, 0}, "the one with the link": {true, 1}} {
		t.Run(name, func(t *testing.T) {
			e, _ := managedInstance(t)
			ctx, now := context.Background(), aMoment()
			_, err := e.StartWayBack(ctx, helps("manager", now))
			require.NoError(t, err)
			goesOut(t, e, LetterWayBack, now)
			if tc.link {
				goesOut(t, e, LetterWayBackLink, now.Add(24*time.Hour))
				cameBack(t, e, tc.nth, now.Add(25*time.Hour))
				require.Empty(t, waysBackOf(t, e, "manager", now.Add(26*time.Hour)))
				require.Equal(t, "letter-came-back", endedAs(t, e))
				_, err := e.SpendWayBackLink(ctx, "the-link", WayBackAct{Now: now.Add(26 * time.Hour)})
				require.ErrorIs(t, err, ErrWayBackOver)
				return
			}
			cameBack(t, e, 0, now.Add(time.Hour))
			way := waysBackOf(t, e, "manager", now.Add(2*time.Hour))[0]
			require.Equal(t, []any{"", "", true}, []any{way.LetterAt, way.LinkAt, way.LetterOwed})
			require.Empty(t, lettersOf(t, e, now.Add(24*time.Hour-time.Second)))
			goesOut(t, e, LetterWayBack, now.Add(24*time.Hour))
			require.Empty(t, lettersOf(t, e, now.Add(48*time.Hour-time.Second)))
			goesOut(t, e, LetterWayBackLink, now.Add(48*time.Hour))
		})
	}
}

// EACH TRY OF A LETTER WITH A LINK GOES UNDER AN ID OF ITS OWN. A mail service that has an id
// already sends nothing again under it. So when it took the first try and its answer was lost, the
// next one still arrives, and the link in the last letter works. Any other letter keeps its id. A
// try that came back counts while there is none after it, and so does the letter's own id.
func TestTheLinkOfTheLastLetterWorksWhenAnAnswerWasLost(t *testing.T) {
	for name, back := range map[string]func(letter, first, last string) (id string, counts bool){
		"nothing came back":             nil,
		"the first try came back":       func(_, first, _ string) (string, bool) { return first, false },
		"the last try came back":        func(_, _, last string) (string, bool) { return last, true },
		"a letter came back by its own": func(letter, _, _ string) (string, bool) { return letter, true },
	} {
		t.Run(name, func(t *testing.T) {
			e, other := managedInstance(t)
			ctx, now := context.Background(), aMoment()
			took := map[string]string{} // what the mail service has, by the id
			inbox, ids := "", []string{}
			tries := func(node *MemQLEngine, link string, at time.Time) IdentityLetter {
				t.Helper()
				letters := lettersOf(t, node, at)
				require.Len(t, letters, 1)
				if link != "" {
					_, err := node.WayBackLinkFor(ctx, letters[0], NewLink{ID: link, Hash: "hash-" + link}, at)
					require.NoError(t, err)
				}
				id := IdentityLetterID(ContextWithIdentityLetter(ctx, letters[0]))
				require.NoError(t, uuid.Validate(id), "a mail service may ask for one")
				ids = append(ids, id)
				if _, has := took[id]; !has {
					took[id], inbox = link, link
				}
				return letters[0]
			}
			_, err := e.StartWayBack(ctx, helps("manager", now))
			require.NoError(t, err)
			tries(e, "", now)
			now = now.Add(time.Hour)
			require.NoError(t, e.SettleIdentityLetter(ctx, tries(other, "", now), now))
			require.Equal(t, ids[0], ids[1], "the letter without a link goes once")

			now = now.Add(24 * time.Hour)
			slow := tries(e, "first", now) // and nobody hears that it went
			now = now.Add(time.Hour)
			letter := tries(other, "last", now)
			require.NoError(t, e.SettleIdentityLetter(ctx, slow, now))
			require.Zero(t, settledAs(t, e, "sent")-1, "a try with another one after it settles nothing")
			require.NoError(t, other.SettleIdentityLetter(ctx, letter, now))
			require.Equal(t, "last", inbox)
			use := WayBackAct{Now: now.Add(time.Hour)}
			if back != nil {
				id, counts := back(letter.ID, ids[2], ids[3])
				told, err := e.IdentityLetterBounced(ctx, id, use.Now)
				require.NoError(t, err)
				require.Equal(t, counts, told)
				if counts {
					_, err = e.SpendWayBackLink(ctx, inbox, use)
					require.ErrorIs(t, err, ErrWayBackOver)
					return
				}
			}
			ours, err := e.SpendWayBackLink(ctx, inbox, use)
			require.NoError(t, err)
			require.True(t, ours)
		})
	}
}

// The day of a recovery key that began with a letter begins anew with the next one. Where the day
// did not begin with it nothing changes.
func TestALetterAboutARecoveryKeyThatCameBack(t *testing.T) {
	authtest.BothWays(t, func(t *testing.T) {
		e, _ := claimedInstance(t)
		ctx := context.Background()
		seedPasskey(t, e, "operator", "lost")
		seedRecoveryKey(t, e, "operator", "the-key", nil)
		use := recoveryAt(theMoment())
		use.Letters = true
		asked, err := e.AskToUseRecoveryKey(ctx, use)
		require.NoError(t, err)
		letters := lettersOf(t, e, use.Now)
		require.Len(t, letters, 1)
		require.NoError(t, e.SettleIdentityLetter(ctx, letters[0], use.Now))
		opens := ofKey(t, e, "the-key", "opensAt")
		require.NotEmpty(t, opens)
		cameBack(t, e, 0, use.Now.Add(time.Hour))
		if !asked.LetterOwed { // roles decide
			require.Equal(t, opens, ofKey(t, e, "the-key", "opensAt"))
			require.Empty(t, lettersOf(t, e, use.Now.Add(48*time.Hour)))
			return
		}
		use.Now = use.Now.Add(24 * time.Hour)
		require.ErrorIs(t, e.UseRecoveryKey(ctx, use, aNewPasskey("new")), ErrRecoveryWaits)
		letters = lettersOf(t, e, use.Now)
		require.Len(t, letters, 1)
		require.NoError(t, e.SettleIdentityLetter(ctx, letters[0], use.Now))
		use.Now = use.Now.Add(24 * time.Hour)
		require.NoError(t, e.UseRecoveryKey(ctx, use, aNewPasskey("new")))
	})
}

// WHAT IS READY WAITS FOR TWO WEEKS. The Owner is written to at the moment that it is, and each
// week while it waits. Then it is over, and whoever asks again begins at nothing.
func TestAnInstanceThatNobodyTakesStaysWithItsOwner(t *testing.T) {
	e, _, now := askedForIt(t)
	ctx := context.Background()
	day := func(n int) time.Time { return now.Add(time.Duration(n) * 24 * time.Hour) }
	weekly(t, e, now, 0, 7, 14, 21, 28)
	letters := lettersOf(t, e, day(30))
	require.Len(t, letters, 1, "one more at that moment")
	require.Equal(t, []any{0, day(44)}, []any{letters[0].DaysLeft, letters[0].OpensAt})
	require.NoError(t, e.SettleIdentityLetter(ctx, letters[0], day(30)))
	require.Equal(t, day(44).Format(time.RFC3339), waysBackOf(t, e, "operator", day(31))[0].ReadyUntil)
	weekly(t, e, now, 37)
	require.True(t, waysBackOf(t, e, "manager", day(44).Add(-time.Second))[0].Ready)
	require.ErrorIs(t, e.TakeOver(ctx, asksFor(day(44))), ErrWayBackTooEarly)
	require.Equal(t, "not-taken", endedAs(t, e))
	require.Empty(t, lettersOf(t, e, day(60)))
	started, err := e.StartWayBack(ctx, asksFor(day(60)))
	require.NoError(t, err)
	require.Equal(t, []any{0, ""}, []any{started.Days, started.LetterAt})
}

// THE FORMER OWNER HEARS OF IT, at the address that they had then: who owns the instance now can
// change it, and the way back is over.
func TestTheFormerOwnerHearsThatTheInstanceIsNotTheirs(t *testing.T) {
	e, _, now := askedForIt(t)
	ctx := context.Background()
	weekly(t, e, now, 0, 7, 14, 21, 28)
	now = now.Add(30 * 24 * time.Hour)
	require.NoError(t, e.TakeOver(ctx, asksFor(now)))
	seedAuthorityFixture(t, e, conceptIdentityUser, "operator", map[string]any{
		"displayName": "operator", "primaryEmail": "elsewhere@example.test", "role": "viewer", "place": "member", "active": false})
	letters := lettersOf(t, e, now)
	require.Len(t, letters, 1)
	require.Equal(t, []string{LetterTakenOver, "operator@example.test"}, []string{letters[0].Kind, letters[0].To})
	require.NoError(t, e.SettleIdentityLetter(ctx, letters[0], now))
	require.Empty(t, lettersOf(t, e, now.Add(60*24*time.Hour)))
	var kept int
	require.NoError(t, e.database().QueryRow(`SELECT count(*) FROM identity_letter WHERE address <> ''`).Scan(&kept))
	require.Zero(t, kept, "the address is there for the letter alone")
}

// Nobody takes that letter for two weeks. Then it is over, and the address goes with it.
func TestTheLetterToTheFormerOwnerIsOverAfterTwoWeeks(t *testing.T) {
	e, _, now := askedForIt(t)
	weekly(t, e, now, 0, 7, 14, 21, 28)
	now = now.Add(30 * 24 * time.Hour)
	require.NoError(t, e.TakeOver(context.Background(), asksFor(now)))
	require.Len(t, lettersOf(t, e, now.Add(14*24*time.Hour-time.Second)), 1)
	require.Empty(t, lettersOf(t, e, now.Add(14*24*time.Hour)))
	var how, address string
	require.NoError(t, e.database().QueryRow(`SELECT settled, address FROM identity_letter WHERE kind = 'taken-over'`).Scan(&how, &address))
	require.Equal(t, []string{"over", ""}, []string{how, address})
}

// A letter that goes out when the key opens already says that, and no time that is over.
func TestALateLetterAboutARecoveryKey(t *testing.T) {
	authtest.RolesDecide(t)
	e, _ := claimedInstance(t)
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	use := recoveryAt(theMoment())
	_, err := e.AskToUseRecoveryKey(context.Background(), use)
	require.NoError(t, err)
	for _, later := range []time.Duration{0, 24 * time.Hour} {
		letters := lettersOf(t, e, use.Now.Add(later))
		require.Len(t, letters, 1)
		require.Equal(t, later > 0, letters[0].Opened)
	}
}
