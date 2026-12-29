package memql

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// lettersOf is what a node takes at a time, by kind and reader.
func lettersOf(t *testing.T, e *MemQLEngine, now time.Time) []IdentityLetter {
	t.Helper()
	letters, err := e.ClaimIdentityLetters(context.Background(), now, 20)
	require.NoError(t, err)
	return letters
}

// settledAs counts the letters that were settled one way, "" for those that are owed.
func settledAs(t *testing.T, e *MemQLEngine, how string) (n int) {
	t.Helper()
	require.NoError(t, e.database().QueryRow(`SELECT count(*) FROM identity_letter WHERE coalesce(settled, '') = ?`, how).Scan(&n))
	return n
}

// A DAY OF WAITING STARTS WITH ITS LETTER. As long as the sender has not accepted the letter to
// the person, the key opens nothing, however long ago somebody came with it. The letter stays
// owed, another node sends it, and the day is counted from then, once.
func TestADayOfWaitingStartsWithItsLetter(t *testing.T) {
	e, other := claimedInstance(t)
	placesDecide(t, e)
	ctx := context.Background()
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	began := theMoment()
	at := func(later time.Duration) RecoveryKeyUse {
		use := recoveryAt(began.Add(later))
		use.Letters = true
		return use
	}
	owed := RecoveryKeyAsked{LetterOwed: true, Owns: "instance", Tell: []ToldOfRecovery{{Address: "operator@example.test", Own: true}}}
	asked, err := e.AskToUseRecoveryKey(ctx, at(0))
	require.NoError(t, err)
	require.Equal(t, owed, asked)
	require.Equal(t, map[string]any{"opensAt": "", "letterOwed": true, "own": true, "owns": "instance"}, newsOf(t, e, "operator"))

	first := lettersOf(t, e, began)
	require.Len(t, first, 1)
	require.Equal(t, "operator@example.test", first[0].To)
	require.Equal(t, []any{LetterRecoveryKey, true, "instance", time.Time{}}, []any{first[0].Kind, first[0].Own, first[0].Owns, first[0].OpensAt})
	require.Empty(t, lettersOf(t, other, began.Add(30*time.Second)), "one node sends it")
	// It did not go, and neither do the next ones.
	for _, later := range []time.Duration{2 * time.Minute, 30 * time.Hour} {
		require.Len(t, lettersOf(t, other, began.Add(later)), 1)
		again, err := other.AskToUseRecoveryKey(ctx, at(later))
		require.NoError(t, err)
		require.Equal(t, RecoveryKeyAsked{LetterOwed: true}, again)
		require.ErrorIs(t, e.UseRecoveryKey(ctx, at(later), aNewPasskey("new")), ErrRecoveryWaits)
	}

	out := began.Add(31 * time.Hour)
	letter := lettersOf(t, other, out)
	require.Len(t, letter, 1)
	require.NoError(t, other.SettleIdentityLetter(ctx, letter[0], out))
	require.NoError(t, e.SettleIdentityLetter(ctx, first[0], out.Add(time.Hour)), "it went twice, and counts once")
	opens := out.Add(24 * time.Hour)
	require.Equal(t, storedTime(opens), ofKey(t, e, "the-key", "opensAt"))
	require.Empty(t, ofKey(t, e, "the-key", "letterOwedAt"))
	require.Empty(t, lettersOf(t, e, opens))
	require.ErrorIs(t, e.UseRecoveryKey(ctx, at(55*time.Hour-time.Second), aNewPasskey("new")), ErrRecoveryWaits)
	require.NoError(t, e.UseRecoveryKey(ctx, at(55*time.Hour), aNewPasskey("new")))
	require.Len(t, entriesOf(t, e, "recovery_key_day_began"), 1)
}

// A sign-in calls a request off while its letter is owed, and the letter is over: it goes to
// nobody, and one that is on its way begins no day.
func TestALetterThatNothingWaitsForIsOver(t *testing.T) {
	e, _ := claimedInstance(t)
	placesDecide(t, e)
	ctx := context.Background()
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	use := recoveryAt(theMoment())
	use.Letters = true
	_, err := e.AskToUseRecoveryKey(ctx, use)
	require.NoError(t, err)
	onItsWay := lettersOf(t, e, use.Now)
	require.Len(t, onItsWay, 1)
	require.NoError(t, e.CallOffRecovery(ctx, RecoverySignIn{Person: "operator", How: "directory", Now: use.Now.Add(time.Minute)}))
	require.Nil(t, newsOf(t, e, "operator"))
	require.Empty(t, lettersOf(t, e, use.Now.Add(time.Hour)))
	require.Equal(t, 1, settledAs(t, e, "over"))
	require.NoError(t, e.SettleIdentityLetter(ctx, onItsWay[0], use.Now.Add(time.Hour)))
	require.Empty(t, ofKey(t, e, "the-key", "opensAt"))

	// Whoever asks again gets a letter and a day of their own, and the old letter begins neither.
	use.Now = use.Now.Add(2 * time.Hour)
	again, err := e.AskToUseRecoveryKey(ctx, use)
	require.NoError(t, err)
	require.True(t, again.LetterOwed)
	require.NoError(t, e.SettleIdentityLetter(ctx, onItsWay[0], use.Now))
	require.Empty(t, ofKey(t, e, "the-key", "opensAt"))
	require.Len(t, lettersOf(t, e, use.Now), 1)
}

// WHERE NO LETTER CAN GO the day begins with the request, as it does wherever roles decide. The
// letters are owed there all the same, and say when the key opens.
func TestADayThatNoLetterBegins(t *testing.T) {
	for name, tc := range map[string]struct {
		places, letters bool
		address         string
		owed            int
	}{
		"roles decide":          {letters: true, address: "operator@example.test", owed: 1},
		"no email goes out":     {places: true, address: "operator@example.test", owed: 1},
		"nobody has an address": {places: true, letters: true},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := claimedInstance(t)
			t.Cleanup(auth.SetPlacesDecide(tc.places))
			owner := storedVersionOf(t, e, conceptIdentityUser, "operator")
			owner["primaryEmail"] = tc.address
			seedAuthorityFixture(t, e, conceptIdentityUser, "operator", owner)
			seedPasskey(t, e, "operator", "lost")
			seedRecoveryKey(t, e, "operator", "the-key", nil)
			use := recoveryAt(theMoment())
			use.Letters = tc.letters
			asked, err := e.AskToUseRecoveryKey(context.Background(), use)
			require.NoError(t, err)
			opens := use.Now.Add(24 * time.Hour)
			require.Equal(t, opens, asked.OpensAt)
			require.False(t, asked.LetterOwed)
			letters := lettersOf(t, e, use.Now.Add(time.Hour))
			require.Len(t, letters, tc.owed)
			for _, letter := range letters {
				require.Equal(t, opens, letter.OpensAt)
				require.NoError(t, e.SettleIdentityLetter(context.Background(), letter, use.Now.Add(time.Hour)))
			}
			require.Equal(t, storedTime(opens), ofKey(t, e, "the-key", "opensAt"))
			require.Empty(t, entriesOf(t, e, "recovery_key_day_began"))
		})
	}
}

// Once the instance is started without email, whoever comes with the key again begins the day.
func TestADayThatWaitedForALetterBeginsWithoutEmail(t *testing.T) {
	e, _ := claimedInstance(t)
	placesDecide(t, e)
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	use := recoveryAt(theMoment())
	use.Letters = true
	asked, err := e.AskToUseRecoveryKey(context.Background(), use)
	require.NoError(t, err)
	require.True(t, asked.LetterOwed)
	use.Letters, use.Now = false, use.Now.Add(72*time.Hour)
	require.ErrorIs(t, e.UseRecoveryKey(context.Background(), use, aNewPasskey("new")), ErrRecoveryWaits)
	asked, err = e.AskToUseRecoveryKey(context.Background(), use)
	require.NoError(t, err)
	require.Equal(t, use.Now.Add(24*time.Hour), asked.OpensAt)
	require.Empty(t, ofKey(t, e, "the-key", "letterOwedAt"))
}

// NO REQUEST WITHOUT ITS LETTER: where the letter cannot be written, nobody has asked.
func TestARequestIsNotStoredWithoutItsLetter(t *testing.T) {
	e, _ := claimedInstance(t)
	placesDecide(t, e)
	ctx := context.Background()
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	_, err := e.database().ExecContext(ctx, `ALTER TABLE identity_letter RENAME TO identity_letter_away`)
	require.NoError(t, err)
	use := recoveryAt(theMoment())
	use.Letters = true
	_, err = e.AskToUseRecoveryKey(ctx, use)
	require.Error(t, err)
	require.Empty(t, ofKey(t, e, "the-key", "askedAt"))
	require.Empty(t, entriesOf(t, e, "recovery_key_asked"))
}
