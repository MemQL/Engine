package memql

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// managedInstance is an instance where places decide, with the Owner "operator" whose passkey is
// lost, the Manager "manager" and the member "staff".
func managedInstance(t *testing.T) (e, other *MemQLEngine) {
	t.Helper()
	e, other = claimedInstance(t)
	placesDecide(t, e)
	seedPasskey(t, e, "operator", "lost")
	seedPlace(t, e, "staff", "member", true)
	seedPlace(t, e, "manager", "manager", true)
	return e, other
}

// seedPlace writes somebody of the team as they are from now on.
func seedPlace(t *testing.T, e *MemQLEngine, person, place string, active bool) {
	t.Helper()
	seedAuthorityFixture(t, e, conceptIdentityUser, person, map[string]any{
		"displayName": person, "primaryEmail": person + "@example.test", "role": "viewer", "place": place, "active": active})
}

// aMoment is after everything that a test has written by now.
func aMoment() time.Time { return time.Now().UTC().Add(time.Second).Truncate(time.Second) }

func helps(person string, now time.Time) WayBackAct {
	return WayBackAct{Actor: person, Kind: WayBackLink, Letters: true, Now: now, SourceIP: "192.0.2.7", UserAgent: "a browser"}
}

// goesOut sends the one letter that is due by then, which has to be of that kind and to the Owner.
func goesOut(t *testing.T, e *MemQLEngine, kind string, now time.Time) {
	t.Helper()
	letters := lettersOf(t, e, now)
	require.Len(t, letters, 1)
	require.Equal(t, []string{kind, "operator@example.test"}, []string{letters[0].Kind, letters[0].To})
	if kind == LetterWayBackLink {
		_, err := e.WayBackLinkFor(context.Background(), letters[0], NewLink{ID: "the-link", Hash: "its-hash"}, now)
		require.NoError(t, err)
	}
	require.NoError(t, e.SettleIdentityLetter(context.Background(), letters[0], now))
}

func waysBackOf(t *testing.T, e *MemQLEngine, reader string, now time.Time) []WayBack {
	t.Helper()
	ways, err := e.WaysBack(context.Background(), reader, now)
	require.NoError(t, err)
	return ways
}

func endedAs(t *testing.T, e *MemQLEngine) (how string) {
	t.Helper()
	require.NoError(t, e.database().QueryRow(`SELECT ended FROM identity_way_back ORDER BY asked_at DESC LIMIT 1`).Scan(&how))
	return how
}

// A MANAGER HELPS AN OWNER BACK IN. The Owner is written to, and a day after that letter went
// out a link goes to the Owner's address. The Manager sees when, and never the link. It adds one
// passkey, once.
func TestAManagerHelpsAnOwnerBackIn(t *testing.T) {
	e, other := managedInstance(t)
	ctx := context.Background()
	began := aMoment()
	for _, person := range []string{"operator", "staff", "recipient", "nobody", ""} {
		_, err := e.StartWayBack(ctx, helps(person, began))
		require.ErrorIs(t, err, ErrWayBackNotYours, person)
	}
	silent := helps("manager", began)
	silent.Letters = false
	_, err := e.StartWayBack(ctx, silent)
	require.ErrorIs(t, err, ErrWayBackNoLetters)

	started, err := e.StartWayBack(ctx, helps("manager", began))
	require.NoError(t, err)
	at := func(later time.Duration) string { return began.Add(later).Format(time.RFC3339) }
	require.Equal(t, WayBack{Kind: "link", AskedAt: at(0), LetterOwed: true}, started)
	again, err := other.StartWayBack(ctx, helps("manager", began.Add(time.Hour)))
	require.NoError(t, err)
	require.Equal(t, started, again, "whoever asks again reads how it stands")

	// No letter goes out for two days, and no day begins.
	require.Len(t, lettersOf(t, e, began.Add(48*time.Hour)), 1)
	require.Equal(t, []WayBack{started}, waysBackOf(t, e, "manager", began.Add(48*time.Hour)))
	goesOut(t, other, LetterWayBack, began.Add(50*time.Hour))
	require.Empty(t, lettersOf(t, e, began.Add(74*time.Hour-time.Second)))
	waits := []WayBack{{Kind: "link", AskedAt: at(0), LetterAt: at(50 * time.Hour), LinkAt: at(74 * time.Hour)}}
	for _, reader := range []string{"operator", "manager"} {
		require.Equal(t, waits, waysBackOf(t, e, reader, began.Add(60*time.Hour)))
	}
	require.Empty(t, waysBackOf(t, e, "staff", began.Add(60*time.Hour)))

	// The first letter with a link does not go. The next one has another link, and the first is over.
	require.True(t, waysBackOf(t, e, "manager", began.Add(74*time.Hour))[0].LetterOwed)
	letter := lettersOf(t, e, began.Add(74*time.Hour))
	require.Len(t, letter, 1)
	_, err = e.WayBackLinkFor(ctx, letter[0], NewLink{ID: "went-nowhere", Hash: "a-hash"}, began.Add(74*time.Hour))
	require.NoError(t, err)
	goesOut(t, other, LetterWayBackLink, began.Add(75*time.Hour))
	require.NotEmpty(t, shownRow(t, e, conceptIdentityEnrolmentToken, "went-nowhere")["revokedAt"])
	link := shownRow(t, e, conceptIdentityEnrolmentToken, "the-link")
	require.Equal(t, []any{userRef("operator"), userRef("manager"), "its-hash", storedTime(began.Add(99 * time.Hour))},
		[]any{link["userId"], link["issuedBy"], link["tokenHash"], link["expiresAt"]})
	waits[0].LinkAt, waits[0].LinkSent, waits[0].LinkEndsAt = at(75*time.Hour), true, at(99*time.Hour)
	require.Equal(t, waits, waysBackOf(t, e, "manager", began.Add(80*time.Hour)))

	use := WayBackAct{Now: began.Add(80 * time.Hour), SourceIP: "192.0.2.9"}
	ours, err := e.SpendWayBackLink(ctx, "another-link", use)
	require.NoError(t, err)
	require.False(t, ours)
	ours, err = e.SpendWayBackLink(ctx, conceptIdentityEnrolmentToken+":the-link", use)
	require.NoError(t, err)
	require.True(t, ours)
	require.Equal(t, storedTime(use.Now), shownRow(t, e, conceptIdentityEnrolmentToken, "the-link")["consumedAt"])
	require.Equal(t, "used", endedAs(t, e))
	_, err = other.SpendWayBackLink(ctx, "the-link", use)
	require.ErrorIs(t, err, ErrWayBackOver, "once")
	require.Empty(t, waysBackOf(t, e, "manager", use.Now))
	for action, times := range map[string]int{"way_back_started": 1, "way_back_letter_sent": 1, "way_back_link_sent": 1, "way_back_ended": 1} {
		require.Len(t, entriesOf(t, e, action), times, action)
	}
}

// WHAT ENDS A WAY BACK, before its letter, while the day runs and once the link is out. The link
// adds nothing afterwards, no letter goes, and the Manager is told it is over.
func TestWhatEndsAWayBack(t *testing.T) {
	for name, tc := range map[string]struct {
		does func(t *testing.T, e *MemQLEngine, now time.Time)
		how  string
	}{
		"a sign-in of the Owner": {func(t *testing.T, e *MemQLEngine, now time.Time) {
			waits, err := e.WayBackWaits(context.Background(), userRef("operator"))
			require.NoError(t, err)
			require.True(t, waits)
			require.NoError(t, e.CallOffRecovery(context.Background(), RecoverySignIn{Person: userRef("operator"), How: "letter", Now: now}))
		}, "signed-in"},
		"one that this node did not hear of": {func(t *testing.T, e *MemQLEngine, now time.Time) {
			seedAuthorityFixture(t, e, conceptIdentityIdentity, "lost", map[string]any{"active": true, "userId": userRef("operator"), "identityType": "passkey",
				"credentials": map[string]any{"credentialId": "credential-lost", "lastUsedAt": storedTime(now)}})
		}, ""},
		"the Owner": {func(t *testing.T, e *MemQLEngine, now time.Time) {
			require.ErrorIs(t, e.EndWayBack(context.Background(), helps("staff", now)), ErrWayBackNotYours)
			require.NoError(t, e.EndWayBack(context.Background(), helps("operator", now)))
		}, "ended"},
		"the Manager": {func(t *testing.T, e *MemQLEngine, now time.Time) {
			require.NoError(t, e.EndWayBack(context.Background(), helps("manager", now)))
		}, "ended"},
		"the Manager is one no more": {func(t *testing.T, e *MemQLEngine, now time.Time) {
			seedPlace(t, e, "manager", "member", true)
		}, ""},
		"the Manager was away meanwhile": {func(t *testing.T, e *MemQLEngine, now time.Time) {
			time.Sleep(2 * time.Second) // rows are written at the time of the day, which aMoment is ahead of
			seedPlace(t, e, "manager", "manager", false)
			seedPlace(t, e, "manager", "manager", true)
		}, ""},
		"places decide no more": {func(t *testing.T, e *MemQLEngine, now time.Time) {
			t.Cleanup(auth.SetPlacesDecide(false))
		}, ""},
	} {
		for _, stage := range []string{"before its letter", "in its day", "with the link out"} {
			t.Run(name+" "+stage, func(t *testing.T) {
				e, _ := managedInstance(t)
				now := aMoment()
				_, err := e.StartWayBack(context.Background(), helps("manager", now))
				require.NoError(t, err)
				var due []IdentityLetter
				switch stage {
				case "before its letter":
					due = lettersOf(t, e, now)
				case "with the link out":
					goesOut(t, e, LetterWayBack, now)
					now = now.Add(24 * time.Hour)
					goesOut(t, e, LetterWayBackLink, now)
				default:
					goesOut(t, e, LetterWayBack, now)
				}
				tc.does(t, e, now.Add(time.Second))
				later := now.Add(23 * time.Hour)
				require.Empty(t, waysBackOf(t, e, "manager", later))
				require.Empty(t, waysBackOf(t, e, "operator", later))
				if tc.how != "" {
					require.Equal(t, tc.how, endedAs(t, e))
				}
				for _, letter := range due { // it was on its way, and begins no day
					require.NoError(t, e.SettleIdentityLetter(context.Background(), letter, later))
				}
				require.Empty(t, lettersOf(t, e, later.Add(48*time.Hour)))
				if stage != "with the link out" {
					return
				}
				_, err = e.SpendWayBackLink(context.Background(), "the-link", WayBackAct{Now: later})
				require.Error(t, err)
				if tc.how != "" {
					require.NotEmpty(t, shownRow(t, e, conceptIdentityEnrolmentToken, "the-link")["revokedAt"])
				}
			})
		}
	}
}

// Nobody writes to the Owner again and again: the next way starts a day after the last letter.
// One whose letter never went is ended and started anew at once.
func TestTheNextWayBackStartsADayLater(t *testing.T) {
	e, _ := managedInstance(t)
	ctx := context.Background()
	now := aMoment()
	for range 2 {
		_, err := e.StartWayBack(ctx, helps("manager", now))
		require.NoError(t, err)
		require.NoError(t, e.EndWayBack(ctx, helps("manager", now)))
	}
	_, err := e.StartWayBack(ctx, helps("manager", now))
	require.NoError(t, err)
	goesOut(t, e, LetterWayBack, now)
	require.NoError(t, e.EndWayBack(ctx, helps("manager", now)))
	_, err = e.StartWayBack(ctx, helps("manager", now.Add(24*time.Hour-time.Second)))
	require.ErrorIs(t, err, ErrWayBackTooSoon)
	_, err = e.StartWayBack(ctx, helps("manager", now.Add(24*time.Hour)))
	require.NoError(t, err)

	// A link that nobody used is over a day after it went, and so is its way.
	now = now.Add(24 * time.Hour)
	goesOut(t, e, LetterWayBack, now)
	goesOut(t, e, LetterWayBackLink, now.Add(24*time.Hour))
	_, err = e.SpendWayBackLink(ctx, "the-link", WayBackAct{Now: now.Add(48 * time.Hour)})
	require.ErrorIs(t, err, ErrWayBackOver)
	started, err := e.StartWayBack(ctx, helps("manager", now.Add(48*time.Hour)))
	require.NoError(t, err)
	require.Empty(t, started.LetterAt)
}

// TWO AT ONCE. The Owner signs in as somebody uses the link: one of the two comes first. The
// link is either used, or it gives nothing.
func TestASignInAndTheLinkOfAWayBackAtOnce(t *testing.T) {
	e, other := managedInstance(t)
	ctx := context.Background()
	now := aMoment()
	_, err := e.StartWayBack(ctx, helps("manager", now))
	require.NoError(t, err)
	goesOut(t, e, LetterWayBack, now)
	now = now.Add(24 * time.Hour)
	goesOut(t, e, LetterWayBackLink, now)
	used := make(chan error, 1)
	go func() {
		_, err := other.SpendWayBackLink(ctx, "the-link", WayBackAct{Now: now})
		used <- err
	}()
	require.NoError(t, e.CallOffRecovery(ctx, RecoverySignIn{Person: "operator", How: "letter", Now: now}))
	link := shownRow(t, e, conceptIdentityEnrolmentToken, "the-link")
	if err := <-used; err != nil {
		require.ErrorIs(t, err, ErrWayBackOver)
		require.Equal(t, []any{"", "signed-in"}, []any{link["consumedAt"], endedAs(t, e)})
	} else {
		require.Equal(t, []any{"", "used"}, []any{link["revokedAt"], endedAs(t, e)})
	}
}

func asksFor(now time.Time) WayBackAct {
	act := helps("manager", now)
	act.Kind, act.Passkey = WayBackInstance, "theirs"
	return act
}

// askedForIt is a Manager with a passkey who has asked for the instance.
func askedForIt(t *testing.T) (e, other *MemQLEngine, now time.Time) {
	t.Helper()
	e, other = managedInstance(t)
	seedPasskey(t, e, "manager", "theirs")
	now = aMoment()
	started, err := e.StartWayBack(context.Background(), asksFor(now))
	require.NoError(t, err)
	require.Equal(t, WayBack{Kind: "instance", AskedAt: now.Format(time.RFC3339), LetterOwed: true, Needed: 30}, started)
	return e, other, now
}

// weekly sends the letters of the days after now, and answers when the last one went.
func weekly(t *testing.T, e *MemQLEngine, now time.Time, days ...int) {
	t.Helper()
	for _, day := range days {
		goesOut(t, e, LetterTakeOver, now.Add(time.Duration(day)*24*time.Hour))
	}
}

// AN INSTANCE WITHOUT ITS OWNER GOES TO ITS MANAGER, who asks with a passkey and takes it with
// one once thirty days have counted. The former Owner is the Manager then, with nothing ticked, and
// their recovery key and what they had begun ends. Everybody stays, and is the new Owner's. There is one Owner at every moment.
func TestAnInstanceWithoutItsOwnerGoesToItsManager(t *testing.T) {
	e, other, now := askedForIt(t)
	ctx := context.Background()
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	require.NoError(t, e.StartOwnership(ctx, "operator", "next@example.test"))
	changePerson(t, e, "staff", `{broughtInBy: "operator"}`)
	changePerson(t, e, "operator", `{leavesAt: "2020-01-01T00:00:00Z"}`)
	day := func(n int) time.Time { return now.Add(time.Duration(n) * 24 * time.Hour) }
	require.ErrorIs(t, e.TakeOver(ctx, asksFor(day(300))), ErrWayBackTooEarly, "no letter went out")
	weekly(t, e, now, 0, 7, 14, 21, 28)
	ways := waysBackOf(t, other, "operator", day(29))
	require.Len(t, ways, 1)
	require.Equal(t, []any{29, 30, false, false}, []any{ways[0].Days, ways[0].Needed, ways[0].Ready, ways[0].LetterOwed})
	require.ErrorIs(t, e.TakeOver(ctx, asksFor(day(30).Add(-time.Second))), ErrWayBackTooEarly)
	require.True(t, waysBackOf(t, other, "manager", day(30))[0].Ready)

	for name, tc := range map[string]struct {
		actor, passkey string
		refusal        error
	}{
		"a member": {"staff", "theirs", ErrWayBackNotYours}, "the Owner": {"operator", "lost", ErrWayBackNotYours},
		"with the passkey of another": {"manager", "lost", ErrSignInEnded}, "with none that there is": {"manager", "nothing", ErrSignInEnded},
	} {
		act := asksFor(day(30))
		act.Actor, act.Passkey = tc.actor, tc.passkey
		require.ErrorIs(t, e.TakeOver(ctx, act), tc.refusal, name)
	}
	untouched := asksFor(day(30))
	untouched.Passkey = ""
	require.NoError(t, e.TakeOver(ctx, untouched))
	require.Equal(t, "owner", shownRow(t, e, conceptIdentityUser, "operator")["role"], "without a touch it only says that they may")

	// Two at once: one of them takes it.
	errs := make(chan error, 2)
	for _, node := range []*MemQLEngine{e, other} {
		go func() { errs <- node.TakeOver(ctx, asksFor(day(30))) }()
	}
	one, two := <-errs, <-errs
	if one != nil {
		one, two = two, one
	}
	require.NoError(t, one)
	require.ErrorIs(t, two, ErrWayBackNotYours, "they are the Manager no more")
	owners, err := activePrimaryOwners(ctx, e.database())
	require.NoError(t, err)
	require.Equal(t, []string{"manager"}, owners)
	require.NotContains(t, shownRow(t, e, conceptIdentityUser, "manager"), "place")
	former := shownRow(t, e, conceptIdentityUser, "operator")
	require.Equal(t, []any{"viewer", true, "manager", "", "manager"}, []any{former["role"], former["active"], former["place"], former["leavesAt"], former["broughtInBy"]})
	require.Equal(t, "manager", shownRow(t, e, conceptIdentityUser, "staff")["broughtInBy"], "whom the former Owner brought in stays")
	require.Equal(t, userRef("manager"), shownRow(t, e, conceptAccount, "self")["ownerUserId"])
	require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, "the-key")["active"])
	require.Len(t, entriesOf(t, e, "ownership_take_over"), 1)
	require.Equal(t, "taken", endedAs(t, e))
	page, err := e.Ownership(ctx, OwnershipRequest{Actor: "manager", Action: "settings"})
	require.NoError(t, err)
	require.False(t, page.Managed, "whom the former Owner had in mind is forgotten")
	letters := lettersOf(t, e, day(31))
	require.Len(t, letters, 1)
	require.Equal(t, LetterTakenOver, letters[0].Kind)
}

// DAYS WITHOUT A LETTER THAT WENT OUT DON'T COUNT, so whoever keeps letters from the Owner gains
// nothing by it.
func TestDaysWithoutALetterDontCount(t *testing.T) {
	e, _, now := askedForIt(t)
	at := func(day int) (int, bool) {
		way := waysBackOf(t, e, "manager", now.Add(time.Duration(day)*24*time.Hour))[0]
		return way.Days, way.LetterOwed
	}
	require.Len(t, lettersOf(t, e, now.Add(9*24*time.Hour)), 1) // it did not go
	days, owed := at(9)
	require.Equal(t, []any{0, true}, []any{days, owed})
	weekly(t, e, now, 10, 17)
	for day, want := range map[int]int{17: 7, 20: 10, 24: 14, 40: 14, 400: 14} {
		days, _ = at(day)
		require.Equal(t, want, days, day)
	}
	weekly(t, e, now, 40, 47, 54)
	days, _ = at(55)
	require.Equal(t, 29, days)
	act := asksFor(now.Add(55 * 24 * time.Hour))
	require.ErrorIs(t, e.TakeOver(context.Background(), act), ErrWayBackTooEarly)
	act.Now = now.Add(56 * 24 * time.Hour)
	require.NoError(t, e.TakeOver(context.Background(), act))
}

// WHAT KEEPS THE INSTANCE WITH ITS OWNER, also on the last day: a sign-in of theirs, and their
// way back by the recovery key or by a link of the Manager's.
func TestWhatKeepsAnInstanceWithItsOwner(t *testing.T) {
	for name, does := range map[string]func(t *testing.T, e *MemQLEngine, now time.Time) error{
		"a sign-in": func(t *testing.T, e *MemQLEngine, now time.Time) error {
			require.NoError(t, e.CallOffRecovery(context.Background(), RecoverySignIn{Person: "operator", How: "letter", Now: now}))
			return ErrWayBackTooEarly
		},
		"their recovery key": func(t *testing.T, e *MemQLEngine, now time.Time) error {
			seedRecoveryKey(t, e, "operator", "the-key", nil)
			_, err := e.AskToUseRecoveryKey(context.Background(), recoveryAt(now.Add(-47*time.Hour)))
			require.NoError(t, err)
			return ErrWayBackOwnerReturns
		},
		"the Manager's place": func(t *testing.T, e *MemQLEngine, now time.Time) error {
			seedPlace(t, e, "manager", "member", true)
			return ErrWayBackNotYours
		},
		"an address that nobody has shown": func(t *testing.T, e *MemQLEngine, now time.Time) error {
			seedAuthorityFixture(t, e, conceptIdentityUser, "manager", map[string]any{"displayName": "Manager", "primaryEmail": "manager@example.test",
				"role": "viewer", "place": "manager", "active": true, "letInBy": "an-invitation"})
			return ErrAddressNotShown
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, _, now := askedForIt(t)
			weekly(t, e, now, 0, 7, 14, 21, 28)
			now = now.Add(30 * 24 * time.Hour)
			want := does(t, e, now)
			require.ErrorIs(t, e.TakeOver(context.Background(), asksFor(now)), want)
			require.Equal(t, "owner", shownRow(t, e, conceptIdentityUser, "operator")["role"])
		})
	}
	t.Run("nobody who has not shown a passkey asks", func(t *testing.T) {
		e, _ := managedInstance(t)
		act := asksFor(aMoment())
		_, err := e.StartWayBack(context.Background(), act)
		require.ErrorIs(t, err, ErrSignInEnded)
		act.Passkey = ""
		started, err := e.StartWayBack(context.Background(), act)
		require.NoError(t, err)
		require.Zero(t, started)
		require.Empty(t, waysBackOf(t, e, "manager", act.Now))
	})
}
