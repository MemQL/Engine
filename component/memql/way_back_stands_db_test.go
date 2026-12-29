package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
)

// seedSession writes a session of somebody: how it was opened, when, and when it was last renewed.
func seedSession(t *testing.T, e *MemQLEngine, session, person, source string, began, renewed time.Time) {
	t.Helper()
	seedAuthorityFixture(t, e, conceptIdentityAuthSession, session, map[string]any{
		"userId": userRef(person), "subject": person, "tokenHash": "a-hash", "source": source,
		"expiresAt": storedTime(began.Add(90 * 24 * time.Hour)), "firstAuthenticatedAt": storedTime(began), "lastRefreshedAt": storedTime(renewed)})
}

// AN OWNER WHO WORKS IN AN OPEN WINDOW IS NOT GONE: the instance stays theirs when a browser of
// theirs was there since the Manager asked. What an agent provider or a program does with a
// session of its own says nothing about them, and neither does the window of somebody else.
func TestAnOwnerInAnOpenWindowKeepsTheInstance(t *testing.T) {
	for name, tc := range map[string]struct {
		person, source string
		renewed        time.Duration
		keeps          bool
	}{
		"renewed on day 20":             {"operator", "oidc_cookie", 20 * 24 * time.Hour, true},
		"of an app in the browser":      {"operator", "bff_exchange", 20 * 24 * time.Hour, true},
		"renewed before that":           {"operator", "oidc_cookie", -time.Hour, false},
		"an agent provider's":           {"operator", "assistant", 20 * 24 * time.Hour, false},
		"a program's":                   {"operator", "device_code", 20 * 24 * time.Hour, false},
		"a window of the Manager's own": {"manager", "oidc_cookie", 20 * 24 * time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			e, other, now := askedForIt(t)
			day := func(n int) time.Time { return now.Add(time.Duration(n) * 24 * time.Hour) }
			weekly(t, e, now, 0, 7, 14, 21, 28)
			seedSession(t, e, "a-window", tc.person, tc.source, now.Add(-48*time.Hour), now.Add(tc.renewed))
			err := other.TakeOver(context.Background(), asksFor(day(30)))
			if !tc.keeps {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrWayBackTooEarly)
			require.Equal(t, "owner", shownRow(t, e, conceptIdentityUser, "operator")["role"])
			require.Empty(t, waysBackOf(t, e, "manager", day(30)))
			require.Equal(t, "at-work", endedAs(t, e), "it is over for good, whatever becomes of the session")

			// A window that nobody looks at only delays: the next time counts from its start.
			_, err = e.StartWayBack(context.Background(), asksFor(day(31)))
			require.NoError(t, err)
			weekly(t, e, now, 31, 38, 45, 52, 59)
			require.NoError(t, e.TakeOver(context.Background(), asksFor(day(61))))
		})
	}
}

// A window of the Owner's does not end the way to a link: they can have lost the passkey and be
// signed in. A sign-in does, also at a node that knows of no ways back.
func TestAnOpenWindowAndTheLinkOfAWayBack(t *testing.T) {
	e, _ := managedInstance(t)
	now := aMoment()
	_, err := e.StartWayBack(context.Background(), helps("manager", now))
	require.NoError(t, err)
	seedSession(t, e, "a-window", "operator", "oidc_cookie", now.Add(-time.Hour), now.Add(time.Hour))
	require.Len(t, waysBackOf(t, e, "manager", now.Add(2*time.Hour)), 1)
	seedSession(t, e, "another", "operator", "oidc_cookie", now.Add(time.Hour), now.Add(time.Hour))
	require.Empty(t, waysBackOf(t, e, "manager", now.Add(2*time.Hour)))
}

// Where places decide no more, nothing about a way back goes on, and nothing is lost: its letter
// stays owed for when they do again.
func TestALetterOfAWayBackStaysOwedWhilePlacesDontDecide(t *testing.T) {
	e, _ := managedInstance(t)
	now := aMoment()
	_, err := e.StartWayBack(context.Background(), helps("manager", now))
	require.NoError(t, err)
	again := auth.SetPlacesDecide(false)
	t.Cleanup(again)
	require.Empty(t, lettersOf(t, e, now.Add(time.Hour)))
	require.Equal(t, []int{1, 0}, []int{settledAs(t, e, ""), settledAs(t, e, "over")})
	auth.SetPlacesDecide(true)
	goesOut(t, e, LetterWayBack, now.Add(2*time.Hour))
}

// The Owner got a letter whose way was ended while it was on its way, so the next one waits a day.
func TestALetterThatWasOnItsWayCountsForTheNextWayBack(t *testing.T) {
	e, _ := managedInstance(t)
	ctx, now := context.Background(), aMoment()
	_, err := e.StartWayBack(ctx, helps("manager", now))
	require.NoError(t, err)
	letters := lettersOf(t, e, now)
	require.Len(t, letters, 1)
	require.NoError(t, e.EndWayBack(ctx, helps("manager", now)))
	require.NoError(t, e.SettleIdentityLetter(ctx, letters[0], now))
	_, err = e.StartWayBack(ctx, helps("manager", now.Add(time.Hour)))
	require.ErrorIs(t, err, ErrWayBackTooSoon)
}

// WHOSE IT IS NOT IS REFUSED BEFORE ANYTHING IS HELD, so nobody of the team has everybody else wait.
func TestWhoMayNotIsRefusedWithoutTheLock(t *testing.T) {
	e, other := managedInstance(t)
	require.NoError(t, other.database().RunInTx(context.Background(), nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		asking, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, person := range []string{"staff", "nobody", ""} {
			act := asksFor(aMoment())
			act.Actor = person
			_, err := e.StartWayBack(asking, act)
			require.ErrorIs(t, err, ErrWayBackNotYours, person)
			require.ErrorIs(t, e.EndWayBack(asking, act), ErrWayBackNotYours, person)
			require.ErrorIs(t, e.TakeOver(asking, act), ErrWayBackNotYours, person)
		}
		return nil
	}))
}

// A COMMIT THAT GAVE AN ERROR DOES NOT SAY WHETHER THE INSTANCE CHANGED HANDS. The engine looks
// before it says so, as for a handover by hand.
func TestATakeOverWhoseCommitGaveAnErrorSaysWhatIsStored(t *testing.T) {
	lost := errors.New("the connection broke")
	for name, is := range map[string]struct{ stored, away bool }{
		"it is not stored": {}, "it is stored": {stored: true}, "nothing can be read after it": {stored: true, away: true},
	} {
		t.Run(name, func(t *testing.T) {
			e, _, now := askedForIt(t)
			weekly(t, e, now, 0, 7, 14, 21, 28)
			var schema string
			require.NoError(t, e.database().QueryRow(`SELECT current_schema()`).Scan(&schema))
			went, taking := false, false
			pool := bun.NewDB(sql.OpenDB(&dbtest.WatchedCommits{
				Connector: pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()), pgdriver.WithConnParams(map[string]any{"search_path": schema})),
				Before: func(string) error {
					if went && is.away {
						return errors.New("the database is away")
					}
					return nil
				},
				Commit: func(_ string, commit func() error) error {
					if went || !taking {
						return commit()
					}
					if is.stored {
						require.NoError(t, commit())
					}
					went = true
					return lost
				},
			}), pgdialect.New())
			before := e.database()
			t.Cleanup(func() {
				e.SetDatabaseGetter(func() *bun.DB { return before })
				_ = pool.Close()
			})
			e.SetDatabaseGetter(func() *bun.DB { return pool })
			taking = true
			err := e.TakeOver(context.Background(), asksFor(now.Add(30*24*time.Hour)))
			require.True(t, went)
			switch {
			case is.away:
				require.ErrorIs(t, err, ErrOwnershipUncertain)
			case is.stored:
				require.NoError(t, err)
			default:
				require.ErrorIs(t, err, lost)
				require.NotErrorIs(t, err, ErrOwnershipUncertain)
			}
		})
	}
}

// NOBODY IS WITHOUT THEIR ACCOUNTS because the ways back can't be read.
func TestAccountsAreAnsweredWithoutTheWaysBack(t *testing.T) {
	e, _ := managedInstance(t)
	_, err := e.database().Exec(`ALTER TABLE identity_way_back RENAME TO identity_way_back_away`)
	require.NoError(t, err)
	newsOf(t, e, "operator") // it asks for the accounts
}

// NO WAY BACK STARTS WHILE AN OLDER SIGN-IN NODE RUNS: a sign-in there would not end it. The nodes
// say of themselves what they know. One that says nothing yet, or runs no more, stops nobody.
func TestNoWayBackStartsWhileAnOlderSignInNodeRuns(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		kind, health, mesh string
		seen               time.Time
		starts             bool
	}{
		"an older one":              {"identity", "healthy", `{"places": "on"}`, now, false},
		"one older than places":     {"identity", "degraded", `{"receives": false}`, now, false},
		"one of this version":       {"identity", "healthy", `{"places": "on", "waysBack": true}`, now, true},
		"one that has not said":     {"identity", "healthy", `null`, now, true},
		"an older one that is off":  {"identity", "stopped", `{"places": "on"}`, now, true},
		"an older one that is gone": {"identity", "healthy", `{"places": "on"}`, now.Add(-time.Hour), true},
		"another kind of node":      {"bff", "healthy", `{"places": "on"}`, now, true},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := managedInstance(t)
			var mesh map[string]any
			require.NoError(t, json.Unmarshal([]byte(tc.mesh), &mesh))
			seedAuthorityFixture(t, e, conceptClusterNode, "a-node", map[string]any{
				"nodeType": tc.kind, "address": "a:1", "health": tc.health, "lastSeen": tc.seen.UTC().Format(time.RFC3339), "mesh": mesh})
			_, err := e.StartWayBack(context.Background(), helps("manager", aMoment()))
			if tc.starts {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrWayBackOlderNode)
			}
		})
	}
}
