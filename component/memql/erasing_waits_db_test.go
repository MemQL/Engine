package memql

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// noWaits leaves no wait of a test behind.
func noWaits(t *testing.T, e *MemQLEngine) {
	t.Helper()
	t.Cleanup(func() {
		_, err := e.database().ExecContext(context.Background(), `DELETE FROM erasing_waits`)
		require.NoError(t, err)
	})
}

// erasesNobody runs a pass that changes nothing of the person and says why.
func erasesNobody(t *testing.T, e *MemQLEngine, why string) {
	t.Helper()
	erased, err := e.EraseWhoeverIsDue(context.Background())
	require.ErrorContains(t, err, why)
	require.Zero(t, erased)
	require.Empty(t, storedVersionOf(t, e, conceptIdentityUser, "member")["erasedAt"])
}

// A CLOCK THAT JUMPS ERASES NOBODY, also when the next pass comes: only once it is right again.
func TestAClockThatJumpsErasesNobody(t *testing.T) {
	e, other, _ := somebodyToErase(t)
	noWaits(t, e)
	wall, ran := time.Now(), time.Duration(0)
	e.erasing.read = func() (time.Time, time.Duration) { return wall, ran }
	require.NoError(t, e.BeginErasing(context.Background()))
	passes := func(clock time.Duration) { wall, ran = wall.Add(clock), ran+time.Hour }
	for _, jump := range []time.Duration{10 * time.Minute, -10 * time.Minute} {
		passes(time.Hour + jump)
		erasesNobody(t, e, "the clock of this node")
		passes(time.Hour)
		erasesNobody(t, e, "the clock of this node")
		passes(time.Hour - jump) // it is set right
		e.erasing.mu.Lock()
		require.Zero(t, e.erasing.ahead(time.Now(), e.erasing.ended))
		e.erasing.mu.Unlock()
	}
	waits, err := e.ErasingWaits(context.Background())
	require.NoError(t, err)
	require.Nil(t, waits)

	// By more than a day, all nodes wait for the Owner, also after a new start.
	passes(40 * 24 * time.Hour)
	erasesNobody(t, e, "the clock of this node")
	erasesNobody(t, other, "it waits for the Owner")
	require.Len(t, logged(t, e, erasingWaits), 1)

	waits, err = e.ErasingWaits(context.Background())
	require.NoError(t, err)
	require.NoError(t, e.LetErasingGoOn(context.Background(), "primary-owner", waits.Since.Format(time.RFC3339Nano)))
	erased, err := e.EraseWhoeverIsDue(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, erased)
	passes(time.Hour)
	_, err = e.EraseWhoeverIsDue(context.Background())
	require.NoError(t, err)
	waits, err = e.ErasingWaits(context.Background())
	require.NoError(t, err)
	require.Nil(t, waits, "the Owner has said it")
}

// A HOST THAT SLEPT is behind with the time that the node ran, and its clock is right. A node
// that ran for longer than its clock went is something else.
func TestAPauseIsNoClockThatJumps(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	noWaits(t, e)
	wall, ran := time.Now().Add(-3*time.Hour), time.Duration(0)
	e.erasing.read = func() (time.Time, time.Duration) { return wall, ran }
	require.NoError(t, e.BeginErasing(context.Background()))
	wall, ran = time.Now(), 6*time.Hour
	erasesNobody(t, e, "the clock of this node")
	ran = 0
	erased, err := e.EraseWhoeverIsDue(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, erased)
}

// AFTER A BACKUP IS RESTORED, or the instance stood still for more than a day, nobody is erased
// on any node until the Owner says so.
func TestAnOldLogErasesNobodyUntilTheOwnerSaysSo(t *testing.T) {
	e, other, _ := somebodyToErase(t)
	noWaits(t, e)
	ctx := context.Background()
	olderBy(t, e, "25 hours", "concept IN (?, ?)", conceptIdentityAuditEvent, "v1:identity:authActivity")
	seedAuthorityFixture(t, e, conceptIdentityAuditEvent, "since", map[string]any{"category": "auth", "action": "login_succeeded"}) // somebody was quicker
	require.NoError(t, e.BeginErasing(ctx))
	require.NoError(t, other.BeginErasing(ctx)) // the entry of the first is new, and it waits all the same
	require.Len(t, logged(t, e, erasingWaits), 1)
	for _, node := range []*MemQLEngine{e, other} {
		erasesNobody(t, node, "it waits for the Owner")
	}
	waits, err := e.ErasingWaits(ctx)
	require.NoError(t, err)
	require.Equal(t, waitsForTheLog, waits.Why)
	since := waits.Since.Format(time.RFC3339Nano)
	refusedWith(t, "erasing_not_yours", e.LetErasingGoOn(ctx, "stranger", since))
	refusedWith(t, "roles_look_again", e.LetErasingGoOn(ctx, "primary-owner", ""))
	erasesNobody(t, e, "it waits for the Owner")
	require.NoError(t, e.LetErasingGoOn(ctx, "primary-owner", since))
	refusedWith(t, "erasing_not_waiting", e.LetErasingGoOn(ctx, "primary-owner", since))
	entries := logged(t, e, erasingGoesOn)
	require.Len(t, entries, 1)
	require.Equal(t, userRef("primary-owner"), entries[0]["actorUserId"])
	other.erasing.judged, other.erasing.set = false, false // it is started anew, and does not ask the Owner twice
	require.NoError(t, other.BeginErasing(ctx))
	erased, err := other.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, erased)
}

// THE DAY OF A REMOVAL that is before what was stored of the person before it, or in the
// future, erases nobody.
func TestADayThatCanNotBeErasesNobody(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	setDay := func(at time.Time) {
		_, err := e.database().ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{removedAt}', to_jsonb(?::text)) WHERE id = ? AND payload->>'removedAt' <> ''`, at.UTC().Format(time.RFC3339Nano), userRef("member"))
		require.NoError(t, err)
	}
	setDay(time.Now().Add(-60 * 24 * time.Hour))
	erasesNobody(t, e, "is before a change of their row")
	setDay(time.Now().Add(24 * time.Hour))
	erasesNobody(t, e, "in the future")
	setDay(time.Now().Add(-31*24*time.Hour + time.Minute))
	erased, err := e.EraseWhoeverIsDue(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, erased)
}

// WHOEVER IS HOURS PAST THEIR DAY is on the list with the reason.
func TestTheListSaysWhySomebodyIsNotErasedYet(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	noWaits(t, e)
	ctx := context.Background()
	why := func() string {
		t.Helper()
		people, _, err := e.PeopleOffTheTeam(ctx)
		require.NoError(t, err)
		require.Len(t, people, 1)
		return people[0].Overdue
	}
	require.Contains(t, why(), "every hour")
	UnregisterErasing("first")
	require.Contains(t, why(), "An app")
	answersErasing(t, func(context.Context, *sql.Tx, string, []string) error { return nil })
	_, err := e.database().ExecContext(ctx, `CREATE TABLE notes_left (person text); INSERT INTO notes_left VALUES ('member')`)
	require.NoError(t, err)
	require.Regexp(t, "tables notes_left.*Ask whoever runs this instance", why())
	require.NoError(t, e.erasingHasToWait(ctx, waitsForTheLog))
	require.Equal(t, waitsForTheLog, why())
	plantClientMembership(t, e, "member", "active", "viewer")
	require.Contains(t, why(), "client")
	t.Setenv(ErasingEnv, "off")
	require.Contains(t, why(), "keeps")
	removedDaysAgo(t, e, "member", 30)
	require.Empty(t, why(), "an hour is not yet long")
}
