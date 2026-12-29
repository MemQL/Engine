package memql

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// setRole stores a version of a role, as the server writes it.
func setRole(t *testing.T, e *MemQLEngine, id, name string, active bool, permissions ...string) {
	t.Helper()
	seedAuthorityFixture(t, e, conceptTeamRole, id, map[string]any{"name": name, "permissions": permissions, "savedBy": "primary-owner", "active": active})
}

// giveRole gives a person a role or takes it away, as the server writes it.
func giveRole(t *testing.T, e *MemQLEngine, person, role string, active bool) {
	t.Helper()
	seedAuthorityFixture(t, e, conceptPersonsRole, auth.PersonsRoleRowID(person, role), map[string]any{"userId": person, "setId": role, "givenBy": "primary-owner", "active": active})
}

// shipRole registers a role that comes with the program, for the test.
func shipRole(t *testing.T, slug, name string, permissions ...string) {
	t.Helper()
	auth.RegisterTeamRole(slug, name, permissions...)
	t.Cleanup(func() { auth.UnregisterTeamRole(slug) })
}

// ticksOf is what counts as ticked for somebody, on a request of its own.
func ticksOf(t *testing.T, e *MemQLEngine, person string) []string {
	t.Helper()
	standing, err := e.StandingOf(context.Background(), person)
	require.NoError(t, err)
	return standing.Ticks
}

func TestAMemberHoldsWhatAnyOfTheirRolesGives(t *testing.T) {
	a, b, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, a)
	changePerson(t, a, "member", `{place: "member"}`)
	const see, publish = "first/see", "first/publish"
	shipRole(t, "reader", "Reader", see)
	is := func(want []string, names []string, when string) {
		t.Helper()
		for _, e := range []*MemQLEngine{a, b} {
			for _, person := range []string{"member", userRef("member")} {
				standing, err := e.StandingOf(context.Background(), person)
				require.NoError(t, err)
				assert.Equal(t, auth.Standing{Place: auth.PlaceMember, Ticks: want, Roles: names}, standing, when)
			}
		}
	}
	is(nil, nil, "with nothing")
	giveRole(t, a, "member", "shipped-reader", true)
	is([]string{see}, []string{"Reader"}, "a role that comes with the program, and has no row")
	setRole(t, a, "both", "Both", true, publish, see)
	giveRole(t, a, "member", "both", true)
	is([]string{publish, see}, []string{"Both", "Reader"}, "two that overlap")
	giveRole(t, a, "member", "shipped-reader", false)
	is([]string{publish, see}, []string{"Both"}, "one is taken away, and the other gives the same")
	giveRole(t, a, "member", "shipped-reader", true)
	giveRole(t, a, "member", "both", false)
	is([]string{see}, []string{"Reader"}, "the wider one is taken away")
	setTick(t, a, "member", publish, true)
	is([]string{publish, see}, []string{"Reader"}, "a permission of their own needs one that a role gives")
	setTick(t, a, "member", publish, false)

	// A role is changed in one place for whoever has it.
	setRole(t, a, "shipped-reader", "Publisher", true, publish, see)
	is([]string{publish, see}, []string{"Publisher"}, "the role was changed")
	setRole(t, a, "shipped-reader", "Publisher", false, publish, see)
	is([]string{see}, []string{"Reader"}, "it is as it came again")
	auth.UnregisterTeamRole("reader")
	auth.RegisterTeamRole("reader", "Reads", publish)
	is([]string{publish}, []string{"Reads"}, "the program has another original")
	setRole(t, a, "shipped-reader", "Mine", true, see)
	is([]string{see}, []string{"Mine"}, "and what was changed here stays")
	giveRole(t, a, "member", "shipped-reader", false)

	// What gives nothing.
	giveRole(t, a, "member", "nowhere", true)
	is(nil, nil, "a role that nobody stored")
	giveRole(t, a, "member", "both", true)
	setRole(t, a, "both", "Both", false, publish, see)
	is(nil, nil, "a role that is deleted")
	seedAuthorityFixture(t, a, conceptTeamRole, "both", map[string]any{"name": "Both", "permissions": []string{see}, "active": "true"})
	is(nil, nil, "one that does not say that it is there")
	setRole(t, a, "both", "Both", true, "gone/see", see)
	is([]string{see}, []string{"Both"}, "a permission that no app declares")
	seedAuthorityFixture(t, a, conceptPersonsRole, "of-the-stranger", map[string]any{"userId": "stranger", "setId": "both", "active": true})
	assert.Equal(t, []string{see}, ticksOf(t, b, "stranger"))
	assert.Nil(t, ticksOf(t, b, "developer-a"), "somebody else")
}

// The money is ticked for a person, and in no role, however it got there. The Owner and a
// Manager have no roles.
func TestNoRoleGivesTheMoneyAndNoManagerHasARole(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	t.Cleanup(func() { auth.UnregisterPermissions("till") })
	one := func(id, needs string, who auth.PermissionFor, money auth.MoneyAnswer) auth.Permission {
		return auth.Permission{ID: id, Says: id, For: who, Money: money, Needs: needs, Opens: []auth.VerbResource{{Verb: auth.VerbExecute, Resource: "app:till/" + id}}}
	}
	auth.RegisterPermissions("till", auth.Own, one("count", "", auth.ForTeam, auth.NotMoney), one("pay", "count", auth.ForTeam, auth.IsMoney),
		one("tip", "pay", auth.ForTeam, auth.NotMoney), one("close", "", auth.ForOwner, auth.NotMoney))
	shipRole(t, "till", "Till", "till/count", "till/pay", "till/tip", "till/close")
	holds := func(person string, want ...string) {
		t.Helper()
		standing, err := e.StandingOf(context.Background(), person)
		require.NoError(t, err)
		var held []string
		for _, id := range []string{"close", "count", "pay", "tip"} {
			if standing.HoldsPermission("till", id) {
				held = append(held, id)
			}
		}
		assert.Equal(t, want, held, person)
	}
	giveRole(t, e, "bare", "shipped-till", true)
	giveRole(t, e, "manager", "shipped-till", true)
	holds("bare", "count")
	setTick(t, e, "bare", "till/pay", true)
	holds("bare", "count", "pay", "tip")
	holds("manager", "count", "tip") // by their place
	standing, err := e.StandingOf(context.Background(), "manager")
	require.NoError(t, err)
	assert.Equal(t, auth.Standing{Place: auth.PlaceManager}, standing)
	changePerson(t, e, "manager", `{place: "member"}`)
	holds("manager", "count")
}

// Whoever has a role goes by it from their next request on, on every node, and on a stream
// that they have open once its window has passed.
func TestAChangedRoleReachesWhatIsOpen(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	signIn := signedInOn(t, e, "bare")
	require.NoError(t, a.makes(a.as(t, "primary-owner"), "jotLetter", "posted"))
	row, found, err := authorityRow(context.Background(), e.database(), actionLetter, "posted")
	require.NoError(t, err)
	require.True(t, found)
	stream := e.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), signIn))
	reader, _ := auth.AccessFromContext(signIn)
	revision := func() string {
		t.Helper()
		value, err := e.AccessRevision(context.Background(), "bare", "viewer", 0)
		require.NoError(t, err)
		return value
	}
	setRole(t, e, "post", "Post", true, "letters/write")
	last := revision()
	for i, step := range []struct {
		does func()
		sees bool
	}{
		{func() { giveRole(t, e, "bare", "post", true) }, false},
		{func() { setRole(t, e, "post", "Post", true, "letters/see", "letters/write") }, true},
		{func() { setRole(t, e, "post", "Post", true, "letters/write") }, false},
		{func() { setRole(t, e, "post", "Post", true, "letters/see") }, true},
		{func() { giveRole(t, e, "bare", "post", false) }, false},
		{func() { giveRole(t, e, "bare", "post", true) }, true},
		{func() { setRole(t, e, "post", "Post", false, "letters/see") }, false},
	} {
		step.does()
		now := revision()
		if i > 0 { // the first one gives nothing without what it needs
			assert.NotEqual(t, last, now, "step %d moves the revision", i)
		}
		last = now
		for _, on := range []*MemQLEngine{a.other, e} {
			auth.SetStandingSource(on)
			_, _, permissions, err := told(t, on, signIn)
			require.NoError(t, err)
			assert.Equal(t, step.sees, len(permissions) > 0 && permissions[0] == "letters/see", "step %d, at the next request", i)
		}
		windowBegan(t, stream, longAgo())
		assert.Equal(t, step.sees, AdmitSubscriptionRow(stream, reader, row.Concept, row.ID, row.Payload) == SubscriptionAdmit, "step %d, on the open stream", i)
		windowBegan(t, stream, time.Now())
	}
}

// A request reads somebody's roles in the one statement that reads their place, however many
// they have, and so is everybody read.
func TestRolesAreReadInOneStatement(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	changePerson(t, e, "member", `{place: "member"}`)
	signIn := signedInOn(t, e, "member")
	sent := &statements{}
	e.database().AddQueryHook(sent)
	counts := func(ask func()) int64 {
		before := sent.n.Load()
		ask()
		return sent.n.Load() - before
	}
	for _, many := range []int{0, 1, 12} {
		for i := range many {
			role := fmt.Sprintf("role-%d", i)
			setRole(t, e, role, role, true, "first/see")
			giveRole(t, e, "member", role, true)
			giveRole(t, e, "stranger", role, true)
		}
		assert.EqualValues(t, 1, counts(func() {
			ctx := request(e, signIn)
			subject, _ := auth.SubjectFromContext(ctx)
			for range 3 {
				assert.Equal(t, many > 0, auth.CapableFor(ctx, subject, auth.VerbRead, "app:first"))
			}
		}), "%d roles, one request", many)
		assert.EqualValues(t, 1, counts(func() {
			holders, err := e.HoldersOf(theServer(), "first", "see")
			require.NoError(t, err)
			assert.Equal(t, many > 0, len(holders) > 1, "%v", holders)
		}), "%d roles, everybody", many)
	}
}

// What cannot be read gives nothing, says to try again, and leaves no kept answer.
func TestAnUnreadRoleGivesNothingAndSaysTryAgain(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	changePerson(t, e, "member", `{place: "member"}`)
	setRole(t, e, "seer", "Seer", true, "first/see")
	giveRole(t, e, "member", "seer", true)
	signIn := signedInOn(t, e, "member")
	holds := func() (bool, error) {
		ctx, failures := auth.ContextWithReadFailures(request(e, signIn))
		subject, _ := auth.SubjectFromContext(ctx)
		return auth.CapableFor(ctx, subject, auth.VerbRead, "app:first"), failures.Err()
	}
	held, err := holds()
	require.NoError(t, err)
	require.True(t, held)
	for _, concept := range []string{conceptTeamRole, conceptPersonsRole} {
		blind := &blindTo{names: []string{concept}}
		e.database().AddQueryHook(blind)
		blind.while.Store(true)
		held, err = holds()
		assert.False(t, held, concept)
		assert.Error(t, err, "%s: whoever listens hears of it", concept)
		_, err = e.Execute(request(e, signIn), `builtin myPermissions()`)
		assert.ErrorContains(t, err, CodeAccessUnavailable, concept)
		assert.ErrorContains(t, err, "try again", concept)
		_, read := e.standingFingerprint(request(e, signIn))
		assert.False(t, read, "%s: there is no key for an answer", concept)
		blind.while.Store(false)
	}
	seedAuthorityFixture(t, e, conceptTeamRole, "seer", map[string]any{"name": "Seer", "permissions": "first/see", "active": true})
	held, err = holds()
	assert.False(t, held)
	assert.Error(t, err, "a row that says something else than a list")
}

// The key of a kept answer goes by what the roles give, and not by which they are.
func TestTheKeyOfAnAnswerSaysWhatTheRolesGive(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	for _, person := range []string{"member", "developer-a"} {
		changePerson(t, e, person, `{place: "member"}`)
	}
	key := func(person string) string {
		t.Helper()
		term, read := e.standingFingerprint(request(e, signedInOn(t, e, person)))
		require.True(t, read)
		return term
	}
	nothing := key("member")
	setRole(t, e, "one", "One", true, "first/see")
	setRole(t, e, "two", "Two", true, "first/see")
	giveRole(t, e, "member", "one", true)
	one := key("member")
	assert.NotEqual(t, nothing, one)
	giveRole(t, e, "stranger", "two", true)
	assert.Equal(t, one, key("stranger"), "two roles that give the same")
	setTick(t, e, "developer-a", "first/see", true)
	assert.Equal(t, one, key("developer-a"), "a tick for the same")
	setRole(t, e, "one", "One", true, "first/publish", "first/see")
	assert.NotEqual(t, one, key("member"), "the role was changed")
	setRole(t, e, "one", "One", false, "first/see")
	assert.Equal(t, nothing, key("member"), "the role was deleted")
}

// Whoever was the Owner has no old role, as they have no old tick.
func TestAHandOverEndsTheOldRolesOfWhoeverWasTheOwner(t *testing.T) {
	e, _ := ownerFixture(t, "")
	firstApp(t)
	setRole(t, e, "seer", "Seer", true, "first/see")
	giveRole(t, e, "operator", "seer", true)
	placesDecide(t, e)
	handOn(t, e, "instance", "operator", "recipient")
	standing, err := e.StandingOf(context.Background(), "operator")
	require.NoError(t, err)
	assert.Equal(t, auth.Standing{Place: auth.PlaceMember, Roles: []string{"Stays"}}, standing, "the role that the new Owner named")

	rows, err := authorityRows(context.Background(), e.database(), conceptIdentityAuditEvent)
	require.NoError(t, err)
	var said []any
	for _, row := range rows {
		if entry := accountRowPayload(row); entry["action"] == "person_roles_changed" && len(entry["detail"].(map[string]any)["taken"].([]any)) > 0 {
			said = append(said, entry["targetId"], entry["actorUserId"], entry["detail"])
		}
	}
	assert.Equal(t, []any{"operator", userRef("recipient"), map[string]any{
		"userId": "operator", "given": []any{}, "taken": []any{map[string]any{"roleId": "seer", "name": "Seer"}},
		"gained": []any{}, "lost": []any{}, "actorPlace": "owner",
	}}, said)
}
