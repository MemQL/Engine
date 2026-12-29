package memql

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// placesDecide turns the switch on for the rest of the test and has e answer what a
// person holds.
func placesDecide(t *testing.T, e *MemQLEngine) {
	t.Helper()
	restoreGrantResolution(t)
	standings := auth.InstalledStandingSource()
	t.Cleanup(func() { auth.SetStandingSource(standings) })
	e.InstallGrantResolution()
	t.Cleanup(auth.SetPlacesDecide(true))
}

// firstApp declares two permissions of the app "first": to see it, and to publish.
func firstApp(t *testing.T) {
	t.Helper()
	one := func(id, needs, verb, resource string) auth.Permission {
		return auth.Permission{ID: id, Says: id, For: auth.ForTeam, Money: auth.NotMoney, Needs: needs, Opens: []auth.VerbResource{{Verb: verb, Resource: resource}}}
	}
	t.Cleanup(func() { auth.UnregisterPermissions("first") })
	auth.RegisterPermissions("first", auth.Own,
		one("see", "", auth.VerbRead, "app:first"),
		one("publish", "see", auth.VerbExecute, "app:first/publish"))
}

// setTick gives a person a permission or takes it away, as the server writes it.
func setTick(t *testing.T, e *MemQLEngine, person, permission string, active bool) {
	t.Helper()
	_, err := e.Execute(groupSeedCtx(), fmt.Sprintf(`mutation writeTick(tickId: %s, userId: %s, permission: %s, givenBy: "primary-owner", active: %t)`,
		langparser.QuoteString(auth.TickRowID(person, permission)), langparser.QuoteString(BareShortId(person)), langparser.QuoteString(permission), active))
	require.NoError(t, err)
}

// changePerson writes fields of a person's row, as the server does.
func changePerson(t *testing.T, e *MemQLEngine, person, fields string) {
	t.Helper()
	_, err := e.Execute(groupSeedCtx(), fmt.Sprintf(`mutation updateUser(userId: %s, payload: %s)`, langparser.QuoteString(conceptIdentityUser+":"+BareShortId(person)), fields))
	require.NoError(t, err)
}

// signInOn is the person's own sign-in as a node makes it: their row read through e.
// limits are more claims of the token.
func signInOn(t *testing.T, e *MemQLEngine, person string, limits map[string]any) (context.Context, error) {
	t.Helper()
	claims := map[string]any{"sub": conceptIdentityUser + ":" + BareShortId(person)}
	for claim, value := range limits {
		claims[claim] = value
	}
	ac, err := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(ctx context.Context, query string) (any, error) {
		res, err := e.Execute(ctx, query)
		if err != nil {
			return nil, err
		}
		return res.OutputPayload(), nil
	}), nil).LoadFromClaims(context.Background(), claims)
	if err != nil {
		return nil, err
	}
	ctx := auth.ContextWithToken(auth.ContextWithClaims(context.Background(), claims), auth.BuildTokenInfo(claims))
	return auth.ContextWithAccess(ctx, ac), nil
}

// signedInOn is signInOn of somebody who is let in.
func signedInOn(t *testing.T, e *MemQLEngine, person string) context.Context {
	t.Helper()
	ctx, err := signInOn(t, e, person, nil)
	require.NoError(t, err)
	return ctx
}

// request is one request on an open sign-in.
func request(e *MemQLEngine, signIn context.Context) context.Context {
	return auth.ContextWithGrantMemo(contextWithAccountScopeMemo(signIn, e))
}

func TestATickIsReadAtTheNextRequest(t *testing.T) {
	a, b, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, a)
	changePerson(t, a, "member", `{place: "member"}`)
	signIn := signedInOn(t, a, "member")
	publishes := func(e *MemQLEngine) bool {
		auth.SetStandingSource(e)
		ctx := request(e, signIn)
		subject, ok := auth.SubjectFromContext(ctx)
		require.True(t, ok)
		return auth.CapableFor(ctx, subject, auth.VerbExecute, "app:first/publish")
	}
	both := func(want bool, when string) {
		t.Helper()
		assert.Equal(t, want, publishes(a), "%s, where it was written", when)
		assert.Equal(t, want, publishes(b), "%s, on the other node", when)
	}

	both(false, "nothing is ticked")
	setTick(t, a, "member", "first/publish", true)
	both(false, "without the permission that it needs")
	setTick(t, a, "member", "first/see", true)
	both(true, "both are ticked")
	setTick(t, a, conceptIdentityUser+":member", "first/publish", false)
	both(false, "one is taken away")
	setTick(t, a, "member", "first/publish", true)
	both(true, "it is given again")

	standing, err := b.StandingOf(context.Background(), conceptIdentityUser+":member")
	require.NoError(t, err)
	assert.Equal(t, auth.Standing{Place: auth.PlaceMember, Ticks: []string{"first/publish", "first/see"}}, standing)
	changePerson(t, a, "member", `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	both(false, "the person is suspended")
}

func TestAStandingIsReadFromTheNewestRows(t *testing.T) {
	a, _, _ := boundaryFixture(t)
	placesDecide(t, a)
	ctx := context.Background()

	standing, err := a.StandingOf(ctx, "nobody")
	require.NoError(t, err)
	assert.Equal(t, auth.Standing{}, standing, "somebody who is not stored")
	changePerson(t, a, "member", `{place: "member"}`)

	// A tick that does not say that it is active, and one of somebody else, give nothing. A
	// row that names the person by the long spelling of their id is theirs too.
	seedAuthorityFixture(t, a, conceptRbacTick, "unsaid", map[string]any{"userId": "member", "permission": "first/unsaid"})
	seedAuthorityFixture(t, a, conceptRbacTick, "word", map[string]any{"userId": "member", "permission": "first/word", "active": "true"})
	seedAuthorityFixture(t, a, conceptRbacTick, "other", map[string]any{"userId": "stranger", "permission": "first/other", "active": true})
	seedAuthorityFixture(t, a, conceptRbacTick, "long", map[string]any{"userId": conceptIdentityUser + ":member", "permission": "first/long", "active": true})
	standing, err = a.StandingOf(ctx, " member ")
	require.NoError(t, err)
	assert.Equal(t, auth.Standing{Place: auth.PlaceMember, Ticks: []string{"first/long"}}, standing)

	broken := &MemQLEngine{db: closedDatabase(t)}
	_, err = broken.StandingOf(ctx, "member")
	require.Error(t, err, "a person who cannot be read")
	auth.SetStandingSource(broken)
	hearing, failures := auth.ContextWithReadFailures(ctx)
	assert.False(t, auth.CapableFor(hearing, auth.Subject{UserId: "primary-owner", Role: auth.RoleOwner}, auth.VerbRead, auth.ResourceData))
	assert.Error(t, failures.Err(), "whoever refuses hears that it could not be read")
}

func TestAKeptAnswerGoesByTheTicks(t *testing.T) {
	mountBoundaryReads(t)
	RegisterOrganizationOwned(catalogBoard, "app:first")
	t.Cleanup(func() { UnregisterOrganizationOwned(catalogBoard) })
	e, _, _ := boundaryFixture(t)
	firstApp(t)
	seedRowIn(t, e, catalogBoard, "inside", "ownerUserId", userRef("client-owner"), "self", map[string]any{"title": "inside", "status": "live"})
	placesDecide(t, e)
	for _, person := range []string{"member", "developer-a"} {
		changePerson(t, e, person, `{place: "member"}`)
	}
	setTick(t, e, "member", "first/see", true)
	ticked, unticked := signedInOn(t, e, "member"), signedInOn(t, e, "developer-a")
	reads := func(signIn context.Context) bool {
		t.Helper()
		rows, refused := answered(e, request(e, signIn), `query boardsAll()`)
		require.False(t, refused, "%v", rows)
		return rows[catalogBoard+":inside"] != ""
	}

	for _, tickedFirst := range []bool{true, false} {
		e.InvalidateCacheForConcept(catalogBoard)
		for range 2 {
			if tickedFirst {
				assert.True(t, reads(ticked))
			}
			assert.False(t, reads(unticked))
			assert.True(t, reads(ticked))
		}
	}
	hits := e.cache.Stats().Hits
	assert.True(t, reads(ticked))
	assert.Greater(t, e.cache.Stats().Hits, hits, "the answer is one that was kept")

	// The same person asks the same again, and what is ticked for them has changed.
	setTick(t, e, "member", "first/see", false)
	assert.False(t, reads(ticked), "after it was taken away")
	setTick(t, e, "developer-a", "first/see", true)
	assert.True(t, reads(unticked), "after it was given")
}

func TestTheKeyOfAnAnswerSaysTheStanding(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	setTick(t, e, "member", "first/see", true)
	setTick(t, e, "member", "first/publish", true)
	member, other := signedInOn(t, e, "member"), signedInOn(t, e, "developer-a")
	badge, err := signInOn(t, e, "member", map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "reader"})
	require.NoError(t, err)
	off, read := e.standingFingerprint(request(e, member))
	assert.True(t, read)
	assert.Empty(t, off, "places do not decide")

	placesDecide(t, e)
	term := func(ctx context.Context) string {
		t.Helper()
		term, read := e.standingFingerprint(request(e, ctx))
		assert.True(t, read)
		return term
	}
	before := term(member)
	assert.NotEmpty(t, before)
	assert.Equal(t, before, term(member))
	assert.NotEqual(t, before, term(other), "two members with different ticks")
	assert.NotEqual(t, before, term(badge), "the same person with a badge")
	// It is on every plan, also on one over a kind that is open to everybody.
	key := func() string {
		plan := &QueryPlan{Root: conceptCmp("v1:rbac:role"), BoundConcept: "v1:rbac:role"}
		return e.planCacheSignature(request(e, member), plan, kindReach{names: []string{"v1:rbac:role"}})
	}
	kept := key()
	assert.Equal(t, kept, key())
	setTick(t, e, "member", "first/publish", false)
	assert.NotEqual(t, before, term(member), "a tick was taken away")
	assert.NotEqual(t, kept, key(), "an answer from before is not given after it")
	assert.Empty(t, term(auth.ContextWithSystemActor(context.Background(), "standing-test")), "nobody's place decides about the server's own work")
}

func TestAChangedPlaceEndsWhatIsOpen(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	changePerson(t, e, "member", `{place: "member"}`)
	epoch := func() int64 {
		n, _ := intWithOkFromAny(storedVersionOf(t, e, conceptIdentityUser, "member")["revocationEpoch"])
		return int64(n)
	}
	revision := func() string {
		t.Helper()
		// The caller hands over the role that the row stores.
		value, err := e.AccessRevision(context.Background(), "member", "viewer", epoch())
		require.NoError(t, err)
		return value
	}
	atFirst, revisionAtFirst := epoch(), revision()
	assert.Equal(t, revisionAtFirst, revision())

	setTick(t, e, "member", "first/see", true)
	assert.Equal(t, atFirst, epoch(), "a tick ends nothing")
	ticked := revision()
	assert.NotEqual(t, revisionAtFirst, ticked, "a tick is a change of what they may do")

	changePerson(t, e, "member", `{place: "manager"}`)
	assert.Equal(t, atFirst+1, epoch())
	assert.NotEqual(t, ticked, revision())
	changePerson(t, e, "member", `{place: "manager", firstName: "M"}`)
	assert.Equal(t, atFirst+1, epoch(), "the same place again")
	changePerson(t, e, "member", `{place: "member"}`)
	assert.Equal(t, atFirst+2, epoch())
	changePerson(t, e, "member", `{role: "user"}`)
	assert.Equal(t, atFirst+3, epoch(), "a change of the role, as before")

	auth.SetStandingSource(&MemQLEngine{db: closedDatabase(t)})
	_, err := (&MemQLEngine{db: closedDatabase(t)}).AccessRevision(context.Background(), "member", "viewer", 0)
	require.Error(t, err, "a person who cannot be read has no revision")
}

func TestTheSignInKnowsThePlace(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	changePerson(t, e, "member", `{place: "manager"}`)
	for person, want := range map[string]auth.Role{"primary-owner": auth.RoleOwner, "member": auth.RoleManager, "stranger": auth.RoleMember} {
		ctx := signedInOn(t, e, person)
		ac, _ := auth.AccessFromContext(ctx)
		assert.Equal(t, want, ac.Role, person)
		standing, err := e.StandingOf(ctx, person)
		require.NoError(t, err)
		assert.Equal(t, auth.Standing{Place: auth.Place(want)}, standing, person)

		badge, err := signInOn(t, e, person, map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "manager"})
		require.NoError(t, err)
		ac, _ = auth.AccessFromContext(badge)
		assert.Equal(t, auth.RoleMember, ac.Role, "%s's badge", person)
		standing, err = e.StandingOf(badge, person)
		require.NoError(t, err)
		assert.Equal(t, auth.Standing{Place: auth.Place(want), Badge: true}, standing, "%s's badge", person)
	}
	changePerson(t, e, "stranger", `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	_, err := signInOn(t, e, "stranger", nil)
	require.ErrorIs(t, err, auth.ErrUserNotProvisioned, "somebody who is suspended")
}

// The rules of the accounts and of the ranks judge a person by the same place: a suspension
// takes nothing off whom they stand over, and a badge is a member's.
func TestAPlaceCountsInAnAccountAndAmongTheRanks(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	seedAuthorityFixture(t, e, conceptIdentityUser, "member", map[string]any{"displayName": "M", "primaryEmail": "member@example.test",
		"role": "viewer", "place": "manager", "active": false, "suspendedAt": "2026-01-01T00:00:00Z"})
	seedAuthorityFixture(t, e, conceptIdentityUser, "stranger", map[string]any{"displayName": "S", "primaryEmail": "stranger@example.test",
		"role": "viewer", "place": "manager", "active": true})
	ctx := context.Background()

	roles, err := e.principalRoles(ctx)
	require.NoError(t, err)
	assert.Equal(t, "manager", roles[conceptIdentityUser+":member"])
	for _, anyState := range []bool{false, true} {
		role, found, err := e.storedRoleOf(ctx, "member", anyState)
		require.NoError(t, err)
		assert.Equal(t, anyState, found)
		assert.Equal(t, anyState, role == auth.RoleManager)
	}

	state, err := loadAccountAccess(ctx, e.database(), "self")
	require.NoError(t, err)
	assert.False(t, state.operator("member"))
	as, err := state.asIfActive("member")
	require.NoError(t, err)
	assert.True(t, as.operator("member"), "whose place is whose to take away")
	assert.False(t, issuerMayPlace(mustLoadAccess(t, e, "client"), "member"), "an invitation of a suspended manager places nobody")

	assert.True(t, state.operator("stranger"))
	badge, err := signInOn(t, e, "stranger", map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "manager"})
	require.NoError(t, err)
	asker, err := state.asker(badge, "stranger", "primary-owner")
	require.NoError(t, err)
	assert.False(t, asker.in.operator("stranger"), "with a badge")
	badge, err = signInOn(t, e, "primary-owner", map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "manager"})
	require.NoError(t, err)
	asker, err = state.asker(badge, "primary-owner", "primary-owner")
	require.NoError(t, err)
	assert.False(t, asker.in.clusterOwner("primary-owner"), "with a badge")
}

func mustLoadAccess(t *testing.T, e *MemQLEngine, account string) *accountAccessState {
	t.Helper()
	state, err := loadAccountAccess(context.Background(), e.database(), account)
	require.NoError(t, err)
	return state
}

func TestTheVersionBeforeStillReadsThePerson(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	changePerson(t, e, "stranger", `{place: "manager"}`)
	stored := storedVersionOf(t, e, conceptIdentityUser, "stranger")
	require.Equal(t, "manager", stored["place"])
	require.Equal(t, "viewer", stored["role"])
	ac, _ := auth.AccessFromContext(signedInOn(t, e, "stranger"))
	assert.Equal(t, auth.Role("viewer"), ac.Role)
	staff, err := e.readStoredPrimaryStaff(context.Background(), "stranger")
	require.NoError(t, err)
	assert.False(t, staff)

	placesDecide(t, e)
	staff, err = e.readStoredPrimaryStaff(context.Background(), "stranger")
	require.NoError(t, err)
	assert.True(t, staff, "a manager is of the primary staff where places decide")
}

func TestATickIsWrittenByTheServerAlone(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	setTick(t, e, "stranger", "first/see", true)
	tick := auth.TickRowID("stranger", "first/see")
	placesDecide(t, e)
	changePerson(t, e, "member", `{place: "manager"}`)
	for _, person := range []string{"primary-owner", "member", "stranger"} {
		ctx := signedInOn(t, e, person)
		for what, statement := range map[string]string{
			"a new tick":        fmt.Sprintf(`insert(%q, id="mine", payload={"userId": %q, "permission": "first/publish", "active": true})`, conceptRbacTick, person),
			"a stored tick":     fmt.Sprintf(`insert(%q, id=%q, payload={"active": false})`, conceptRbacTick, tick),
			"its mutation":      fmt.Sprintf(`mutation writeTick(tickId: "mine", userId: %q, permission: "first/publish", active: true)`, person),
			"their own place":   fmt.Sprintf(`insert(%q, id=%q, payload={"place": "manager"})`, conceptIdentityUser, person),
			"a person's place":  fmt.Sprintf(`insert(%q, id="developer-b", payload={"place": "manager"})`, conceptIdentityUser),
			"a new manager":     fmt.Sprintf(`insert(%q, id="new", payload={"displayName": "N", "primaryEmail": "n@example.test", "active": true, "place": "manager"})`, conceptIdentityUser),
			"the place by name": `mutation updateUser(userId: "developer-b", payload: {place: "manager"})`,
		} {
			_, err := e.Execute(request(e, ctx), statement)
			require.Error(t, err, "%s writes %s", person, what)
			assert.Regexp(t, "@serverWritten|is server-only", err.Error(), "%s writes %s", person, what)
		}
	}
	assert.Nil(t, storedVersionOf(t, e, conceptRbacTick, "mine"))
	assert.Equal(t, true, storedVersionOf(t, e, conceptRbacTick, tick)["active"])
	assert.Nil(t, storedVersionOf(t, e, conceptIdentityUser, "developer-b")["place"])
	assert.Nil(t, storedVersionOf(t, e, conceptIdentityUser, "new"))

	_, err := e.Execute(groupSeedCtx(), `mutation updateUser(userId: "developer-b", payload: {place: "boss"})`)
	assert.Error(t, err, "a word that is no place")
}

// Who the owner is, the role alone says, and there is one. A place on their row counts for
// nothing, and no place makes somebody else the owner.
func TestTheRoleAloneSaysWhoTheOwnerIs(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	ctx := context.Background()
	_, err := e.Execute(groupSeedCtx(), `mutation updateUser(userId: "member", payload: {place: "owner"})`)
	require.ErrorContains(t, err, "place", "it is no place that is stored")
	_, err = e.Execute(groupSeedCtx(), `mutation updateUser(userId: "member", payload: {role: "owner"})`)
	require.ErrorContains(t, err, "account_single_owner")
	_, err = e.Execute(groupSeedCtx(), `mutation updateUser(userId: "primary-owner", payload: {role: "viewer"})`)
	require.ErrorContains(t, err, "account_owner_required")

	changePerson(t, e, "primary-owner", `{place: "manager"}`)
	seedAuthorityFixture(t, e, conceptIdentityUser, "stranger", map[string]any{
		"displayName": "S", "primaryEmail": "stranger@example.test", "role": "viewer", "place": "owner", "active": true})
	owners, err := activePrimaryOwners(ctx, e.database())
	require.NoError(t, err)
	assert.Equal(t, []string{"primary-owner"}, owners)
	for person, want := range map[string]auth.Place{"primary-owner": auth.PlaceOwner, "stranger": auth.PlaceNone} {
		standing, err := e.StandingOf(ctx, person)
		require.NoError(t, err)
		assert.Equal(t, want, standing.Place, person)
	}
	_, err = e.Execute(groupSeedCtx(), `mutation updateUser(userId: "primary-owner", payload: {active: false})`)
	require.ErrorIs(t, err, ErrLastOwnerDeletion, "the row that says the place owner is no other owner")
}

func TestAHandOverLeavesAMemberAndAnOwner(t *testing.T) {
	e, _ := ownerFixture(t, "")
	changePerson(t, e, "recipient", `{place: "manager"}`)
	changePerson(t, e, "operator", `{place: "manager"}`)
	placesDecide(t, e)
	handOn(t, e, "instance", "operator", "recipient")
	for person, want := range map[string]struct {
		role   string
		place  auth.Place
		stored any
	}{"operator": {"viewer", auth.PlaceMember, "member"}, "recipient": {"owner", auth.PlaceOwner, nil}} {
		stored := storedVersionOf(t, e, conceptIdentityUser, person)
		assert.Equal(t, want.role, stored["role"], person)
		assert.Equal(t, want.stored, stored["place"], person)
		assert.Equal(t, want.place, auth.PlaceOf(stored), person)
	}
}

// How high somebody stands goes by their place. A role of the instance's own that has the
// name of one says nothing of it, wherever the catalog puts it. The table is about how two
// people compare (resolveRankScope). Whose rows that opens is less, and stands at the end.
func TestTheRanksOfThePlacesAreTheirOwn(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	changePerson(t, e, "stranger", `{place: "manager"}`)
	changePerson(t, e, "developer-a", `{place: "manager"}`)
	e.rbacCatalog.Store(buildRbacCatalog(roleNodes(
		roleRow{id: "member", slug: "member", rank: 300, active: true},
		roleRow{id: "manager", slug: "manager", rank: 10, active: true},
		roleRow{id: "viewer", slug: "viewer", rank: 50, active: true},
		roleRow{id: "clerk", slug: "clerk", rank: 60, active: true},
		roleRow{id: "admin", slug: "admin", rank: 200, active: true},
		roleRow{id: "developer", slug: "developer", rank: 300, active: true},
	), nil))
	owner, manager, member := signedInOn(t, e, "primary-owner"), signedInOn(t, e, "stranger"), signedInOn(t, e, "member")

	for floor, admits := range map[string][3]bool{
		"viewer": {true, true, true}, "user": {true, true, true}, "member": {}, "clerk": {}, "manager": {},
		"admin": {true, true, false}, "developer": {true, true, false}, "owner": {true, false, false},
	} {
		for i, signIn := range []context.Context{owner, manager, member} {
			ctx := request(e, signIn)
			ac, _ := auth.AccessFromContext(ctx)
			err := e.refuseBelowRequiredRank(ctx, &Function{RequiresRank: floor}, "desk.notes")
			assert.Equal(t, admits[i], err == nil, "%s calls what asks for %q: %v", ac.Role, floor, err)
			assert.Equal(t, admits[i], e.readFloorAdmits(ctx, floor), "%s reads what is shown from %q up", ac.Role, floor)
		}
	}

	for _, c := range []struct {
		who                 string
		signIn              context.Context
		rank                int
		readsNot, writesNot []string
		reads, writes       []string
	}{
		{who: "manager", signIn: manager, rank: 200, reads: []string{"stranger", "developer-a", "member"}, readsNot: []string{"primary-owner"},
			writes: []string{"stranger", "member"}, writesNot: []string{"developer-a", "primary-owner"}},
		{who: "member", signIn: member, rank: 50, reads: []string{"member", "developer-b"}, readsNot: []string{"stranger", "primary-owner"},
			writes: []string{"member"}, writesNot: []string{"developer-b", "stranger", "primary-owner"}},
	} {
		scope := e.resolveRankScope(request(e, c.signIn))
		assert.Equal(t, c.rank, scope.actorRank, c.who)
		for _, person := range c.reads {
			assert.True(t, scope.admitsRead(person), "the %s reads what %s has", c.who, person)
		}
		for _, person := range c.readsNot {
			assert.False(t, scope.admitsRead(person), "the %s reads what %s has", c.who, person)
		}
		for _, person := range c.writes {
			assert.True(t, scope.admitsWrite(person), "the %s writes what %s has", c.who, person)
		}
		for _, person := range c.writesNot {
			assert.False(t, scope.admitsWrite(person), "the %s writes what %s has", c.who, person)
		}
		own := e.rankScopeFor(request(e, c.signIn))
		self, _ := auth.AccessFromContext(c.signIn)
		for _, person := range append(append([]string{}, c.reads...), c.readsNot...) {
			assert.Equal(t, BareShortId(self.UserId) == person, own.admitsRead(person), "a read shows the %s the rows of %s by rank", c.who, person)
			assert.Equal(t, BareShortId(self.UserId) == person, own.admitsWrite(person), "a write lets the %s at the rows of %s by rank", c.who, person)
		}
	}
}

func TestEverybodyNewIsStoredAsAViewer(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	create := func(ctx context.Context, person, role string) error {
		_, err := e.Execute(ctx, fmt.Sprintf(`mutation createUser(userId: %q, displayName: "N", primaryEmail: "%s@example.test"%s)`, person, person, role))
		return err
	}
	require.NoError(t, create(groupSeedCtx(), "before", `, role: "developer"`))
	assert.Equal(t, "developer", storedUserPayload(t, e, "before")["role"], "places do not decide")

	placesDecide(t, e)
	firstApp(t)
	reads := fmt.Sprintf(`, roleIds: [%q]`, teamRole(t, e, "primary-owner", "Reads", "first/see"))
	changePerson(t, e, "stranger", `{place: "manager"}`)
	owner, manager := signedInOn(t, e, "primary-owner"), signedInOn(t, e, "stranger")
	for person, by := range map[string]context.Context{"by-owner": request(e, owner), "by-manager": request(e, manager)} {
		for i, role := range []string{"", `, role: "developer"`, `, role: "user"`, `, role: "support-lead"`} {
			id := fmt.Sprintf("%s-%d", person, i)
			if role != "" {
				require.Error(t, create(by, id, role+reads), "%s gives a role that is none where places decide", id)
				continue
			}
			require.NoError(t, create(by, id, role+reads), id)
			stored := storedUserPayload(t, e, id)
			assert.Equal(t, "viewer", stored["role"], id)
			assert.Equal(t, auth.PlaceMember, auth.PlaceOf(stored), id)
		}
		require.Error(t, create(by, person+"-owner", `, role: "owner"`), "a second owner")
	}

	// The server's own code has no role to give, so it adds nobody.
	raw := func(id, role string) error {
		_, err := e.Execute(groupSeedCtx(), fmt.Sprintf(`insert(%q, id=%q, payload={"displayName": "R", "primaryEmail": "%s@example.test", "active": true, "role": %q})`, conceptIdentityUser, id, id, role))
		return err
	}
	for id, err := range map[string]error{
		"by-server":       create(groupSeedCtx(), "by-server", ""),
		"by-server-roles": create(groupSeedCtx(), "by-server-roles", reads),
		"raw":             raw("raw", "admin"),
	} {
		var refused *BuiltinRefusal
		require.ErrorAs(t, err, &refused, id)
		assert.Equal(t, "role_missing", refused.Code, id)
		assert.Nil(t, storedVersionOf(t, e, conceptIdentityUser, id), id)
	}
	require.Error(t, raw("second-owner", "owner"))

	// A person who is there keeps what the row says until somebody changes it.
	changePerson(t, e, "before", `{firstName: "B"}`)
	assert.Equal(t, "developer", storedUserPayload(t, e, "before")["role"])
}

func TestAPlacementLeavesTheRoleAlone(t *testing.T) {
	e, _ := placementFixture(t)
	seedPrincipal(t, e, "titled", auth.RoleAdmin)
	installAccountRequiredCatalog(t, nil)
	placesDecide(t, e)
	require.NoError(t, e.PlaceAccountlessPerson(request(e, signedInOn(t, e, "primary-owner")), "titled", "self", auth.AccountDeveloper))
	assert.Equal(t, "admin", storedUserPayload(t, e, "titled")["role"])
	row, found := membershipPayload(t, e, "acct-self", "titled")
	require.True(t, found)
	assert.Equal(t, "active", row["status"])
}

func TestTheIdOfAnotherKindHasNoStanding(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	setTick(t, e, "primary-owner", "first/see", true)
	for id, want := range map[string]auth.Place{"primary-owner": auth.PlaceOwner, " " + userRef("primary-owner"): auth.PlaceOwner,
		"v1:accounts:account:primary-owner": auth.PlaceNone, "": auth.PlaceNone} {
		standing, err := e.StandingOf(context.Background(), id)
		require.NoError(t, err)
		assert.Equal(t, want, standing.Place, "%q", id)
		assert.Equal(t, want == auth.PlaceNone, len(standing.Ticks) == 0, "%q", id)
	}
}

// Whoever's standing cannot be read is given no kept answer, and none of theirs is kept.
func TestAnUnreadStandingKeepsNoAnswer(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	signIn := signedInOn(t, e, "member")
	moves := func() (uint64, error) {
		t.Helper()
		before := e.cache.Stats()
		ctx, failures := auth.ContextWithReadFailures(request(e, signIn))
		_, refused := answered(e, ctx, `query activeRoles()`)
		assert.False(t, refused)
		after := e.cache.Stats()
		return after.Hits + after.Misses + after.KeysAdded - before.Hits - before.Misses - before.KeysAdded, failures.Err()
	}
	asked, err := moves()
	require.NoError(t, err)
	require.NotZero(t, asked, "an answer that is kept")

	blind := &blindTo{names: []string{conceptRbacTick}}
	e.database().AddQueryHook(blind)
	blind.while.Store(true)
	asked, err = moves()
	require.Error(t, err, "whoever listens hears of it")
	assert.Zero(t, asked)
	assert.EqualValues(t, 1, blind.hit.Load(), "it is read once in a request")
	blind.while.Store(false)
	asked, err = moves()
	require.NoError(t, err)
	assert.NotZero(t, asked)
}

// ticksRead counts the reads of a person's ticks.
type ticksRead struct{ n atomic.Int64 }

func (c *ticksRead) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if strings.Contains(q.Query, conceptRbacTick) {
		c.n.Add(1)
	}
	return ctx
}

func (*ticksRead) AfterQuery(context.Context, *bun.QueryEvent) {}

func TestARevisionReadsTheStandingOnce(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	reads := &ticksRead{}
	e.database().AddQueryHook(reads)
	first, err := e.AccessRevision(context.Background(), "member", "viewer", 0)
	require.NoError(t, err)
	assert.EqualValues(t, 1, reads.n.Load())
	// What the request has kept from before is not what the revision is made of.
	ctx := auth.ContextWithGrantMemo(context.Background())
	_, err = e.StandingOf(ctx, "member")
	require.NoError(t, err)
	setTick(t, e, "member", "first/see", true)
	changePerson(t, e, "member", `{place: "manager"}`)
	second, err := e.AccessRevision(ctx, "member", "viewer", 0)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
}

// A client's write of a role is judged by how the person stands, and not by what the row says.
func TestAWrittenRoleIsJudgedByTheStanding(t *testing.T) {
	t.Cleanup(auth.SetPlacesDecide(true))
	ctx := rankActorCtx("a-manager", auth.RoleManager)
	for _, c := range []struct {
		stands  auth.Role
		refused bool
	}{{auth.RoleOwner, true}, {auth.RoleManager, true}, {auth.RoleMember, false}} {
		err := refuseRoleBeyondCaller(ctx, userRef("somebody"), map[string]any{"role": "reader"}, writeMeta{priorExisted: true, priorUserRole: "developer", priorUserStands: c.stands})
		assert.Equal(t, c.refused, err != nil, "%s: %v", c.stands, err)
	}
}
