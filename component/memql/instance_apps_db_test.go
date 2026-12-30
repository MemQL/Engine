package memql

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// theseBundles is a license that names these and no other.
type theseBundles map[string]bool

func (b theseBundles) Names(bundle string) bool { return b[bundle] }
func (theseBundles) Settled() bool              { return true }

// byLicense declares an app of a test again, as one that is by license in a bundle.
func byLicense(t *testing.T, app, bundle string) {
	t.Helper()
	for _, declared := range auth.Permissions() {
		if declared.App == app {
			auth.UnregisterPermissions(app)
			auth.RegisterPermissions(app, auth.Licensed, declared.Permissions...)
			auth.RegisterBundle(bundle, app)
			auth.RegisterAppFolder("parcels", "stamps") // the kind of the tests that points at a letter
			t.Cleanup(func() { auth.UnregisterBundle(bundle); auth.UnregisterAppFolder("stamps") })
			return
		}
	}
	t.Fatalf("%s is not declared", app)
}

func licenseNames(t *testing.T, bundles ...string) {
	t.Helper()
	these := theseBundles{}
	for _, bundle := range bundles {
		these[bundle] = true
	}
	t.Cleanup(auth.SetInstanceLicense(these, false))
}

func assertNotLicensed(t *testing.T, err error, what string) {
	t.Helper()
	assert.ErrorIs(t, err, ErrNotLicensed, what)
}

// Without the app nobody reads or changes a row of it, whichever way they come, and the Owner
// neither. What is stored stays, and is there again with the app.
func TestAnAppThatTheInstanceHasNotIsClosedToEverybody(t *testing.T) {
	a, s := newPlacesApp(t)
	e := a.MemQLEngine
	for _, id := range []string{"one", "two"} {
		seedRowIn(t, e, actionLetter, id, "ownerUserId", userRef("primary-owner"), "self", map[string]any{"text": "x"})
	}
	for _, person := range []string{"primary-owner", "manager", "ticked", "member"} {
		seedAuthorityFixture(t, e, placeStamp, person, map[string]any{"ownerUserId": userRef(person), "letterId": actionLetter + ":one"})
	}
	byLicense(t, "letters", "post")
	who := signInsOf(t, a, "primary-owner", "manager", "ticked", "member")
	delete(who, "stranger")
	along := func(ctx context.Context, person string) map[string]bool {
		return idsVisibleTo(t, e, ctx, fmt.Sprintf(`withDepth(concept==%q && id==%q, 1)`, placeStamp, placeStamp+":"+person))
	}

	licenseNames(t, "somethingElse")
	for person, signIn := range who {
		ctx := func() context.Context { return request(e, signIn) }
		for _, statement := range []string{
			`builtin lettersLook()`, `builtin lettersSend()`, `logic lettersRound(of: 1)`, // a right of the app
			`mutation writeLetter(id: "new", text: "x")`,
			`mutation jotLetter(id: "new", text: "x")`, `mutation changeletter(id: "one", text: "y")`, // no right at all
			`mutation keepNote(id: "new", text: "x")`, // somebody's own, in a kind that only its folder says is the app's
			fmt.Sprintf(`insert(%q, id="raw", payload={text: "x", ownerUserId: %q, accountId: "self"})`, actionLetter, person),
			`query lettersAll()`, rawRead(actionLetter), rawRead(actionNote),
			fmt.Sprintf(`concept==%q && id==%q`, actionLetter, actionLetter+":one"),
		} {
			_, err := e.Execute(ctx(), statement)
			assertNotLicensed(t, err, person+": "+statement)
		}
		assert.False(t, along(ctx(), person)["one"], "%s, along a relationship", person)
		assert.False(t, e.OrganizationCapable(ctx(), "self", auth.VerbRead, "app:letters"), person)
		for _, id := range []string{"one", "two"} {
			row, found, err := authorityRow(context.Background(), e.database(), actionLetter, id)
			require.NoError(t, err)
			require.True(t, found)
			ac, _ := auth.AccessFromContext(signIn)
			stream := a.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), signIn))
			assert.Equal(t, SubscriptionDeny, AdmitSubscriptionRow(stream, ac, row.Concept, row.ID, row.Payload), "%s, a live update", person)
			s.rows = func() []memorynodes.MemoryNode { return []memorynodes.MemoryNode{row} }
			res, err := e.Execute(ctx(), `builtin stampsShow()`)
			require.NoError(t, err)
			assert.Empty(t, MaterializeRows(res), "%s, a builtin's answer", person)
			may, err := e.PersonMayReadRow(request(e, who["manager"]), person, actionLetter, id, map[string]any{"ownerUserId": userRef(person), "accountId": "self"})
			require.NoError(t, err)
			assert.False(t, may, "%s, asked about by another", person)
		}
		assert.True(t, e.readableKind(ctx(), actionLetter).always(false), "%s, what the database is asked for", person)
	}
	// The account's tools read and move rows of any kind themselves.
	_, err := e.MoveAccountRows(request(e, who["primary-owner"]), e.database(), MoveRequest{Rows: []AccountRowRef{{Concept: actionLetter, ID: "one"}}, To: "self", Preview: true})
	assertNotLicensed(t, err, "a move")
	// Work in the Owner's name is theirs, and is asked as they are.
	_, err = e.Execute(auth.ContextWithUserActor(context.Background(), "primary-owner"), rawRead(actionLetter))
	assertNotLicensed(t, err, "work in the Owner's name")

	// What is of another app, or of none, is as it was.
	_, err = e.Execute(a.as(t, "ticked"), rawRead(actionParcel))
	require.NoError(t, err, "a kind of an app that is there")
	holders, err := e.HoldersOf(systemActorContext(context.Background()), "letters", "send")
	require.NoError(t, err)
	assert.Empty(t, holders)
	// The server's own work that is in nobody's name asks for itself.
	server := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	assert.Len(t, idsVisibleTo(t, e, server, rawRead(actionLetter)), 2)
	require.NoError(t, a.runs(server, `mutation changeletter(id: "two", text: "from the server")`))

	licenseNames(t, "post")
	for person, signIn := range who {
		assertSees(t, person+", with the app again", waysToRead(t, a, s, signIn, actionLetter, "one", "two"), "one", "two")
		assert.True(t, along(request(e, signIn), person)["one"], person)
	}
	require.NoError(t, a.makes(a.as(t, "ticked"), "writeLetter", "after"), "the ticks waited")
}

// The app is asked for before the permission, so that nobody is sent to ask for a permission
// that would not help.
// WHOEVER LEFT IS TOLD THAT THEY HAVE NO PLACE, and not which apps there are, also where the work
// is done in their name.
func TestWhoeverLeftIsNotToldOfTheApps(t *testing.T) {
	a, _ := newPlacesApp(t)
	e := a.MemQLEngine
	byLicense(t, "letters", "post")
	licenseNames(t, "somethingElse")
	who := signInsOf(t, a, "member")
	changePerson(t, e, "ticked", `{active: false, removedAt: "2026-01-01T00:00:00Z"}`)
	inTheirName := func(person string) context.Context { return auth.ContextWithUserActor(context.Background(), person) }
	for what, ctx := range map[string]context.Context{"signed in": request(e, who["stranger"]), "suspended": inTheirName("stranger"), "gone": inTheirName("ticked")} {
		for _, statement := range []string{rawRead(actionLetter), `query lettersAll()`, `mutation keepNote(id: "new", text: "x")`} {
			_, err := e.Execute(ctx, statement)
			assert.ErrorIs(t, err, ErrNoPlace, "%s: %s", what, statement)
		}
		assert.ErrorIs(t, RefuseOffKind(ctx, actionLetter), ErrNoPlace, what)
	}
	assertNotLicensed(t, RefuseOffKind(inTheirName("member"), actionLetter), "a member")
}

func TestTheAppIsAskedForBeforeThePermission(t *testing.T) {
	a := newLettersApp(t)
	byLicense(t, "letters", "post")
	licenseNames(t)
	assertNotLicensed(t, a.runs(a.as(t, "bare"), `builtin lettersSend()`), "without the permission")
	licenseNames(t, "post")
	require.ErrorIs(t, a.runs(a.as(t, "bare"), `builtin lettersSend()`), ErrCapabilityNotHeld)
	auth.SetInstanceLicense(theseBundles{}, true)
	require.ErrorIs(t, a.runs(a.as(t, "bare"), `builtin lettersSend()`), ErrCapabilityNotHeld, "a node that only tells")
	require.NoError(t, a.runs(a.as(t, "primary-owner"), `builtin lettersSend()`))
	require.NoError(t, a.makes(a.as(t, "primary-owner"), "jotLetter", "told"))
}

// A builtin that is open by place states a right that not everything of it takes: what it shows can be
// of another app, which is there. Its handler asks, and so whoever has a place gets as far as that.
func TestWhatIsOpenByPlaceAsksForTheAppItself(t *testing.T) {
	a := newLettersApp(t)
	byLicense(t, "letters", "post")
	opensByPlace(t, "letters.lettersLook")
	licenseNames(t, "somethingElse")
	for _, person := range []string{"primary-owner", "bare"} {
		require.NoError(t, a.runs(a.as(t, person), `builtin lettersLook()`), person)
		signIn, _ := auth.AccessFromContext(signedInOn(t, a.MemQLEngine, person))
		_, offered := a.DiscoverableFunction(request(a.MemQLEngine, discoveryPerson(person, signIn.Role, "self")), "lettersLook")
		assert.True(t, offered, person)
		assertNotLicensed(t, a.runs(a.as(t, person), `builtin lettersSend()`), person)
		assert.False(t, a.OrganizationCapable(a.as(t, person), "self", auth.VerbRead, "app:letters"), "%s has no right by it", person)
	}
}

// An answer that was kept while the app was there is given to nobody without it, and the other
// way round.
func TestAKeptAnswerGoesByTheAppsThatAreThere(t *testing.T) {
	a, _ := newPlacesApp(t)
	e := a.MemQLEngine
	seedRowIn(t, e, actionLetter, "one", "ownerUserId", userRef("primary-owner"), "self", map[string]any{"text": "x"})
	seedAuthorityFixture(t, e, placeStamp, "stamp", map[string]any{"ownerUserId": userRef("primary-owner"), "letterId": actionLetter + ":one"})
	byLicense(t, "letters", "post")
	signIn := signedInOn(t, e, "primary-owner")
	sees := func() bool {
		seen := idsVisibleTo(t, e, request(e, signIn), fmt.Sprintf(`withDepth(concept==%q, 1)`, placeStamp))
		require.True(t, seen["stamp"])
		e.cache.cache.Wait()
		return seen["one"]
	}
	for range 2 {
		licenseNames(t, "post")
		assert.True(t, sees())
		hits := e.cache.Stats().Hits
		assert.True(t, sees())
		assert.Equal(t, 1, int(e.cache.Stats().Hits-hits), "it was kept")
		licenseNames(t)
		assert.False(t, sees())
	}
}

// Whoever is removed while an app is closed has nothing of it when it comes back, and work in their
// name is refused before and after. The Owner still sees what the person had there.
func TestWhoeverIsRemovedWhileAnAppIsClosedDoesNotComeBackWithIt(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	seedRowIn(t, e, actionLetter, "one", "ownerUserId", userRef("ticked"), "self", map[string]any{"text": "x"})
	byLicense(t, "letters", "post")
	theirs := func() error {
		work := auth.ContextWithUserActor(context.Background(), "ticked")
		for _, statement := range []string{`builtin lettersSend()`, `mutation changeletter(id: "one", text: "y")`} {
			if _, err := e.Execute(work, statement); err == nil {
				return nil
			}
		}
		res, err := e.Execute(work, rawRead(actionLetter))
		if err == nil && len(MaterializeRows(res)) > 0 {
			return nil
		}
		return assert.AnError
	}
	licenseNames(t, "post")
	require.NoError(t, theirs())

	licenseNames(t)
	signIn := signedInOn(t, e, "ticked")
	assertNotLicensed(t, a.runs(auth.ContextWithUserActor(context.Background(), "ticked"), `builtin lettersSend()`), "work of somebody on the team")
	is, err := removes(e, "primary-owner", "ticked", nil)
	require.NoError(t, err)
	assert.Contains(t, is.Ticks, "letters/send")
	require.Error(t, theirs(), "closed, and they are gone")
	err = a.runs(auth.ContextWithUserActor(context.Background(), "ticked"), `builtin lettersSend()`)
	require.ErrorIs(t, err, ErrCapabilityNotHeld)
	require.NotErrorIs(t, err, ErrNotLicensed, "whoever has no place is told nothing of the apps")

	licenseNames(t, "post")
	require.Error(t, theirs(), "the app is back, and they are not")
	require.Error(t, a.runs(request(e, signIn), `builtin lettersSend()`))
	auth.SetInstanceLicense(theseBundles{}, true)
	require.Error(t, theirs(), "a node that only tells")
}
