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

// teamWithoutManager is an Owner with a passkey, a member of theirs with a role, a permission of
// their own and a passkey, and the ids of two roles.
func teamWithoutManager(t *testing.T) (e, other *MemQLEngine, reads, publishes string) {
	t.Helper()
	e, other, _ = boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	reads, publishes = teamRole(t, e, "primary-owner", "Reads", "first/see"), teamRole(t, e, "primary-owner", "Publishes", "first/publish")
	joins(t, e, "member", "primary-owner", reads)
	setTick(t, e, "member", "first/publish", true)
	seedPasskey(t, e, "primary-owner", "owners")
	seedPasskey(t, e, "member", "members")
	return e, other, reads, publishes
}

// offers has the Owner offer the place to an address, as they saw it.
func offers(e *MemQLEngine, email, key string) error {
	ctx := context.Background()
	act := ManagerAct{Actor: "primary-owner", Passkey: "owners", Email: email, NewID: "newcomer", Digest: key}
	is, err := e.CheckOfferManager(ctx, act)
	if err != nil {
		return err
	}
	act.Revision = is.Revision
	return e.OfferManager(ctx, act)
}

// accepts is whoever has the key taking the place, as they saw it.
func accepts(e *MemQLEngine, key, passkey string) error {
	is, err := e.CheckBecomingManager(context.Background(), key)
	if err != nil {
		return err
	}
	act := ManagerAct{Actor: is.Person.ID, Passkey: passkey, Digest: key, Revision: is.Revision}
	if is.New {
		act.Newcomer = &Arrival{UserID: is.Person.ID, DisplayName: "Newcomer", Email: is.Email}
	}
	return e.BecomeManager(context.Background(), act)
}

// stops has the Owner end the Manager's place, as they saw it.
func stops(e *MemQLEngine, keep []string, roles ...string) error {
	is, err := e.CheckStepDown(context.Background(), ManagerAct{Actor: "primary-owner"})
	if err != nil {
		return err
	}
	return e.StepDown(context.Background(), ManagerAct{Actor: "primary-owner", Passkey: "owners", Roles: roles, Keep: keep, Revision: is.Revision})
}

func managersOf(t *testing.T, e *MemQLEngine) (managers []string) {
	t.Helper()
	team, err := e.readTeam(context.Background())
	require.NoError(t, err)
	for _, person := range team.byName() {
		if person.Place == auth.PlaceManager {
			managers = append(managers, person.ID)
		}
	}
	return managers
}

// nextOffer lets the minute between two letters pass.
func nextOffer(t *testing.T, e *MemQLEngine) {
	t.Helper()
	_, err := e.database().ExecContext(context.Background(), `UPDATE identity_ownership SET state = state - 'LastSent' WHERE account_id = 'manager'`)
	require.NoError(t, err)
}

// THE OWNER NAMES A MANAGER among the team. From then on they have neither a role nor a
// permission of their own, nor a way in that somebody else made, and nothing of a day on which
// they were to go.
func TestSomebodyOfTheTeamIsNamedManager(t *testing.T) {
	e, other, _, _ := teamWithoutManager(t)
	ctx := context.Background()
	stillGood := seedAccessOf(t, e, "member")
	changePerson(t, e, "member", fmt.Sprintf(`{leavesAt: %q, broughtInBy: "stranger"}`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)))
	before := storedUserPayload(t, e, "member")
	require.NoError(t, offers(e, "Member@example.test", "key"))
	now, err := other.ManagerNow(ctx, "primary-owner")
	require.NoError(t, err)
	require.Equal(t, []any{"", "member@example.test"}, []any{now.Manager.ID, now.Offered})
	require.WithinDuration(t, time.Now().Add(24*time.Hour), now.Until, time.Minute)
	require.Empty(t, managersOf(t, e), "nobody is one before they accept")

	is, err := other.CheckBecomingManager(ctx, "key")
	require.NoError(t, err)
	require.Equal(t, []any{"member", false, []string{"first/publish"}, 1}, []any{is.Person.ID, is.New, is.Person.Ticks, len(is.Person.Roles)}, "they see what ends")
	require.NoError(t, accepts(other, "key", "members"))

	person, err := e.PersonsTicks(ctx, "member")
	require.NoError(t, err)
	require.Equal(t, []any{auth.PlaceManager, auth.PlaceManager, 0, 0}, []any{person.Place, person.Standing.Place, len(person.Ticks), len(person.Roles)})
	row := storedUserPayload(t, e, "member")
	require.Equal(t, []any{"manager", "", "primary-owner"}, []any{row["place"], row["leavesAt"], row["broughtInBy"]})
	require.Greater(t, row["revocationEpoch"], before["revocationEpoch"], "they sign in anew")
	require.NotContains(t, stillGood(), "badge", "whoever made it has it")
	require.Contains(t, stillGood(), "passkey")
	removed, err := e.RemoveWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Zero(t, removed)
	require.Len(t, logged(t, e, managerInvited), 1)
	require.Len(t, logged(t, e, managerNamed), 1)
	letters := lettersOf(t, e, time.Now())
	require.Len(t, letters, 1, "the Owner hears who accepted")
	require.Equal(t, []string{LetterManagerNamed, "primary-owner@example.test", stringFromAny(row["displayName"])}, []string{letters[0].Kind, letters[0].To, letters[0].Name})
	require.NoError(t, e.SettleIdentityLetter(ctx, letters[0], time.Now()))
	require.Empty(t, lettersOf(t, e, time.Now().Add(time.Hour)))
	require.Len(t, logged(t, e, personRolesChanged), 1)
	require.Len(t, logged(t, e, personPermissionsChanged), 1)
	refusedWith(t, "manager_offer_over", accepts(e, "key", "members"), "it works once")
	now, err = e.ManagerNow(ctx, "primary-owner")
	require.NoError(t, err)
	require.Equal(t, []any{"member", ""}, []any{now.Manager.ID, now.Offered})
}

// Somebody new is the Manager from the first version of their row on.
func TestSomebodyNewIsNamedManager(t *testing.T) {
	e, _, _, _ := teamWithoutManager(t)
	ctx := context.Background()
	require.NoError(t, offers(e, "newcomer@example.test", "key"))
	is, err := e.CheckBecomingManager(ctx, "key")
	require.NoError(t, err)
	require.Equal(t, []any{"newcomer", true, "newcomer@example.test"}, []any{is.Person.ID, is.New, is.Email})
	for name, who := range map[string]*Arrival{
		"nobody":          nil,
		"another person":  {UserID: "somebody", Email: "newcomer@example.test"},
		"another address": {UserID: "newcomer", Email: "somebody@example.test"},
		"an invitation":   {UserID: "newcomer", Email: "newcomer@example.test", Invitation: "some"},
	} {
		refusedWith(t, "manager_offer_over", e.BecomeManager(ctx, ManagerAct{Actor: "newcomer", Passkey: "new", Digest: "key", Revision: is.Revision, Newcomer: who}), name)
	}
	require.ErrorIs(t, accepts(e, "key", "new"), ErrSignInEnded, "their passkey is not there")
	require.Nil(t, storedVersionOf(t, e, conceptIdentityUser, "newcomer"))
	seedPasskey(t, e, "newcomer", "new")
	require.NoError(t, accepts(e, "key", "new"))
	var first string
	require.NoError(t, e.database().QueryRow(`SELECT payload->>'place' FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" LIMIT 1`, userRef("newcomer")).Scan(&first))
	require.Equal(t, "manager", first)
	standing, err := e.StandingOf(ctx, "newcomer")
	require.NoError(t, err)
	require.Equal(t, auth.PlaceManager, standing.Place)
	row := storedUserPayload(t, e, "newcomer")
	require.Equal(t, []any{"any", "primary-owner"}, []any{row["signInPolicy"], row["broughtInBy"]})
}

// An offer is the Owner's, with their passkey, to one person at a time who can be the Manager.
func TestWhoIsOfferedToBeManager(t *testing.T) {
	e, _, reads, _ := teamWithoutManager(t)
	ctx := context.Background()
	for _, person := range []string{"suspended", "removed", "by-link", "of-a-client"} {
		newMember(t, e, person, "primary-owner", reads)
	}
	changePerson(t, e, "suspended", `{active: false, suspendedAt: "2026-12-01T10:00:00Z"}`)
	_, err := removes(e, "primary-owner", "removed", nil)
	require.NoError(t, err)
	seedPlaceIn(t, e, "of-a-client", "acct-self", "self", "removed")
	changePerson(t, e, "by-link", `{letInBy: "a-link"}`)
	address := func(person string) string {
		return stringFromAny(storedUserPayload(t, e, person)["primaryEmail"])
	}
	versions := allRowVersions(t, e)
	for person, code := range map[string]string{
		"suspended": "manager_suspended", "removed": "manager_not_on_team", "of-a-client": "manager_not_on_team", "primary-owner": "manager_own",
	} {
		refusedWith(t, code, offers(e, address(person), "key"), person)
	}
	require.ErrorIs(t, offers(e, address("by-link"), "key"), ErrAddressNotShown)
	is, err := e.CheckOfferManager(ctx, ManagerAct{Actor: "primary-owner", Email: "member@example.test"})
	require.NoError(t, err)
	act := ManagerAct{Actor: "primary-owner", Passkey: "owners", Email: "member@example.test", Digest: "key", Revision: is.Revision}
	for name, tc := range map[string]struct {
		change  func(*ManagerAct)
		code    string
		refusal error
	}{
		"a member":            {change: func(a *ManagerAct) { a.Actor, a.Passkey = "member", "members" }, code: "manager_not_yours"},
		"no address":          {change: func(a *ManagerAct) { a.Email = " " }, code: "manager_address_missing"},
		"another revision":    {change: func(a *ManagerAct) { a.Revision = "another" }, code: "roles_look_again"},
		"no passkey":          {change: func(a *ManagerAct) { a.Passkey = "" }, refusal: ErrSignInEnded},
		"passkey of another":  {change: func(a *ManagerAct) { a.Passkey = "members" }, refusal: ErrSignInEnded},
		"no key":              {change: func(a *ManagerAct) { a.Digest = "" }, code: "manager_offer_over"},
		"somebody without id": {change: func(a *ManagerAct) { a.Email = "nobody@example.test" }, code: "roles_look_again"},
	} {
		tried := act
		tc.change(&tried)
		err := e.OfferManager(ctx, tried)
		if tc.code != "" {
			refusedWith(t, tc.code, err, name)
		} else {
			require.ErrorIs(t, err, tc.refusal, name)
		}
	}
	giveRole(t, e, "member", reads, false)
	refusedWith(t, "roles_look_again", e.OfferManager(ctx, act), "what they have has changed since")
	giveRole(t, e, "member", reads, true)
	require.Empty(t, logged(t, e, managerInvited))
	require.Equal(t, versions+2, allRowVersions(t, e), "nothing but the two of the role")

	require.NoError(t, offers(e, "member@example.test", "key"))
	refusedWith(t, "manager_offer_open", offers(e, "somebody@example.test", "another"))
	refusedWith(t, "manager_not_yours", e.EndManagerOffer(ctx, ManagerAct{Actor: "member"}))
	require.NoError(t, e.EndManagerOffer(ctx, ManagerAct{Actor: "primary-owner"}))
	refusedWith(t, "manager_offer_over", accepts(e, "key", "members"))
	refusedWith(t, "manager_offer_none", e.EndManagerOffer(ctx, ManagerAct{Actor: "primary-owner"}))
	refusedWith(t, "manager_offer_too_soon", offers(e, "member@example.test", "key"))
	nextOffer(t, e)
	changePerson(t, e, "stranger", `{place: "manager"}`)
	refusedWith(t, "manager_there", offers(e, "member@example.test", "key"))
	_, err = e.ManagerNow(ctx, "member")
	refusedWith(t, "manager_not_yours", err)
}

// What ends an offer leaves nothing to accept.
func TestWhatEndsTheOfferToBeManager(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		ends func(t *testing.T, e *MemQLEngine)
		code string
	}{
		"its day": {ends: func(t *testing.T, e *MemQLEngine) {
			_, err := e.database().ExecContext(ctx, `UPDATE identity_ownership SET state = jsonb_set(state, '{Pending,Expires}', '"2026-12-01T10:00:00Z"') WHERE account_id = 'manager'`)
			require.NoError(t, err)
		}},
		"the Owner's passkey is removed": {ends: func(t *testing.T, e *MemQLEngine) {
			seedPasskey(t, e, "primary-owner", "second")
			_, err := e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: "owners", Person: "primary-owner", By: "primary-owner"})
			require.NoError(t, err)
		}},
		"the letter did not go": {ends: func(t *testing.T, e *MemQLEngine) {
			refusedWith(t, "manager_offer_none", e.EndManagerOffer(ctx, ManagerAct{Actor: "primary-owner", Digest: "another"}))
			require.NoError(t, e.EndManagerOffer(ctx, ManagerAct{Actor: "primary-owner", Digest: "key"}))
			require.NoError(t, offers(e, "newcomer@example.test", "next"), "and the next one goes at once")
		}},
		"they are removed": {ends: func(t *testing.T, e *MemQLEngine) {
			_, err := removes(e, "primary-owner", "member", nil)
			require.NoError(t, err)
		}},
		"they are suspended": {code: "manager_suspended", ends: func(t *testing.T, e *MemQLEngine) {
			changePerson(t, e, "member", `{active: false, suspendedAt: "2026-12-01T10:00:00Z"}`)
		}},
		"another address": {ends: func(t *testing.T, e *MemQLEngine) {
			changePerson(t, e, "member", `{primaryEmail: "other@example.test"}`)
		}},
		"another Manager": {code: "manager_there", ends: func(t *testing.T, e *MemQLEngine) { changePerson(t, e, "stranger", `{place: "manager"}`) }},
		"another Owner": {ends: func(t *testing.T, e *MemQLEngine) {
			seedPlaceIn(t, e, "stranger", "acct-self", "self", "active")
			_, err := e.Ownership(ctx, OwnershipRequest{Actor: "primary-owner", Action: "invite", Scope: "instance", Email: "stranger@example.test", Subject: "stranger", Digest: "all"})
			require.NoError(t, err)
			_, err = e.Ownership(ctx, answersToo(t, e, OwnershipRequest{Actor: "stranger", Action: "accept", Digest: "all"}))
			require.NoError(t, err)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e, _, _, _ := teamWithoutManager(t)
			require.NoError(t, offers(e, "member@example.test", "key"))
			tc.ends(t, e)
			if tc.code == "" {
				tc.code = "manager_offer_over"
			}
			refusedWith(t, tc.code, accepts(e, "key", "members"))
			require.NotContains(t, managersOf(t, e), "member")
		})
	}
}

// Whoever accepts saw what ends for them, and touched a passkey of their own.
func TestTheManagerAcceptsWhatTheySaw(t *testing.T) {
	e, _, reads, _ := teamWithoutManager(t)
	ctx := context.Background()
	require.NoError(t, offers(e, "member@example.test", "key"))
	is, err := e.CheckBecomingManager(ctx, "key")
	require.NoError(t, err)
	act := ManagerAct{Actor: "member", Passkey: "members", Digest: "key", Revision: is.Revision}
	for name, tc := range map[string]struct {
		change func(*ManagerAct)
		code   string
	}{
		"another person":        {func(a *ManagerAct) { a.Actor, a.Passkey = "primary-owner", "owners" }, "manager_offer_over"},
		"another key":           {func(a *ManagerAct) { a.Digest = "another" }, "manager_offer_over"},
		"no key":                {func(a *ManagerAct) { a.Digest = "" }, "manager_offer_over"},
		"another revision":      {func(a *ManagerAct) { a.Revision = "another" }, "roles_look_again"},
		"somebody new, as such": {func(a *ManagerAct) { a.Newcomer = &Arrival{UserID: "member", Email: "member@example.test"} }, "manager_offer_over"},
	} {
		tried := act
		tc.change(&tried)
		refusedWith(t, tc.code, e.BecomeManager(ctx, tried), name)
	}
	for _, passkey := range []string{"", "owners"} {
		act.Passkey = passkey
		require.ErrorIs(t, e.BecomeManager(ctx, act), ErrSignInEnded)
	}
	act.Passkey = "members"
	giveRole(t, e, "member", reads, false)
	refusedWith(t, "roles_look_again", e.BecomeManager(ctx, act))
	require.Empty(t, managersOf(t, e))
}

// THERE IS ONE MANAGER, also where two are offered it or accept at the same moment.
func TestTwoAtOnceMakeOneManager(t *testing.T) {
	e, other, _, _ := teamWithoutManager(t)
	both := func(does func(on *MemQLEngine, n int) error) (went int) {
		errs := make(chan error, 2)
		for n, on := range []*MemQLEngine{e, other} {
			go func() { errs <- does(on, n) }()
		}
		for range 2 {
			var no *RoleRefusal
			if err := <-errs; err == nil {
				went++
			} else {
				assert.ErrorAs(t, err, &no)
			}
		}
		return went
	}
	emails, keys := []string{"member@example.test", "newcomer@example.test"}, []string{"a", "b"}
	require.Equal(t, 1, both(func(on *MemQLEngine, n int) error { return offers(on, emails[n], keys[n]) }))
	require.NoError(t, e.EndManagerOffer(context.Background(), ManagerAct{Actor: "primary-owner"}))
	nextOffer(t, e)
	require.NoError(t, offers(e, "member@example.test", "key"))
	require.Equal(t, 1, both(func(on *MemQLEngine, _ int) error { return accepts(on, "key", "members") }))
	require.Equal(t, []string{"member"}, managersOf(t, e))
}

// A MANAGER WHO STOPS stays as a member with the roles that the Owner names and nothing else.
// Whom they brought in has seven days, or what the Owner said.
func TestAManagerStepsDown(t *testing.T) {
	e, _, reads, publishes := teamToLeave(t)
	ctx := context.Background()
	seedPasskey(t, e, "primary-owner", "owners")
	seedPasskey(t, e, "stranger", "strangers")
	newMember(t, e, "helper", "stranger", reads)
	setTick(t, e, "stranger", "first/publish", true)
	seedInvitationBy(t, e, "sent", "stranger", "pending", reads)
	is, err := e.CheckStepDown(ctx, ManagerAct{Actor: "primary-owner"})
	require.NoError(t, err)
	require.Equal(t, []any{"stranger", 2}, []any{is.ID, len(is.BroughtIn)})
	act := ManagerAct{Actor: "primary-owner", Passkey: "owners", Roles: []string{reads}, Revision: is.Revision}
	versions := allRowVersions(t, e)
	for name, tc := range map[string]struct {
		change func(*ManagerAct)
		code   string
	}{
		"by the Manager":   {func(a *ManagerAct) { a.Actor, a.Passkey = "stranger", "strangers" }, "manager_not_yours"},
		"without a role":   {func(a *ManagerAct) { a.Roles = nil }, "role_missing"},
		"an unknown role":  {func(a *ManagerAct) { a.Roles = []string{"not-here"} }, "role_unknown"},
		"another revision": {func(a *ManagerAct) { a.Revision = "another" }, "roles_look_again"},
		"keeps another":    {func(a *ManagerAct) { a.Keep = []string{"primary-owner"} }, "removal_not_brought_in"},
	} {
		tried := act
		tc.change(&tried)
		refusedWith(t, tc.code, e.StepDown(ctx, tried), name)
	}
	for _, passkey := range []string{"", "strangers"} {
		tried := act
		tried.Passkey = passkey
		require.ErrorIs(t, e.StepDown(ctx, tried), ErrSignInEnded)
	}
	require.Equal(t, versions, allRowVersions(t, e))
	setRole(t, e, publishes, "Publishes and more", true, "first/publish")
	refusedWith(t, "roles_look_again", e.StepDown(ctx, act), "a role has changed since")

	epoch := storedUserPayload(t, e, "stranger")["revocationEpoch"]
	require.NoError(t, stops(e, nil, reads))
	now, err := e.PersonsTicks(ctx, "stranger")
	require.NoError(t, err)
	require.Equal(t, []any{auth.PlaceMember, []string{reads}, 0}, []any{now.Standing.Place, roleIDs(now.Roles), len(now.Ticks)})
	row := storedUserPayload(t, e, "stranger")
	require.Greater(t, row["revocationEpoch"], epoch)
	require.Empty(t, row["leavesAt"])
	_, leaving, err := e.PeopleOffTheTeam(ctx)
	require.NoError(t, err)
	require.Len(t, leaving, 2)
	require.Equal(t, "dismissed", storedVersionOf(t, e, conceptIdentityInvitation, "sent")["status"], "what they sent lets nobody in")
	require.Len(t, logged(t, e, managerStopped), 1)
	require.Empty(t, managersOf(t, e))
	refusedWith(t, "manager_none", stops(e, nil, reads))
}

func TestTheOwnerSaysWhoStaysWhenAManagerStops(t *testing.T) {
	e, _, reads, _ := teamToLeave(t)
	seedPasskey(t, e, "primary-owner", "owners")
	newMember(t, e, "helper", "stranger", reads)
	require.NoError(t, stops(e, []string{"helper"}, reads))
	require.Equal(t, "primary-owner", storedUserPayload(t, e, "helper")["broughtInBy"])
	require.NotEmpty(t, storedUserPayload(t, e, "member")["removedAt"])

	// While somebody is suspended nothing of them changes. They are the Manager still.
	changePerson(t, e, "stranger", `{place: "manager", active: false, suspendedAt: "2026-12-01T10:00:00Z"}`)
	refusedWith(t, "manager_suspended", stops(e, nil, reads))
	refusedWith(t, "manager_there", offers(e, "helper@example.test", "key"))

	// But the Owner can take them off the team, and then somebody else can be it.
	is, err := e.CheckStepDown(context.Background(), ManagerAct{Actor: "primary-owner", Remove: true})
	require.NoError(t, err)
	require.NoError(t, e.StepDown(context.Background(), ManagerAct{Actor: "primary-owner", Passkey: "owners", Remove: true, Revision: is.Revision}))
	require.NotEmpty(t, storedUserPayload(t, e, "stranger")["removedAt"])
	require.Empty(t, managersOf(t, e))
	require.NoError(t, offers(e, "helper@example.test", "key"))
}

// sales declares an app with a permission for money, which needs that one sees the app.
func sales(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { auth.UnregisterPermissions("sold") })
	auth.RegisterPermissions("sold", auth.Own,
		auth.Permission{ID: "see", Says: "See what is sold", For: auth.ForTeam, Money: auth.NotMoney, Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:sold"}}},
		auth.Permission{ID: "money", Says: "See the money", For: auth.ForTeam, Money: auth.IsMoney, Needs: "see", Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:sold/money"}}})
}

// THE MONEY ENDS WITH EVERY CHANGE OF PLACE and comes back by nobody but the Owner.
func TestTheMoneyEndsWithThePlace(t *testing.T) {
	e, _, reads, publishes := teamWithoutManager(t)
	ctx := context.Background()
	sales(t)
	holds := func(person string) bool {
		t.Helper()
		standing, err := e.StandingOf(ctx, person)
		require.NoError(t, err)
		return standing.HoldsPermission("sold", "money")
	}
	giveRole(t, e, "member", teamRole(t, e, "primary-owner", "Sells", "sold/see"), true)
	setTick(t, e, "member", "sold/money", true)
	require.True(t, holds("member"))
	require.NoError(t, offers(e, "member@example.test", "key"))
	require.NoError(t, accepts(e, "key", "members"))
	require.False(t, holds("member"), "a member with the money who becomes the Manager")

	setTick(t, e, "member", "sold/money", true)
	require.True(t, holds("member"))
	require.NoError(t, stops(e, nil, reads))
	seedPasskey(t, e, "stranger", "strangers")
	seedPlaceIn(t, e, "stranger", "acct-self", "self", "active")
	giveRole(t, e, "stranger", publishes, true)
	nextOffer(t, e)
	require.NoError(t, offers(e, "stranger@example.test", "next"))
	require.NoError(t, accepts(e, "next", "strangers"))
	setTick(t, e, "member", "sold/see", true)
	require.False(t, holds("member"), "a Manager with the money who became a member, and has what it needs again")
}

// Nothing is stored of a change of the Manager that fails on the way.
func TestAChangeOfTheManagerIsStoredWholeOrNotAtAll(t *testing.T) {
	e, _, reads, _ := teamWithoutManager(t)
	ctx := context.Background()
	database := func(statement string) {
		t.Helper()
		_, err := e.database().ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	database("CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the store failed''; END'")
	fails := func(does func() error, kinds ...string) {
		t.Helper()
		for _, kind := range kinds {
			database(`CREATE TRIGGER fails BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (NEW.concept = '` + kind + `') EXECUTE FUNCTION fails()`)
			versions := allRowVersions(t, e)
			require.ErrorContains(t, does(), "the store failed", kind)
			require.Equal(t, versions, allRowVersions(t, e), kind)
			database(`DROP TRIGGER fails ON "MemoryNodes"`)
		}
	}
	require.NoError(t, offers(e, "member@example.test", "key"))
	becomes := func() error { return accepts(e, "key", "members") }
	fails(becomes, conceptIdentityUser, conceptRbacTick, conceptPersonsRole, conceptIdentityAuditEvent, conceptAccount)
	require.NoError(t, becomes())
	fails(func() error { return stops(e, nil, reads) }, conceptIdentityUser, conceptPersonsRole, conceptIdentityAuditEvent, conceptAccount)
	require.Equal(t, []string{"member"}, managersOf(t, e))
}

// A Manager who left makes room for another one.
func TestAfterAManagerLeftThereCanBeAnother(t *testing.T) {
	e, _, _, _ := teamToLeave(t)
	ctx := context.Background()
	seedPasskey(t, e, "primary-owner", "owners")
	seedPasskey(t, e, "member", "members")
	is, err := e.CheckLeaving(ctx, "stranger")
	require.NoError(t, err)
	_, err = e.LeaveTeam(ctx, "stranger", is.Revision)
	require.NoError(t, err)
	require.NotEmpty(t, storedUserPayload(t, e, "member")["leavesAt"])
	require.NoError(t, offers(e, "member@example.test", "key"))
	require.NoError(t, accepts(e, "key", "members"))
	require.Empty(t, storedUserPayload(t, e, "member")["leavesAt"])
	require.Equal(t, []string{"member"}, managersOf(t, e))
}
