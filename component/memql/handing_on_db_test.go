package memql

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// teamToHandOn is an Owner with three people whom they brought in and one from before that was
// kept, and the ids of two roles. "member" has a role and a permission of their own.
func teamToHandOn(t *testing.T) (e, other *MemQLEngine, reads, publishes string) {
	t.Helper()
	e, other, reads, publishes = teamWithoutManager(t)
	newMember(t, e, "ada", "primary-owner", reads)
	newMember(t, e, "bo", "primary-owner", reads)
	newMember(t, e, "early", "", reads)
	return e, other, reads, publishes
}

// withManager makes somebody the Manager, who brought in "cy" and "di".
func withManager(t *testing.T, e *MemQLEngine, person, role string) {
	t.Helper()
	newMember(t, e, person, "primary-owner", role)
	giveRole(t, e, person, role, false)
	changePerson(t, e, person, `{place: "manager"}`)
	newMember(t, e, "cy", person, role)
	newMember(t, e, "di", person, role)
}

// handsTo has the Owner send the invitation to somebody of the team.
func handsTo(e *MemQLEngine, to string, team ...string) error {
	_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "primary-owner", Action: "invite", Scope: "instance", Email: to + "@example.test", Subject: to, Digest: "key", Team: team})
	return err
}

// answersIt is whom it goes to accepting it, with an answer to what they saw.
func answersIt(e *MemQLEngine, to string, answer HandOverAnswer) error {
	is, err := e.CheckHandOver(context.Background(), "key", nil)
	if err != nil {
		return err
	}
	answer.Revision = is.Revision
	_, err = e.Ownership(context.Background(), OwnershipRequest{Actor: to, Action: "accept", Digest: "key", Answer: &answer})
	return err
}

// answersToo is an acceptance with an answer where one is asked for: the former Owner is a member
// with one role, and the Manager stays.
func answersToo(t *testing.T, e *MemQLEngine, r OwnershipRequest) OwnershipRequest {
	t.Helper()
	if !auth.PlacesDecide() || r.Action != "accept" {
		return r
	}
	seedAuthorityFixture(t, e, conceptTeamRole, "stays", map[string]any{"name": "Stays", "permissions": []string{}, "active": true})
	is, err := e.CheckHandOver(context.Background(), r.Digest, nil)
	if !OwnershipRefused(err) {
		require.NoError(t, err)
	}
	r.Answer = &HandOverAnswer{Revision: is.Revision, Former: AfterHandOver{Is: BecomesMember, Roles: []string{"stays"}}, Manager: AfterHandOver{Is: BecomesManager}}
	return r
}

func broughtIn(t *testing.T, e *MemQLEngine, by string) (people []string) {
	t.Helper()
	team, err := e.readTeam(context.Background())
	require.NoError(t, err)
	for _, one := range team.byName() {
		if one.BroughtIn == by && one.Standing.Place == auth.PlaceMember {
			people = append(people, one.ID)
		}
	}
	return people
}

func stillActive(rows []memorynodes.MemoryNode) (ids []string) {
	for _, row := range rows {
		if accountRowPayload(row)["active"] == true {
			ids = append(ids, row.ID)
		}
	}
	return ids
}

func placeOf(t *testing.T, e *MemQLEngine, person string) (auth.Place, []string, []string) {
	t.Helper()
	is, err := e.PersonsTicks(context.Background(), person)
	require.NoError(t, err)
	return is.Standing.Place, roleIDs(is.Roles), namesOf(is.Ticks)
}

// THE NEW OWNER SAYS WHAT BECOMES OF THE FORMER ONE: the Manager, a member with a role, or gone.
// Their team are those whom they ticked, and only as the Manager. Everybody else stays with the
// instance.
func TestTheNewOwnerSaysWhatBecomesOfTheFormerOne(t *testing.T) {
	for name, is := range map[string]struct {
		becomes Becomes
		own     []string // brought in by the former Owner afterwards
	}{
		"the Manager":          {BecomesManager, []string{"ada"}},
		"a member with a role": {BecomesMember, nil},
		"not on the team":      {BecomesNobody, nil},
	} {
		t.Run(name, func(t *testing.T) {
			e, other, reads, _ := teamToHandOn(t)
			ctx := context.Background()
			sales(t)
			setTick(t, e, "primary-owner", "sold/money", true)
			before := storedUserPayload(t, e, "primary-owner")
			require.NoError(t, handsTo(e, "member", "ada"))
			seen, err := other.CheckHandOver(ctx, "key", nil)
			require.NoError(t, err)
			require.Equal(t, []any{"primary-owner", "", 1, "ada"}, []any{seen.Former.ID, seen.Manager.ID, len(seen.Team), seen.Team[0].ID})
			require.Len(t, seen.Roles, 2)
			answer := HandOverAnswer{Former: AfterHandOver{Is: is.becomes}}
			if is.becomes == BecomesMember {
				answer.Former.Roles = []string{reads}
			}
			require.NoError(t, answersIt(other, "member", answer))

			owners, named := whoOwns(t, e)
			require.Equal(t, []any{[]string{"member"}, "member"}, []any{owners, named})
			place, roles, ticks := placeOf(t, e, "primary-owner")
			require.Equal(t, is.becomes.place(), place)
			require.ElementsMatch(t, answer.Former.Roles, roles)
			require.Empty(t, ticks, "the money ends too")
			row := storedUserPayload(t, e, "primary-owner")
			require.NotEqual(t, before["revocationEpoch"], row["revocationEpoch"], "they sign in anew")
			require.Equal(t, is.becomes == BecomesNobody, stringFromAny(row["removedAt"]) != "")
			require.ElementsMatch(t, is.own, broughtIn(t, e, "primary-owner"))
			require.Subset(t, broughtIn(t, e, "member"), []string{"bo"})
			require.Equal(t, "", stringFromAny(storedUserPayload(t, e, "early")["broughtInBy"]))
			for _, one := range []string{"ada", "bo", "early"} {
				place, roles, _ := placeOf(t, e, one)
				require.Equal(t, []any{auth.PlaceMember, []string{reads}}, []any{place, roles}, one)
			}
			entry := logged(t, e, "ownership_accept")
			require.Len(t, entry, 1)
			require.Equal(t, string(is.becomes), entry[0]["detail"].(map[string]any)["former"])
		})
	}
}

// Without an answer to everything that is asked nothing is handed on.
func TestNobodyTakesOverWithoutAnAnswer(t *testing.T) {
	e, _, reads, _ := teamToHandOn(t)
	ctx := context.Background()
	withManager(t, e, "boss", reads)
	require.NoError(t, handsTo(e, "member", "ada", "bo"))
	stays, goes := AfterHandOver{Is: BecomesManager}, AfterHandOver{Is: BecomesNobody}
	versions := allRowVersions(t, e)
	_, err := e.Ownership(ctx, OwnershipRequest{Actor: "member", Action: "accept", Digest: "key"})
	refusedWith(t, "handover_answer_missing", err)
	for code, answer := range map[string]HandOverAnswer{
		"handover_answer_missing":  {Manager: stays},
		"handover_manager_missing": {Former: goes},
		"manager_there":            {Former: stays, Manager: stays},
		"role_missing":             {Former: AfterHandOver{Is: BecomesMember}, Manager: stays},
		"removal_not_brought_in":   {Former: goes, Manager: AfterHandOver{Is: BecomesNobody, Keep: []string{"ada"}}},
	} {
		refusedWith(t, code, answersIt(e, "member", answer), code)
		is, err := e.CheckHandOver(ctx, "key", nil)
		require.NoError(t, err)
		answer.Revision = is.Revision
		_, err = e.CheckHandOver(ctx, "key", &answer)
		refusedWith(t, code, err, "said before a passkey is touched")
	}
	require.Error(t, answersIt(e, "member", HandOverAnswer{Former: AfterHandOver{Is: BecomesMember, Roles: []string{"none-such"}}, Manager: stays}))
	require.Error(t, answersIt(e, "member", HandOverAnswer{Former: AfterHandOver{Is: "owner"}, Manager: stays}))
	require.Equal(t, versions, allRowVersions(t, e))

	// What they saw has to be so still.
	for name, changes := range map[string]func(){
		"a role changed":         func() { teamRole(t, e, "primary-owner", "Another", "first/see") },
		"one of the team left":   func() { _, err := removes(e, "primary-owner", "bo", nil); require.NoError(t, err) },
		"the Manager is another": func() { changePerson(t, e, "boss", `{displayName: "Another name"}`) },
	} {
		is, err := e.CheckHandOver(ctx, "key", nil)
		require.NoError(t, err, name)
		changes()
		_, err = e.Ownership(ctx, OwnershipRequest{Actor: "member", Action: "accept", Digest: "key", Answer: &HandOverAnswer{Revision: is.Revision, Former: goes, Manager: stays}})
		refusedWith(t, "roles_look_again", err, name)
	}
	owners, _ := whoOwns(t, e)
	require.Equal(t, []string{"primary-owner"}, owners)
	require.NoError(t, answersIt(e, "member", HandOverAnswer{Former: goes, Manager: stays}))
}

// WHERE THERE IS A MANAGER, ONE OF THE TWO IS IT AFTERWARDS, or nobody. Whom a Manager brought in
// who stops goes as when the Owner has them stop.
func TestOneOfTwoIsTheManagerAfterAHandOver(t *testing.T) {
	const manager, member, none = BecomesManager, BecomesMember, BecomesNobody
	for name, is := range map[string]struct {
		former, boss Becomes
		keep         []string
		managers     []string
		leaves, gone []string
	}{
		"the Manager stays":                       {former: member, boss: manager, managers: []string{"boss"}},
		"the former Owner instead":                {former: manager, boss: member, managers: []string{"primary-owner"}, leaves: []string{"cy", "di"}},
		"the former Owner, and one of theirs too": {former: manager, boss: none, keep: []string{"cy"}, managers: []string{"primary-owner"}, gone: []string{"di"}},
		"neither": {former: none, boss: member, keep: []string{"cy", "di"}},
	} {
		t.Run(name, func(t *testing.T) {
			e, _, reads, _ := teamToHandOn(t)
			withManager(t, e, "boss", reads)
			require.NoError(t, handsTo(e, "member", "ada"))
			seen, err := e.CheckHandOver(context.Background(), "key", nil)
			require.NoError(t, err)
			require.Equal(t, []any{"boss", 2}, []any{seen.Manager.ID, len(seen.BroughtIn)})
			after := func(place Becomes) (is AfterHandOver) {
				if is.Is = place; place == member {
					is.Roles = []string{reads}
				}
				return is
			}
			answer := HandOverAnswer{Former: after(is.former), Manager: after(is.boss)}
			answer.Manager.Keep = is.keep
			require.NoError(t, answersIt(e, "member", answer))
			owners, _ := whoOwns(t, e)
			require.Equal(t, []string{"member"}, owners)
			require.Equal(t, is.managers, managersOf(t, e))
			for person, want := range map[string]Becomes{"primary-owner": is.former, "boss": is.boss} {
				place, roles, _ := placeOf(t, e, person)
				require.Equal(t, want.place(), place, person)
				require.Equal(t, want == member, len(roles) == 1, person)
			}
			for _, one := range []string{"cy", "di"} {
				row := storedUserPayload(t, e, one)
				require.Equal(t, len(is.leaves) > 0, stringFromAny(row["leavesAt"]) != "", one)
				require.Equal(t, len(is.gone) > 0 && one == is.gone[0], stringFromAny(row["removedAt"]) != "", one)
			}
			if is.boss == manager {
				require.ElementsMatch(t, []string{"cy", "di"}, broughtIn(t, e, "boss"))
			}
			for _, one := range is.keep {
				require.Contains(t, broughtIn(t, e, "member"), one)
			}
		})
	}
}

// The Manager can be the one to whom it goes. Then nobody is asked about, and the former Owner
// may be the Manager. NOTHING OF THE PLACE BEFORE COMES BACK when the new Owner hands it on.
func TestTheNewOwnerHasNothingOfTheirPlaceBefore(t *testing.T) {
	t.Run("a member", func(t *testing.T) {
		e, _, _, publishes := teamToHandOn(t)
		changePerson(t, e, "member", `{leavesAt: "2020-01-01T00:00:00Z", broughtInBy: "stranger"}`)
		require.NoError(t, handsTo(e, "member"))
		require.NoError(t, answersIt(e, "member", HandOverAnswer{Former: AfterHandOver{Is: BecomesManager}}))
		row := storedUserPayload(t, e, "member")
		require.Equal(t, []any{"owner", nil, ""}, []any{row["role"], row["place"], row["leavesAt"]})
		team, err := e.readTeam(context.Background())
		require.NoError(t, err)
		for _, kind := range [][]string{stillActive(team.rows["member"].roles), stillActive(team.rows["member"].ticks)} {
			require.Empty(t, kind)
		}
		_, err = e.Ownership(context.Background(), OwnershipRequest{Actor: "member", Action: "invite", Scope: "instance", Email: "primary-owner@example.test", Subject: "primary-owner", Digest: "key"})
		require.NoError(t, err)
		require.NoError(t, answersIt(e, "primary-owner", HandOverAnswer{Former: AfterHandOver{Is: BecomesMember, Roles: []string{publishes}}}))
		place, roles, ticks := placeOf(t, e, "member")
		require.Equal(t, []any{auth.PlaceMember, []string{publishes}, 0}, []any{place, roles, len(ticks)})
		require.Empty(t, managersOf(t, e))
	})
	t.Run("the Manager", func(t *testing.T) {
		e, _, reads, _ := teamToHandOn(t)
		withManager(t, e, "boss", reads)
		require.NoError(t, handsTo(e, "boss", "ada"))
		seen, err := e.CheckHandOver(context.Background(), "key", nil)
		require.NoError(t, err)
		require.Empty(t, seen.Manager.ID)
		require.Empty(t, seen.BroughtIn)
		require.NoError(t, answersIt(e, "boss", HandOverAnswer{Former: AfterHandOver{Is: BecomesManager}}))
		require.Equal(t, []string{"primary-owner"}, managersOf(t, e))
		require.Subset(t, broughtIn(t, e, "boss"), []string{"cy", "di", "bo", "member"})
		require.Equal(t, []string{"ada"}, broughtIn(t, e, "primary-owner"))
	})
}

// The Owner ticks who is their own team among the members, and it is part of what they send.
func TestTheOwnerTicksTheirOwnTeam(t *testing.T) {
	e, _, reads, _ := teamToHandOn(t)
	withManager(t, e, "boss", reads)
	versions := allRowVersions(t, e)
	for _, one := range []string{"nobody", "primary-owner", "member", "boss"} {
		refusedWith(t, "handover_own_team", handsTo(e, "member", "ada", one), one)
		_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "primary-owner", Action: "settings", Email: "member@example.test", Team: []string{one}})
		refusedWith(t, "handover_own_team", err, "said before a passkey is touched")
	}
	require.Equal(t, versions, allRowVersions(t, e))
	require.NoError(t, handsTo(e, "member", "bo", "ada", userRef("bo"), "cy"))
	is, err := e.CheckHandOver(context.Background(), "key", nil)
	require.NoError(t, err)
	require.Len(t, is.Team, 3)
	_, err = e.CheckHandOver(context.Background(), "another", nil)
	require.ErrorIs(t, err, errOwnership)
}

// A hand-over that fails while it writes what was chosen changes nothing.
func TestAChoiceThatIsNotStoredHandsNothingOn(t *testing.T) {
	e, _, reads, _ := teamToHandOn(t)
	withManager(t, e, "boss", reads)
	require.NoError(t, handsTo(e, "member", "ada"))
	answer := HandOverAnswer{Former: AfterHandOver{Is: BecomesManager}, Manager: AfterHandOver{Is: BecomesMember, Roles: []string{reads}, Keep: []string{"cy"}}}
	store := func(statement string) {
		t.Helper()
		_, err := e.database().ExecContext(context.Background(), statement)
		require.NoError(t, err)
	}
	store("CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the store failed''; END'")
	for _, at := range []string{
		`NEW.id LIKE '%:primary-owner' AND NEW.payload->>'place' = 'manager'`,
		`NEW.id LIKE '%:boss' AND NEW.payload->>'place' = 'member'`,
		`NEW.concept = 'v1:rbac:personSet' AND NEW.payload->>'userId' LIKE '%boss' AND NEW.payload->>'active' = 'true'`,
		`NEW.id LIKE '%:ada'`, `NEW.id LIKE '%:bo'`, `NEW.id LIKE '%:di'`,
	} {
		store(`CREATE TRIGGER fails BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (` + at + `) EXECUTE FUNCTION fails()`)
		versions := allRowVersions(t, e)
		err := answersIt(e, "member", answer)
		require.ErrorContains(t, err, "the store failed", at)
		require.False(t, OwnershipRefused(err))
		require.Equal(t, versions, allRowVersions(t, e), at)
		store(`DROP TRIGGER fails ON "MemoryNodes"`)
	}
	require.NoError(t, answersIt(e, "member", answer))
}

// Whoever is named Manager while a hand-over waits for its answer is asked about then.
func TestAManagerWhoCameMeanwhileIsAskedAbout(t *testing.T) {
	e, other, _, _ := teamToHandOn(t)
	require.NoError(t, handsTo(e, "ada"))
	require.NoError(t, offers(e, "member@example.test", "place"))
	is, err := e.CheckHandOver(context.Background(), "key", nil)
	require.NoError(t, err)
	answers := make(chan error, 2)
	go func() { answers <- accepts(other, "place", "members") }()
	go func() {
		_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "ada", Action: "accept", Digest: "key", Answer: &HandOverAnswer{Revision: is.Revision, Former: AfterHandOver{Is: BecomesManager}}})
		answers <- err
	}()
	a, b := <-answers, <-answers
	require.True(t, (a == nil) != (b == nil), "%v, %v", a, b)
	require.Len(t, managersOf(t, e), 1)
	owners, _ := whoOwns(t, e)
	require.Len(t, owners, 1)
}

// WHOEVER HANDED THE INSTANCE ON TAKES NOBODY WITH THEM who is not of their own team, also those
// whom they invited before.
func TestTheTeamStaysWhenTheFormerOwnerLeaves(t *testing.T) {
	e, _, reads, _ := teamToHandOn(t)
	ctx := context.Background()
	changePerson(t, e, "primary-owner", `{leavesAt: "2020-01-01T00:00:00Z"}`)
	seedInvitationBy(t, e, "invited", "primary-owner", "pending", reads)
	require.NoError(t, handsTo(e, "member"))
	require.NoError(t, answersIt(e, "member", HandOverAnswer{Former: AfterHandOver{Is: BecomesManager}}))
	require.Equal(t, "", storedUserPayload(t, e, "primary-owner")["leavesAt"])
	require.NoError(t, e.LetIn(ctx, Arrival{UserID: "invited", DisplayName: "Invited", Email: "invited@example.test", Invitation: "invited"}))
	is, err := e.CheckLeaving(ctx, "primary-owner")
	require.NoError(t, err)
	require.Empty(t, is.BroughtIn)
	_, err = e.LeaveTeam(ctx, "primary-owner", is.Revision)
	require.NoError(t, err)
	for _, one := range []string{"ada", "bo", "invited"} {
		row := storedUserPayload(t, e, one)
		require.Equal(t, []any{"member", "member", ""}, []any{row["broughtInBy"], row["place"], stringFromAny(row["leavesAt"])}, one)
	}
}

// Whom the Owner ticked is the former Owner's team, also where the Manager who stops had brought
// them in: then nobody has seven days. Whom the new Owner did not keep goes all the same.
func TestTheOwnTeamAndAManagerWhoStops(t *testing.T) {
	for name, is := range map[string]struct {
		keep []string
		gone bool
	}{"nothing said of them": {nil, false}, "kept": {[]string{"cy"}, false}, "left out": {[]string{"di"}, true}} {
		t.Run(name, func(t *testing.T) {
			e, _, reads, _ := teamToHandOn(t)
			withManager(t, e, "boss", reads)
			require.NoError(t, handsTo(e, "member", "cy"))
			require.NoError(t, answersIt(e, "member", HandOverAnswer{Former: AfterHandOver{Is: BecomesManager}, Manager: AfterHandOver{Is: BecomesNobody, Keep: is.keep}}))
			row := storedUserPayload(t, e, "cy")
			require.Equal(t, is.gone, stringFromAny(row["removedAt"]) != "")
			require.Equal(t, "", stringFromAny(row["leavesAt"]))
			if is.gone {
				require.Empty(t, broughtIn(t, e, "primary-owner"))
			} else {
				require.Equal(t, []string{"cy"}, broughtIn(t, e, "primary-owner"))
			}
			require.Equal(t, is.keep == nil, stringFromAny(storedUserPayload(t, e, "di")["leavesAt"]) != "", "the other one, who is nobody's own team")
		})
	}
}

// A former Owner who is gone has nothing left: their invitations and their recovery key end, and
// the client account that was theirs is the new Owner's.
func TestAFormerOwnerWhoIsGoneHasNothingLeft(t *testing.T) {
	e, _, reads, _ := teamToHandOn(t)
	client, found, err := authorityRow(context.Background(), e.database(), conceptAccount, "client")
	require.NoError(t, err)
	require.True(t, found)
	account := accountRowPayload(client)
	account["ownerUserId"] = userRef("primary-owner")
	seedAuthorityFixture(t, e, conceptAccount, "client", account)
	seedInvitationBy(t, e, "invited", "primary-owner", "pending", reads)
	seedRecoveryKey(t, e, "primary-owner", "the-key", nil)
	require.NoError(t, handsTo(e, "member", "ada"))
	require.NoError(t, answersIt(e, "member", HandOverAnswer{Former: AfterHandOver{Is: BecomesNobody}}))
	require.Equal(t, []any{false, "dismissed"}, []any{shownRow(t, e, conceptIdentityInvitation, "invited")["active"], shownRow(t, e, conceptIdentityInvitation, "invited")["status"]})
	require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, "the-key")["active"])
	require.Equal(t, "member", BareShortId(stringFromAny(shownRow(t, e, conceptAccount, "client")["ownerUserId"])))
	require.NotEmpty(t, storedUserPayload(t, e, "primary-owner")["removedAt"])
	require.Subset(t, broughtIn(t, e, "member"), []string{"ada", "bo"})
}

// Whoever accepts sees what goes on through each of the people whose access they can end, and
// that it is so still when they confirm.
func TestWhoeverAcceptsSeesWhatGoesOn(t *testing.T) {
	e, _, reads, _ := teamToHandOn(t)
	ctx := context.Background()
	withManager(t, e, "boss", reads)
	require.NoError(t, handsTo(e, "member"))
	things, unread := map[string][]GoesOn{"cy": {{Kind: "website", ID: "w"}}}, error(nil)
	RegisterGoesOn("first", func(_ context.Context, _ *sql.DB, people []string) (map[string][]GoesOn, error) {
		assert.ElementsMatch(t, []string{"primary-owner", "boss", "cy", "di"}, people)
		return things, unread
	})
	t.Cleanup(func() { UnregisterGoesOn("first") })
	goes := AfterHandOver{Is: BecomesNobody}
	is, err := e.CheckHandOver(ctx, "key", nil)
	require.NoError(t, err)
	require.Equal(t, map[string][]GoesOn{"cy": {{App: "first", Kind: "website", ID: "w"}}}, is.GoesOn)
	accepts := func() error {
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: "member", Action: "accept", Digest: "key", Answer: &HandOverAnswer{Revision: is.Revision, Former: goes, Manager: goes}})
		return err
	}
	unread = errors.New("the app is away")
	require.ErrorContains(t, accepts(), "the app is away")
	unread, things = nil, map[string][]GoesOn{"primary-owner": {{Kind: "website", ID: "w"}}}
	refusedWith(t, "roles_look_again", accepts())
	owners, _ := whoOwns(t, e)
	require.Equal(t, []string{"primary-owner"}, owners)
	require.NoError(t, answersIt(e, "member", HandOverAnswer{Former: goes, Manager: goes}))
}
