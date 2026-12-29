package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// seedPlaceIn stores a membership of somebody in a group of an account.
func seedPlaceIn(t *testing.T, e *MemQLEngine, person, group, account, status string) {
	t.Helper()
	row := map[string]any{"groupId": conceptIdentityGroup + ":" + group, "userId": userRef(person), "ownerUserId": "", "origin": "added", "status": status}
	if account != "" {
		row["accountId"] = conceptAccount + ":" + account
	}
	seedAuthorityFixture(t, e, conceptIdentityGroupMembership, group+"-"+person, row)
}

// WHO HAS A PLACE. The Owner always is the Owner. A stored place counts until the person is
// taken out of the organization. Without one somebody is a member, unless they were taken out
// or belong to other accounts alone. Every way to ask says the same.
func TestWhoHasAPlace(t *testing.T) {
	e := newTeam(t)
	type in struct{ group, account, status string }
	self, left := in{"acct-self", "self", "active"}, in{"acct-self", "self", "removed"}
	client, leftClient := in{"acct-client", "client", "active"}, in{"acct-client", "client", "removed"}
	for name, one := range map[string]struct {
		role, place string
		in          []in
		want        auth.Place
	}{
		"nowhere":              {want: auth.PlaceMember},
		"here":                 {in: []in{self}, want: auth.PlaceMember},
		"here-and-there":       {in: []in{self, client}, want: auth.PlaceMember},
		"a-group-here":         {in: []in{{"some", "self", "active"}, client}, want: auth.PlaceMember},
		"a-group-of-nobodys":   {in: []in{{"loose", "", "active"}}, want: auth.PlaceMember},
		"there-and-nobodys":    {in: []in{{"loose", "", "active"}, client}},
		"there":                {in: []in{client}},
		"there-by-its-group":   {in: []in{{"acct-client", "", "active"}}},
		"there-before":         {in: []in{leftClient}},
		"there-with-a-title":   {role: "admin", in: []in{client}},
		"left":                 {in: []in{left}},
		"left-with-a-title":    {role: "admin", in: []in{left}},
		"left-but-for-a-group": {in: []in{left, {"some", "self", "active"}}},
		"member":               {place: "member", want: auth.PlaceMember},
		"member-there":         {place: "member", in: []in{client}, want: auth.PlaceMember},
		"member-left":          {place: "member", in: []in{left}},
		"manager":              {place: "manager", want: auth.PlaceManager},
		"manager-there":        {place: "manager", in: []in{client}, want: auth.PlaceManager},
		"manager-left":         {place: "manager", in: []in{left}},
		"another-word":         {place: "admin", in: []in{self}},
	} {
		row := map[string]any{"displayName": name, "primaryEmail": name + "@example.test", "role": "viewer", "active": true}
		if one.role != "" {
			row["role"] = one.role
		}
		if one.place != "" {
			row["place"] = one.place
		}
		seedAuthorityFixture(t, e, conceptIdentityUser, name, row)
		setTick(t, e, name, "settings/automations", true)
		for _, m := range one.in {
			seedPlaceIn(t, e, name, m.group, m.account, m.status)
		}
		standing, err := e.StandingOf(context.Background(), name)
		require.NoError(t, err)
		assert.Equal(t, one.want, standing.Place, name)
		person, err := e.PersonsTicks(context.Background(), name)
		require.NoError(t, err)
		assert.Equal(t, one.want, person.Standing.Place, name)
		assert.Equal(t, one.want == auth.PlaceNone, person.Place == auth.PlaceNone, "%s: %q", name, person.Place)

		all, err := e.readTeam(context.Background())
		require.NoError(t, err)
		assert.Equal(t, one.want, all.people[name].Standing.Place, name)
		team, err := theTeam(t, e, signedInOn(t, e, "primary-owner"))
		require.NoError(t, err)
		assert.Equal(t, one.want != auth.PlaceNone, strings.Contains(team, `"id":"`+name+`"`), "%s in %s", name, team)

		s, err := loadAccountAccess(context.Background(), e.database(), "self")
		require.NoError(t, err)
		assert.Equal(t, one.want != auth.PlaceNone, s.role(name) != "", "%s is %q in the account", name, s.role(name))

		// They sign in as whoever they are, and act as no more than their place.
		ctx, err := signInOn(t, e, name, nil)
		require.NoError(t, err, name)
		ac, _ := auth.AccessFromContext(ctx)
		role := one.want.Role()
		if role == "" {
			role = auth.RoleReader
		}
		assert.Equal(t, role, ac.Role, name)
		accounts, err := e.PersonAccounts(request(e, ctx), name)
		require.NoError(t, err)
		assert.Equal(t, one.want != auth.PlaceNone, len(accounts) == 1, "%s: %v", name, accounts)
		if one.want == auth.PlaceNone {
			_, err = theTeam(t, e, ctx)
			assert.ErrorContains(t, err, "no_place", name)
		}
	}

	// The Owner's memberships say nothing.
	seedPlaceIn(t, e, "primary-owner", "acct-self", "self", "removed")
	seedPlaceIn(t, e, "primary-owner", "acct-client", "client", "active")
	standing, err := e.StandingOf(context.Background(), "primary-owner")
	require.NoError(t, err)
	assert.Equal(t, auth.PlaceOwner, standing.Place)

	// Somebody's place is read in one statement, whatever they are in.
	counter := &statements{}
	e.database().AddQueryHook(counter)
	_, err = e.StandingOf(context.Background(), "here-and-there")
	require.NoError(t, err)
	assert.EqualValues(t, 1, counter.n.Load())
}

// Whoever is let in is stored as a member, and does not come back as more than that. Who is
// taken out ends what they had open, with a stored place and without.
func TestWhoeverIsLetInIsStoredAsAMember(t *testing.T) {
	e := newTeam(t)
	ctx := context.Background()
	require.NoError(t, authtest.FromBefore(func() error {
		_, err := e.Execute(groupSeedCtx(), `mutation createUserOnFirstLogin(userId: "new", displayName: "New", primaryEmail: "new@example.test", role: "admin", internal: false)`)
		return err
	}))
	changePerson(t, e, "new", `{place: "member"}`)
	t.Cleanup(func() {
		_, err := e.database().NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where("id LIKE '%:new'").Exec(ctx)
		assert.NoError(t, err)
	})

	writes := func(person string, remove bool) map[string]any {
		require.NoError(t, e.database().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
			if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
				return err
			}
			s, err := loadAccountAccess(ctx, tx, "self")
			if err != nil {
				return err
			}
			ctx, w := e.newAccountAccessWriter(ctx, tx, s, "primary-owner", accountAuthorityMutation{}, "test")
			return w.writeMember(ctx, "acct-self", person, auth.AccountMember, remove, nil, "added")
		}))
		return storedUserPayload(t, e, person)
	}
	counter := func(row map[string]any) int {
		n, _ := intWithOkFromAny(row["revocationEpoch"])
		return n
	}
	seedPlaceIn(t, e, "t1", "acct-client", "client", "active")
	// Left while the older version ran, with their place still stored.
	seedAuthorityFixture(t, e, conceptIdentityUser, "stale", map[string]any{"displayName": "Stale", "primaryEmail": "stale@example.test", "role": "viewer", "place": "manager", "active": true})
	seedPlaceIn(t, e, "stale", "acct-self", "self", "removed")
	for _, person := range []string{"t1", "t2", "m1", "stale"} {
		was := storedUserPayload(t, e, person)
		if person == "t2" || person == "m1" {
			gone := writes(person, true)
			assert.NotContains(t, gone, "place", person)
			assert.Greater(t, counter(gone), counter(was), person)
			was = gone
		}
		back := writes(person, false)
		assert.Equal(t, "member", back["place"], person)
		assert.Greater(t, counter(back), counter(was), person)
		standing, err := e.StandingOf(ctx, person)
		require.NoError(t, err)
		assert.Equal(t, auth.PlaceMember, standing.Place, person)
		assert.Equal(t, counter(back), counter(writes(person, false)), "%s was in already", person)
	}
	assert.NotContains(t, writes("primary-owner", false), "place")
}

// WHOEVER HANDED THE INSTANCE ON WHILE ROLES DECIDED IS A MEMBER with nothing ticked where places
// decide, as after a hand-over there, whatever else they are in. Taken out later they have no place.
func TestAnOwnerFromBeforeIsAMember(t *testing.T) {
	for name, was := range map[string]string{"in the organization": "", "in no group": "acct-self", "in a client's account too": "acct-client"} {
		t.Run(name, func(t *testing.T) {
			e, _ := ownerFixture(t, "")
			ctx := context.Background()
			switch was {
			case "acct-self":
				_, err := e.database().NewDelete().Model((*memorynodes.MemoryNode)(nil)).
					Where("concept = ?", conceptIdentityGroupMembership).Where("id LIKE '%acct-self-operator'").Exec(ctx)
				require.NoError(t, err)
			case "acct-client":
				seedPlaceIn(t, e, "operator", was, "client", "active")
			}
			handOn(t, e, "organization", "operator", "staff")
			handOn(t, e, "instance", "operator", "recipient")
			stands := func() auth.Standing {
				defer auth.SetPlacesDecide(true)()
				standing, err := e.StandingOf(ctx, "operator")
				require.NoError(t, err)
				return standing
			}
			assert.Equal(t, auth.Standing{Place: auth.PlaceMember}, stands())

			require.NoError(t, e.database().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
				if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
					return err
				}
				s, err := loadAccountAccess(ctx, tx, "self")
				if err != nil {
					return err
				}
				ctx, w := e.newAccountAccessWriter(ctx, tx, s, "recipient", accountAuthorityMutation{}, "test")
				return w.writeMember(ctx, "acct-self", "operator", "", true, nil, "added")
			}))
			assert.Equal(t, auth.Standing{}, stands(), "taken out")
		})
	}
}

// A row of no account is placed in one by whoever sorts the records. A membership is not: it says
// who is on the team.
func TestNobodyIsLetInByMovingARow(t *testing.T) {
	engine, db := recordingEngine(t)
	f := newMoveFixture(t, db, t.Name())
	membership := f.row(t, db, conceptIdentityGroupMembership, "membership", map[string]any{
		"groupId": f.group(t, db, "loose", ""), "userId": conceptIdentityUser + ":member-" + f.s, "ownerUserId": "", "origin": "added", "status": "active"})
	sheet := f.row(t, db, catalogSheet, "sheet", map[string]any{"ownerUserId": f.owner, "title": "t"})
	t.Cleanup(auth.SetPlacesDecide(true))
	res, err := engine.MoveAccountRows(moveAsTheCluster(), db, MoveRequest{Rows: []AccountRowRef{
		{Concept: conceptIdentityGroupMembership, ID: membership}, {Concept: catalogSheet, ID: sheet}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	assert.Equal(t, []MoveRefusal{{Concept: conceptIdentityGroupMembership, ID: membership, Reason: "stays"}}, res.Refused)
	assert.Equal(t, []MoveLine{{Concept: catalogSheet, Rows: 1}}, res.Moved)
	assert.NotContains(t, newestPayload(t, db, membership), "accountId")
}
