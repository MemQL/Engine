package memql

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// newTeam is an instance with these people and no others.
func newTeam(t *testing.T) *MemQLEngine {
	t.Helper()
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	users, err := authorityRows(context.Background(), e.database(), conceptIdentityUser)
	require.NoError(t, err)
	for _, user := range users {
		if person := auth.BareUserId(user.ID); person != "primary-owner" {
			seedAuthorityFixture(t, e, conceptIdentityUser, person, map[string]any{"displayName": "Left " + person, "primaryEmail": person + "@example.test", "role": "viewer", "active": false})
		}
	}
	for person, more := range map[string]map[string]any{
		"primary-owner": {"displayName": "Olive", "role": "owner"},
		"m1":            {"displayName": "Mona", "place": "manager", "phone": "555-0100"},
		"t1":            {"displayName": "Tom", "lastSeenAt": "2026-01-01T00:00:00Z"},
		"t2":            {"displayName": "Tom", "role": "admin"}, // a role of before
		"by-address":    {"displayName": "by-address@example.test", "firstName": "Bea", "lastName": "Dress"},
		"only-address":  {"displayName": "Someone <only-address@example.test>", "firstName": "only-address@example.test"},
		"spaced":        {"displayName": "ann @ example.test"},
		"half-named":    {"displayName": "Lee.park", "primaryEmail": "lee.Park@example.test", "firstName": "Lee", "lastName": "Park"},
		"not-named":     {"displayName": "Kim.lake", "primaryEmail": "KIM.Lake@example.test"}, // as whoever signs in without a name is stored
		"suspended":     {"displayName": "Sue", "suspendedAt": "2026-01-01T00:00:00Z"},
		"closed":        {"displayName": "Clo", "active": false},
		"deleted":       {"displayName": "Del", "deleted": true},
	} {
		row := map[string]any{"primaryEmail": person + "@example.test", "role": "viewer", "active": true}
		for field, value := range more {
			row[field] = value
		}
		seedAuthorityFixture(t, e, conceptIdentityUser, person, row)
	}
	setTick(t, e, "t1", "settings/automations", true)
	seedAuthorityFixture(t, e, "v1:identity:invitation", "asked", map[string]any{"kind": "user", "status": "pending", "active": true, "inviteeEmail": "invited@example.test", "inviteeRole": "viewer", "expiresAt": "2099-01-01T00:00:00Z"})
	return e
}

// theTeam is what teamPeople answers, as it is sent.
func theTeam(t *testing.T, e *MemQLEngine, ctx context.Context) (string, error) {
	t.Helper()
	res, err := e.Execute(request(e, ctx), `builtin teamPeople()`)
	if err != nil {
		return "", err
	}
	rows := MaterializeRows(res)
	require.Len(t, rows, 1)
	row := rows[0]
	if payload, ok := row["payload"].(map[string]any); ok {
		row = payload
	}
	people, err := json.Marshal(row["people"])
	require.NoError(t, err)
	whole, err := json.Marshal(rows)
	require.NoError(t, err)
	assert.NotContains(t, string(whole), "@", "an address")
	return string(people), nil
}

func TestEverybodySeesWhoIsOnTheTeam(t *testing.T) {
	e := newTeam(t)
	const team = `[
		{"id": "not-named", "name": "", "place": "member"},
		{"id": "only-address", "name": "", "place": "member"},
		{"id": "spaced", "name": "", "place": "member"},
		{"id": "by-address", "name": "Bea Dress", "place": "member"},
		{"id": "half-named", "name": "Lee Park", "place": "member"},
		{"id": "m1", "name": "Mona", "place": "manager"},
		{"id": "primary-owner", "name": "Olive", "place": "owner"},
		{"id": "t1", "name": "Tom", "place": "member"},
		{"id": "t2", "name": "Tom", "place": "member"}
	]`
	const names = `[{"name": ""}, {"name": ""}, {"name": ""}, {"name": "Bea Dress"}, {"name": "Lee Park"}, {"name": "Mona"}, {"name": "Olive"}, {"name": "Tom"}, {"name": "Tom"}]`
	provider := func(person string) context.Context {
		ctx, err := signInOn(t, e, person, map[string]any{"class": auth.ForwardedClassAssistant})
		require.NoError(t, err)
		return auth.ContextWithAssistantSession(ctx, auth.AssistantCaller{UserID: userRef(person), SessionID: "connection", Label: "helper", Account: "self"})
	}
	badge := func(person string) context.Context {
		ctx, err := signInOn(t, e, person, map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "owner"})
		require.NoError(t, err)
		return ctx
	}
	for _, who := range []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"the Owner", signedInOn(t, e, "primary-owner"), team},
		{"a Manager", signedInOn(t, e, "m1"), team},
		{"a member with nothing ticked", signedInOn(t, e, "t2"), team},
		{"a member with something ticked", signedInOn(t, e, "t1"), team},
		{"a member's agent provider", provider("t2"), team},
		{"a member's badge", badge("t2"), names},
		{"a Manager's badge", badge("m1"), names},
		{"the Owner's badge", badge("primary-owner"), names},
	} {
		got, err := theTeam(t, e, who.ctx)
		require.NoError(t, err, who.name)
		assert.JSONEq(t, who.want, got, who.name)
	}

	leaves := signedInOn(t, e, "t1")
	changePerson(t, e, "t1", `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	for name, ctx := range map[string]context.Context{
		"somebody who is suspended now": leaves,
		"a visitor":                     auth.ContextWithAnonymousActor(context.Background()),
		"the server":                    theServer(),
	} {
		_, err := theTeam(t, e, ctx)
		assert.ErrorContains(t, err, "no_place", name)
	}
	got, err := theTeam(t, e, signedInOn(t, e, "t2"))
	require.NoError(t, err)
	assert.NotContains(t, got, "t1", "suspended since")
}

// Beside it, the Owner and a Manager read what they read before, and a member does not.
func TestTheRosterStaysTheOwnersAndTheManagers(t *testing.T) {
	e := newTeam(t)
	for person, reads := range map[string]bool{"primary-owner": true, "m1": true, "t1": false} {
		res, err := e.Execute(request(e, signedInOn(t, e, person)), `builtin accountAccess(accountId: "self")`)
		if !reads {
			assert.ErrorContains(t, err, "account_access_refused", person)
			continue
		}
		require.NoError(t, err, person)
		whole, err := json.Marshal(MaterializeRows(res))
		require.NoError(t, err)
		assert.Contains(t, string(whole), "t1@example.test", person)
	}
}

func TestATeamThatIsNotReadIsNoShorterTeam(t *testing.T) {
	e := newTeam(t)
	unavailable := func(err error, what string) {
		t.Helper()
		var refusal *BuiltinRefusal
		require.True(t, errors.As(err, &refusal), "%s: %v", what, err)
		assert.Equal(t, CodeAccessUnavailable, refusal.Code, what)
	}
	signIn := signedInOn(t, e, "t1")

	blind := &blindTo{names: []string{conceptRbacTick}}
	e.database().AddQueryHook(blind)
	blind.while.Store(true)
	_, err := theTeam(t, e, signIn)
	unavailable(err, "the caller")
	blind.while.Store(false)

	// The caller has been read, and then the people cannot be.
	ctx := request(e, signIn)
	_, err = e.StandingOf(ctx, "t1")
	require.NoError(t, err)
	people := &blindTo{names: []string{conceptIdentityUser}}
	e.database().AddQueryHook(people)
	people.while.Store(true)
	_, err = e.teamPeopleBuiltin(ctx, nil, 0)
	people.while.Store(false)
	unavailable(err, "the people")
	require.NotZero(t, people.hit.Load())

	_, err = teamOf(map[string][]memorynodes.MemoryNode{"broken": {{ID: "broken", Concept: conceptIdentityUser, Payload: json.RawMessage(`[]`)}}})
	require.Error(t, err, "a row that cannot be read")

	defer auth.SetPlacesDecide(false)()
	_, err = theTeam(t, e, signIn)
	assert.ErrorIs(t, err, ErrNoPermissionsHere)
}
