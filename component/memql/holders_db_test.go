package memql

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// theServer is the server's own work, in nobody's name.
func theServer() context.Context {
	return auth.ContextWithSystemActor(context.Background(), "holders-test")
}

// statements counts every statement that is sent to the database.
type statements struct{ n atomic.Int64 }

func (s *statements) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	s.n.Add(1)
	return ctx
}

func (*statements) AfterQuery(context.Context, *bun.QueryEvent) {}

// Whoever is on the list of a permission has it by the table and by their own decision, and
// nobody else is.
func TestWhoHoldsAPermission(t *testing.T) {
	a, c, cast := newCast(t)
	e := a.MemQLEngine
	// Somebody who is deleted and somebody who is shut out, each with everything ticked.
	for person, row := range map[string]map[string]any{"deleted": {"role": "viewer", "active": true, "deleted": true}, "closed": {"role": "viewer", "active": false}} {
		seedPrincipal(t, e, person, "viewer")
		for name, p := range c.table {
			if p.who == auth.ForTeam {
				setTick(t, e, person, name, true)
			}
		}
		seedAuthorityFixture(t, e, conceptIdentityUser, person, row)
	}
	users, err := authorityRows(context.Background(), e.database(), conceptIdentityUser)
	require.NoError(t, err)
	sent := &statements{}
	e.database().AddQueryHook(sent)

	for name := range c.table {
		app, permission, _ := strings.Cut(name, "/")
		before := sent.n.Load()
		holders, err := e.HoldersOf(theServer(), app, permission)
		require.NoError(t, err, name)
		assert.EqualValues(t, 1, sent.n.Load()-before, "%s: one statement for everybody", name)
		assert.True(t, slices.IsSorted(holders), name)

		var decided []string
		for _, user := range users {
			person := auth.BareUserId(user.ID)
			standing, err := e.StandingOf(context.Background(), person)
			require.NoError(t, err)
			if standing.HoldsPermission(app, permission) {
				decided = append(decided, person)
			}
		}
		slices.Sort(decided)
		assert.Equal(t, decided, holders, "%s: what is decided about each", name)
		for _, who := range cast {
			if who.badge || who.name == "a visitor" {
				continue
			}
			assert.Equal(t, who.shouldHave(c.table, name), slices.Contains(holders, who.name), "%s, %s", name, who.name)
		}
		assert.NotContains(t, holders, "deleted", name)
		assert.NotContains(t, holders, "closed", name)
	}

	// By hand: money, and a tick without what it needs.
	pay, err := e.HoldersOf(theServer(), "cast", "pay")
	require.NoError(t, err)
	assert.Equal(t, []string{"everything-ticked", "has-cast-pay", "has-cast-tip", "manager-with-the-money", "primary-owner", "tips-by-a-role"}, pay)
	encore, err := e.HoldersOf(theServer(), "cast", "encore")
	require.NoError(t, err)
	assert.Equal(t, []string{"everything-ticked", "has-cast-encore", "manager", "manager-with-the-money", "primary-owner"}, encore)

	// Taken away it counts no more, and of the two spellings of an id the newest version decides.
	setTick(t, e, "has-cast-pay", "cast/pay", false)
	short := memorynodes.MemoryNode{ID: "has-cast-tip", Concept: conceptIdentityUser, Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(),
		CreatedBy: "test", Schema: json.RawMessage(`{}`), Payload: json.RawMessage(`{"role": "viewer", "active": false}`)}
	_, err = e.database().NewInsert().Model(&short).Exec(context.Background())
	require.NoError(t, err)
	pay, err = e.HoldersOf(theServer(), "cast", "pay")
	require.NoError(t, err)
	assert.Equal(t, []string{"everything-ticked", "manager-with-the-money", "primary-owner", "tips-by-a-role"}, pay)
}

func TestWhoMayAskWhoHoldsAPermission(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	badge, err := signInOn(t, e, "primary-owner", map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "owner"})
	require.NoError(t, err)
	owner := signedInOn(t, e, "primary-owner")
	for who, ctx := range map[string]context.Context{
		"the Owner":                        owner,
		"a request of the Owner":           request(e, owner),
		"a request that Go speaks for":     auth.ContextWithInternalOrigin(owner),
		"a badge":                          badge,
		"work in a person's name":          auth.ContextWithUserActor(context.Background(), userRef("primary-owner")),
		"a visitor":                        auth.ContextWithInternalOrigin(auth.ContextWithAnonymousActor(context.Background())),
		"a connector":                      auth.ContextWithInternalOrigin(auth.ContextWithConnectorActor(context.Background(), "shop")),
		"a caller of whom nothing is said": context.Background(),
	} {
		holders, err := e.HoldersOf(ctx, "first", "see")
		assert.Error(t, err, who)
		assert.Nil(t, holders, who)
	}
	for who, ctx := range map[string]context.Context{"the server": theServer(), "Go without an actor": auth.ContextWithInternalOrigin(context.Background())} {
		holders, err := e.HoldersOf(ctx, "first", "see")
		require.NoError(t, err, who)
		assert.Contains(t, holders, "primary-owner", who)
	}

	for _, unknown := range [][2]string{{"first", "gone"}, {"gone", "see"}, {"first", ""}, {"", ""}} {
		_, err := e.HoldersOf(theServer(), unknown[0], unknown[1])
		assert.ErrorContains(t, err, "is not declared", "%v", unknown)
	}

	// What cannot be read is no shorter list.
	unread := func(on *MemQLEngine, what string) {
		t.Helper()
		holders, err := on.HoldersOf(theServer(), "first", "see")
		var refusal *BuiltinRefusal
		require.True(t, errors.As(err, &refusal), "%s: %v", what, err)
		assert.Equal(t, CodeAccessUnavailable, refusal.Code, what)
		assert.Nil(t, holders, what)
	}
	unread(&MemQLEngine{}, "a node without a database")
	unread(&MemQLEngine{db: closedDatabase(t)}, "a database that is gone")

	off := auth.SetPlacesDecide(false)
	_, err = e.HoldersOf(theServer(), "first", "see")
	assert.ErrorIs(t, err, ErrNoPermissionsHere)
	off()
}
