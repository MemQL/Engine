package invitation_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/invitation"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// invites is an invitation with these roles by somebody, and answers its id and the code of its
// link.
func (c *placesTeam) invites(t *testing.T, by, who string, roles ...string) (id, code string) {
	t.Helper()
	id = who + "-" + c.stamp
	_, err := c.eng.Invite(c.system, c.id(by), memqlengine.NewInvitation{ID: id, Email: c.address(who), TokenHash: invitation.Hash(id), InviterName: by, ExpiresAt: time.Now().Add(time.Hour), Roles: roles})
	require.NoError(t, err)
	return id, id
}

// cameIn is whoever has this address, by their id, with the roles that they have, or "".
func (c *placesTeam) cameIn(t *testing.T, who string) (id string, roles []string) {
	t.Helper()
	person, err := c.store.HolderOfAddress(c.system, c.address(who))
	require.NoError(t, err)
	if person == nil {
		return "", nil
	}
	id = memqlengine.BareShortId(person.ID)
	is, _, err := c.eng.PersonsRoles(c.system, id)
	require.NoError(t, err)
	require.Equal(t, auth.PlaceMember, is.Place)
	for _, role := range is.Roles {
		roles = append(roles, role.ID)
	}
	return id, roles
}

// field is what the newest row of an id says.
func (c *placesTeam) field(t *testing.T, id, name string) (is string) {
	t.Helper()
	require.NoError(t, c.db.QueryRowContext(t.Context(), `SELECT coalesce(payload->>?, '') FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`, name, id).Scan(&is))
	return is
}

// WHOEVER COMES IN HAS THEIR ROLES FROM THE FIRST MOMENT, by the link and by a letter that
// they followed, and it is stored who brought them in.
func TestWhoeverComesInHasTheirRoles(t *testing.T) {
	c := newPlacesTeam(t)
	page := c.opened(t, identity.Config{})
	other := c.makes(t, "Another", "letters/send")
	ways := map[string]func(id, code, who string) error{
		"by-link": func(_, code, _ string) error {
			_, err := page.Accept(c.system, code, "")
			return err
		},
		"by-letter": func(id, _, who string) error {
			confirmed, err := invitation.PrepareConfirmed(c.system, page.AcceptDeps, id, c.address(who))
			if err != nil {
				return err
			}
			return confirmed.Spend(c.system, "new-"+who+"-"+c.stamp, "New")
		},
	}
	for _, by := range []string{"owner", "manager"} {
		for way, accepts := range ways {
			who := way + "-" + by
			id, code := c.invites(t, by, who, c.role, other)
			require.NoError(t, accepts(id, code, who), who)
			person, roles := c.cameIn(t, who)
			assert.ElementsMatch(t, []string{c.role, other}, roles, who)
			assert.Equal(t, "member", c.field(t, "v1:identity:user:"+person, "place"), who)
			assert.Equal(t, memqlengine.BareShortId(c.id(by)), c.field(t, "v1:identity:user:"+person, "broughtInBy"), who)
			assert.Equal(t, map[bool]string{true: id}[way == "by-link"], c.field(t, "v1:identity:user:"+person, "letInBy"), who)
			assert.Equal(t, "accepted", c.field(t, "v1:identity:invitation:"+id, "status"), who)
			assert.Equal(t, "v1:identity:user:"+person, c.field(t, "v1:identity:invitation:"+id, "inviteeId"), who)
			assert.Equal(t, "active", c.field(t, "v1:identity:groupMembership:acct-self-"+person, "status"), who)
			_ = accepts(id, code, who)
			people, err := c.store.UsersByEmailIncludingInactive(c.system, c.address(who))
			require.NoError(t, err)
			require.Len(t, people, 1, "%s: it lets one person in", who)
		}
	}
}

// What they are given is what the roles are on that day, and whoever invited them must still
// be allowed to.
func TestAnInvitationIsJudgedOnTheDayThatItIsAccepted(t *testing.T) {
	c := newPlacesTeam(t)
	page := c.opened(t, identity.Config{})
	owner := memqlengine.BareShortId(c.id("owner"))
	change := func(does, role string, holds ...string) {
		t.Helper()
		asked := memqlengine.RoleChange{Does: does, Role: role, Name: "Changed", Permissions: holds}
		seen, err := c.eng.CheckRoles(c.system, owner, asked)
		require.NoError(t, err)
		asked.Revision = seen.Revision
		_, err = c.eng.ChangeRoles(c.system, owner, asked)
		require.NoError(t, err)
	}
	nobody := func(who, id, code string) {
		t.Helper()
		_, err := page.Read(c.system, code)
		require.ErrorIs(t, err, invitation.ErrNotRedeemable, who)
		_, err = page.Accept(c.system, code, "")
		require.ErrorIs(t, err, invitation.ErrNotRedeemable, who)
		_, err = invitation.PrepareConfirmed(c.system, page.AcceptDeps, id, c.address(who))
		require.ErrorIs(t, err, identity.ErrInvitationLapsed, who)
		err = c.eng.LetIn(c.system, memqlengine.Arrival{UserID: "new-" + who, DisplayName: "New", Email: c.address(who), Invitation: id})
		require.ErrorIs(t, err, identity.ErrInvitationLapsed, who)
		person, _ := c.cameIn(t, who)
		assert.Empty(t, person, who)
		assert.Equal(t, "pending", c.field(t, "v1:identity:invitation:"+id, "status"), who)
	}

	changed, goes := c.makes(t, "Changed", "letters/see"), c.makes(t, "Goes", "letters/see")
	_, code := c.invites(t, "manager", "partly", changed, goes)
	change(memqlengine.RoleSaved, changed, "letters/send")
	change(memqlengine.RoleDeleted, goes)
	_, err := page.Accept(c.system, code, "")
	require.NoError(t, err)
	person, roles := c.cameIn(t, "partly")
	assert.Equal(t, []string{changed}, roles)
	is, _, err := c.eng.PersonsRoles(c.system, person)
	require.NoError(t, err)
	assert.True(t, is.Standing.HoldsPermission("letters", "send"), "as the role is by now")

	// No invitation is left with a deleted role alone, unless a node of before stored it.
	id, code := c.invites(t, "owner", "none-left", changed)
	_, err = c.db.ExecContext(t.Context(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{roleIds}', '["gone"]') WHERE id = ?`, "v1:identity:invitation:"+id)
	require.NoError(t, err)
	nobody("none-left", id, code)
	_, err = page.Read(c.system, code)
	var refused *invitation.Refused
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, "no_role", refused.Reason)

	id, code = c.invites(t, "manager", "inviter-gone", changed)
	_, err = c.db.ExecContext(t.Context(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{place}', '"member"') WHERE id = ?`, c.id("manager"))
	require.NoError(t, err)
	nobody("inviter-gone", id, code)
}

// A NODE THAT DOES NOT KNOW A ROLE OF THE INVITATION LETS NOBODY IN with the others alone. The
// role comes with another version of the program, so they are told to try again, and not to ask
// for another invitation.
func TestARoleThatThisNodeDoesNotKnowKeepsTheInvitation(t *testing.T) {
	c := newPlacesTeam(t)
	page := c.opened(t, identity.Config{})
	for who, roles := range map[string]string{"beside": `["shipped-letters-later", "` + c.role + `"]`, "alone": `["shipped-letters-later"]`} {
		id, code := c.invites(t, "owner", who, c.role)
		_, err := c.db.ExecContext(t.Context(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{roleIds}', ?::jsonb) WHERE id = ?`, roles, "v1:identity:invitation:"+id)
		require.NoError(t, err)
		_, reads := page.Read(c.system, code)
		_, accepts := page.Accept(c.system, code, "")
		_, confirms := invitation.PrepareConfirmed(c.system, page.AcceptDeps, id, c.address(who))
		comes := c.eng.LetIn(c.system, memqlengine.Arrival{UserID: "new-" + who, DisplayName: "New", Email: c.address(who), Invitation: id})
		for way, err := range map[string]error{"reads": reads, "accepts": accepts, "confirms": confirms, "comes": comes} {
			require.Error(t, err, "%s %s", who, way)
			require.NotErrorIs(t, err, invitation.ErrNotRedeemable, "%s %s", who, way)
			require.NotErrorIs(t, err, identity.ErrInvitationLapsed, "%s %s", who, way)
		}
		person, _ := c.cameIn(t, who)
		assert.Empty(t, person, who)
		assert.Equal(t, "pending", c.field(t, "v1:identity:invitation:"+id, "status"), who)
	}
}

// failsAtRow fails the row of this number that is stored, once it is armed.
type failsAtRow struct {
	armed  atomic.Bool
	at     int32
	stored atomic.Int32
}

func (f *failsAtRow) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if f.armed.Load() && strings.HasPrefix(q.Query, `INSERT INTO "MemoryNodes"`) && f.stored.Add(1) == f.at {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*failsAtRow) AfterQuery(context.Context, *bun.QueryEvent) {}

// A FAILURE HALFWAY LEAVES NOBODY, at whichever row it is, and the invitation lets them in
// when they try again.
func TestAFailureHalfwayLeavesNobody(t *testing.T) {
	c := newPlacesTeam(t)
	page := c.opened(t, identity.Config{})
	hook := &failsAtRow{}
	c.db.AddQueryHook(hook)
	t.Cleanup(func() { hook.armed.Store(false) })
	before := 0
	count := func() (n int) {
		require.NoError(t, c.db.QueryRowContext(t.Context(), `SELECT count(*) FROM "MemoryNodes"`).Scan(&n))
		return n
	}
	whole := 0
	for at := int32(1); ; at++ {
		require.Less(t, at, int32(20))
		who := fmt.Sprintf("halfway-%d", at)
		id, code := c.invites(t, "manager", who, c.role)
		before = count()
		hook.at = at
		hook.stored.Store(0)
		hook.armed.Store(true)
		_, err := page.Accept(c.system, code, "")
		hook.armed.Store(false)
		if hook.stored.Load() < at {
			require.NoError(t, err)
			break
		}
		require.Error(t, err)
		person, roles := c.cameIn(t, who)
		if person == "" {
			assert.Equal(t, before, count(), "row %d", at)
			assert.Equal(t, "pending", c.field(t, "v1:identity:invitation:"+id, "status"))
		} else { // what adds their passkey failed, and they are here as a whole
			whole++
			assert.Equal(t, []string{c.role}, roles, "row %d", at)
			assert.Equal(t, "accepted", c.field(t, "v1:identity:invitation:"+id, "status"))
		}
		_, err = page.Accept(c.system, code, "")
		require.NoError(t, err, "row %d: they try again", at)
		_, roles = c.cameIn(t, who)
		assert.Equal(t, []string{c.role}, roles, "row %d", at)
	}
	assert.Equal(t, 1, whole, "one row comes after them")
}

// Two who accept one invitation at the same moment are one person, whatever else holds them
// apart.
func TestTwoAcceptancesAtOnceLetOnePersonIn(t *testing.T) {
	c := newPlacesTeam(t)
	for i := range 8 {
		who := fmt.Sprintf("twice-%d", i)
		id, _ := c.invites(t, "owner", who, c.role)
		answers := make(chan error, 2)
		for n := range 2 {
			go func() {
				answers <- c.eng.LetIn(c.system, memqlengine.Arrival{UserID: fmt.Sprintf("%s-%d-%s", who, n, c.stamp), DisplayName: "New", Email: c.address(who), Invitation: id})
			}()
		}
		first, second := <-answers, <-answers
		require.True(t, (first == nil) != (second == nil), "%v and %v", first, second)
		require.ErrorIs(t, errors.Join(first, second), identity.ErrAddressInUse)
		people, err := c.store.UsersByEmailIncludingInactive(c.system, c.address(who))
		require.NoError(t, err)
		require.Len(t, people, 1)
	}
}

// NOBODY COMES IN WITHOUT AN INVITATION, but for who claims an instance that nobody owns.
func TestNobodyComesInWithoutAnInvitation(t *testing.T) {
	c := newPlacesTeam(t)
	id, _ := c.invites(t, "owner", "kit", c.role)
	new := memqlengine.Arrival{UserID: "new-" + c.stamp, DisplayName: "New", Email: c.address("kit")}
	with := func(change func(*memqlengine.Arrival)) error {
		who := new
		change(&who)
		return c.eng.LetIn(c.system, who)
	}
	require.ErrorIs(t, with(func(*memqlengine.Arrival) {}), memqlengine.ErrNobodyLetsThemIn)
	require.ErrorIs(t, with(func(a *memqlengine.Arrival) { a.Invitation = "not-here" }), invitation.ErrNotRedeemable)
	require.ErrorIs(t, with(func(a *memqlengine.Arrival) { a.Invitation, a.Email = id, c.address("somebody") }), invitation.ErrNotRedeemable, "it is for one address")
	require.ErrorIs(t, with(func(a *memqlengine.Arrival) { a.Invitation, a.Email = id, c.address("member") }), identity.ErrAddressInUse)
	require.Error(t, with(func(a *memqlengine.Arrival) { a.FirstOwner = true }), "somebody owns the instance")
	require.Error(t, c.store.CreateFirstOwner(c.system, "second-"+c.stamp, "Second", c.address("second"), true, identity.UserProfileSeed{}))
	for _, who := range []string{"kit", "somebody", "second"} {
		person, _ := c.cameIn(t, who)
		assert.Empty(t, person, who)
	}
}
