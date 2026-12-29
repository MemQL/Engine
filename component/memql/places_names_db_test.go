package memql

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// A person may be made with the word that everybody new is stored with, by whoever may make
// one, and with no word for more.
func TestAPersonIsMadeWithTheWordThatIsStored(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	placesDecide(t, e)
	changePerson(t, e, "stranger", `{place: "manager"}`)
	firstApp(t)
	reads := teamRole(t, e, "primary-owner", "Reads", "first/see")
	create := func(who, person, role string) error {
		_, err := e.Execute(request(e, signedInOn(t, e, who)), fmt.Sprintf(`mutation createUser(userId: %q, displayName: "N", primaryEmail: "%s@example.test", role: %q, roleIds: [%q])`, person, person, role, reads))
		return err
	}
	for _, who := range []string{"primary-owner", "stranger"} {
		require.NoError(t, create(who, "viewer-by-"+who, "viewer"), who)
		stored := storedUserPayload(t, e, "viewer-by-"+who)
		assert.Equal(t, "viewer", stored["role"])
		assert.Equal(t, auth.PlaceMember, auth.PlaceOf(stored))
		for _, role := range []string{"owner", "manager", "member", "admin", "developer"} {
			assert.Error(t, create(who, role+"-by-"+who, role), "%s makes a person as %s", who, role)
		}
	}
	assert.Error(t, create("member", "by-a-member", "viewer"))
}

// A role of the instance's own that is called like a place is nobody's place: it is not
// found by that name, and its rank decides nothing.
func TestARoleThatIsCalledLikeAPlaceIsNotFound(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	for i, slug := range []string{"manager", "member", "support-lead"} {
		seedAuthorityFixture(t, e, conceptRbacRole, "named-"+slug, map[string]any{"slug": slug, "name": slug, "rank": 350 + i, "predefined": false, "active": true})
	}
	found := func(ctx context.Context, slug string) int {
		t.Helper()
		e.InvalidateCacheForConcept(conceptRbacRole)
		res, err := e.Execute(ctx, fmt.Sprintf(`query roleBySlug(slug: %q)`, slug))
		require.NoError(t, err)
		return len(MaterializeRows(res))
	}
	assert.Equal(t, 1, found(groupSeedCtx(), "manager"), "without places it is a role")

	placesDecide(t, e)
	changePerson(t, e, "stranger", `{place: "manager"}`)
	for who, ctx := range map[string]context.Context{
		"the Owner": request(e, signedInOn(t, e, "primary-owner")), "a Manager": request(e, signedInOn(t, e, "stranger")),
		"a member": request(e, signedInOn(t, e, "member")), "the server": groupSeedCtx(),
	} {
		assert.Zero(t, found(ctx, "manager"), who)
		assert.Zero(t, found(ctx, "member"), who)
		assert.Equal(t, 1, found(ctx, "support-lead"), who)
		res, err := e.Execute(ctx, `query activeRoles()`)
		require.NoError(t, err)
		for _, row := range MaterializeRows(res) {
			assert.NotContains(t, []any{"manager", "member"}, row["slug"], who)
		}
	}
}

func TestAnIdOfAnotherKindIsNothingOfTheOrganization(t *testing.T) {
	for account, within := range map[string]bool{
		"": true, "self": true, " self ": true, "v1:accounts:account:self": true, "v1:identity:account:self": true,
		"client": false, "v1:accounts:account:client": false, "v1:letters:letter:self": false, "v1:identity:user:self": false,
	} {
		assert.Equal(t, within, inTheOrganization(account), account)
		assert.Equal(t, within, InvitesToTheOrganization(account, nil), account)
	}
	for group, within := range map[string]bool{
		"": true, "acct-self": true, "v1:identity:group:acct-self": true,
		"acct-client": false, "team": false, "v1:letters:letter:acct-self": false,
	} {
		assert.Equal(t, within, InvitesToTheOrganization("self", []string{group}), group)
	}
	key := func(id string) string {
		return placeScopeKeyOf(auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: id})).person
	}
	assert.Equal(t, "a", key("v1:identity:user:a"))
	assert.Equal(t, "v1:letters:letter:a", key("v1:letters:letter:a"), "nobody's answer is kept for a person")
}
