package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// SOMEBODY WHOM A LINK LET IN TAKES THE ORGANIZATION OVER. Two rules meet. The first
// sign-in that shows their address ends all that let somebody in as them before it, and
// they are offered no owner role until then. And once they own the organization, a way in
// as them is the Instance Owner's alone to make. So whoever owns it has shown their
// address, and nothing from before that is left to sign in as them with. A later sign-in
// by a letter ends nothing: what the owners made since is kept.
func TestWhomALinkLetInOwnsTheOrganizationWithNoWayInFromBefore(t *testing.T) {
	authtest.BothWays(t, whomALinkLetInOwnsTheOrganizationWithNoWayInFromBefore)
}

func whomALinkLetInOwnsTheOrganizationWithNoWayInFromBefore(t *testing.T) {
	p := newPlacedPeople(t)
	ctx := context.Background()
	p.page.IdentityBaseURL = func(context.Context) string { return "https://identity.example.test" }
	p.place(t, "another-owner", "owner", false) // the instance has one owner
	require.NoError(t, p.engine.StartOwnership(ctx, "a-owner", ""))
	if auth.PlacesDecide() { // the instance is handed on, by whoever has the organization
		_, err := p.engine.Ownership(ctx, memqlengine.OwnershipRequest{Actor: "a-owner", Action: "claim"})
		require.NoError(t, err)
	}
	p.place(t, "invited", "viewer", true)
	p.write(t, "v1:identity:user", "invited", map[string]any{
		"displayName": "invited", "primaryEmail": "invited@example.test", "role": "viewer", "active": true, "letInBy": "an-invitation",
	})

	made := func(person, role string) map[string]adminops.Result {
		t.Helper()
		caller := as(person, role)
		answers := map[string]adminops.Result{}
		for name, way := range waysToLetSomebodyIn {
			answers[name] = way.make(p.page, caller, "v1:identity:user:invited")
		}
		return answers
	}
	// good counts the links, badges and recovery keys that still sign somebody in as them.
	good := func() int64 {
		t.Helper()
		newest := p.db.NewSelect().Model((*concept.MemoryNode)(nil)).DistinctOn("id").Column("payload").
			Where("concept IN ('v1:identity:enrolmentToken', 'v1:identity:identity')").
			Where("payload->>'userId' IN ('invited', 'v1:identity:user:invited')").OrderExpr(`id, "createdAt" DESC`)
		n, err := p.db.NewSelect().TableExpr("(?) AS newest", newest).
			Where("coalesce(payload->>'active', 'true') = 'true' AND coalesce(payload->>'revokedAt', '') = ''").Count(ctx)
		require.NoError(t, err)
		return n
	}
	offer := memqlengine.OwnershipRequest{Actor: "a-owner", Action: "invite", Scope: ownerRoles()[0], Email: "invited@example.test", Subject: "invited", Digest: "for-invited"}
	letter := memqlengine.AddressShownBy{Address: "invited@example.test", How: "letter"}

	for name, res := range made("a-admin", "admin") {
		require.True(t, res.OK, "%s: %s", name, res.ErrorMessage)
	}
	require.EqualValues(t, 3, good(), "a link, a badge and a recovery key")
	_, err := p.engine.Ownership(ctx, offer)
	require.ErrorIs(t, err, memqlengine.ErrAddressNotShown)

	ended, err := p.engine.AddressShown(ctx, "invited", letter)
	require.NoError(t, err)
	require.True(t, ended)
	require.Zero(t, good(), "something from before the address was shown is good")

	_, err = p.engine.Ownership(ctx, offer)
	require.NoError(t, err)
	_, err = p.engine.Ownership(ctx, memqlengine.OwnershipRequest{Actor: "invited", Action: "accept", Digest: "for-invited"})
	require.NoError(t, err)

	by := "a-owner"
	if auth.PlacesDecide() {
		by = "invited" // they are the Owner, whom a Manager never acts on
	}
	for name, res := range made("a-admin", "admin") {
		require.False(t, res.OK, name)
		require.EqualValues(t, adminops.CodePermissionDenied, res.Code, "%s: %+v", name, res)
		if !auth.PlacesDecide() {
			require.Equal(t, "organization_owner", res.Reason, "%s: %+v", name, res)
		}
	}
	require.Zero(t, good())
	for name, res := range made(by, "owner") {
		require.True(t, res.OK, "%s: %s", name, res.ErrorMessage)
	}
	require.EqualValues(t, 3, good())
	ended, err = p.engine.AddressShown(ctx, "invited", letter)
	require.NoError(t, err)
	require.False(t, ended)
	require.EqualValues(t, 3, good(), "a sign-in by a letter ended what the Instance Owner had made for the owner of the organization")
}
