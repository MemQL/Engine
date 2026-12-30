package memql

// WHO MAKES A WAY IN AS THE ORGANIZATION'S OWNER, AND WHO CHANGES THEIR ACCOUNT. Once
// two people hold the two owner roles, the Organization Owner's role on the instance can
// be as low as a Viewer's, and everybody who manages people ranks above it. Whoever signs
// in as them has the whole organization, and whoever ends their sign-ins keeps them out of
// it. So both are the Instance Owner's alone. The people page is asked for each here,
// against one engine, before and after handovers that are made as the ownership page
// makes them.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// wayIn is an act of the people page that gives whoever asks for it, or the
// person's mailbox, a way to sign in as the person, and which roles have the act.
type wayIn struct {
	roles []string
	make  func(page *adminops.Service, ctx context.Context, user string) adminops.Result
}

var waysToLetSomebodyIn = map[string]wayIn{
	"a link that adds a passkey": {[]string{"developer", "admin"}, func(page *adminops.Service, ctx context.Context, user string) adminops.Result {
		return page.IssueEnrolmentLink(ctx, adminops.EnrolmentLink{UserId: user})
	}},
	"a new recovery key": {[]string{"developer", "admin"}, func(page *adminops.Service, ctx context.Context, user string) adminops.Result {
		return page.RotateRecoveryKey(ctx, user)
	}},
	"a badge": {[]string{"admin"}, func(page *adminops.Service, ctx context.Context, user string) adminops.Result {
		_, res := page.RegisterBadge(ctx, adminops.BadgeRegistration{BadgeId: id.NewShortId(), Label: "floor", OwnerUserId: user})
		return res
	}},
	"sign-in letters turned back on": {[]string{"developer", "admin"}, func(page *adminops.Service, ctx context.Context, user string) adminops.Result {
		return page.ResetSignInPolicy(ctx, user)
	}},
}

// ownerRoles is what an owner hands on. Where places decide the instance has one Owner, and
// what they own goes at once.
func ownerRoles() []string {
	if auth.PlacesDecide() {
		return []string{"instance"}
	}
	return []string{"organization", "instance"}
}

// placeOf is the place of somebody of a role: whoever looks after the instance is a Manager.
func placeOf(role string) auth.Role {
	switch role {
	case "owner":
		return auth.RoleOwner
	case "admin", "developer":
		return auth.RoleManager
	}
	return auth.RoleMember
}

// as is somebody of the role on the instance, signed in to the people page.
func as(person, role string) context.Context {
	if auth.PlacesDecide() {
		role = string(placeOf(role))
	}
	return auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "v1:identity:user:" + person, PrimaryEmail: person + "@example.test", Role: auth.Role(role),
	}), &auth.TokenInfo{Subject: "v1:identity:user:" + person})
}

// invite has the owner of a role, "instance" or "organization", offer it to somebody.
func (p *placedPeople) invite(t *testing.T, role, from, to string) {
	t.Helper()
	_, err := p.engine.Ownership(context.Background(), memqlengine.OwnershipRequest{
		Actor: from, Action: "invite", Scope: role, Email: to + "@example.test", Subject: to, Digest: "for-" + to})
	require.NoError(t, err, to)
}

// accept has them take it over. Where places decide the former Owner is a member from then on, and
// a Manager stays it (oneManager).
func (p *placedPeople) accept(to string) error {
	ctx, request := context.Background(), memqlengine.OwnershipRequest{Actor: to, Action: "accept", Digest: "for-" + to}
	if auth.PlacesDecide() {
		is, err := p.engine.CheckHandOver(ctx, request.Digest, nil)
		if err != nil && !memqlengine.OwnershipRefused(err) {
			return err
		}
		request.Answer = &memqlengine.HandOverAnswer{Revision: is.Revision,
			Former: memqlengine.AfterHandOver{Is: memqlengine.BecomesMember, Roles: []string{"stays"}}, Manager: memqlengine.AfterHandOver{Is: memqlengine.BecomesManager}}
	}
	_, err := p.engine.Ownership(ctx, request)
	return err
}

// handOn hands an owner role on, as the ownership page does once both people have shown
// their passkeys.
func (p *placedPeople) handOn(t *testing.T, role, from, to string) {
	t.Helper()
	p.invite(t, role, from, to)
	require.NoError(t, p.accept(to), to)
}

// asked has everybody who has an act on somebody's account ask for each about the person,
// and the Instance Owner last.
func (p *placedPeople) asked(t *testing.T, acts map[string]wayIn, person string, ownsTheOrganization bool) {
	t.Helper()
	for name, act := range acts {
		for _, role := range act.roles {
			res := act.make(p.page, as("a-"+role, role), "v1:identity:user:"+person)
			if !ownsTheOrganization {
				assert.True(t, res.OK, "%s for %s, asked for by the role %s: %s", name, person, role, res.ErrorMessage)
				continue
			}
			assert.False(t, res.OK, "%s for %s, asked for by the role %s: it was made", name, person, role)
			assert.EqualValues(t, adminops.CodePermissionDenied, res.Code, "%s, asked for by the role %s: %s", name, role, res.ErrorMessage)
			assert.Equal(t, "organization_owner", res.Reason, "%s, asked for by the role %s", name, role)
			assert.Empty(t, res.EnrolmentURL+res.RecoveryKey, "%s, asked for by the role %s: something to sign in with came back", name, role)
		}
		res := act.make(p.page, as("a-owner", "owner"), "v1:identity:user:"+person)
		assert.True(t, res.OK, "%s for %s, asked for by the Instance Owner: %s", name, person, res.ErrorMessage)
	}
}

func TestOnlyTheInstanceOwnerMakesAWayInAsTheOrganizationsOwner(t *testing.T) {
	authtest.RolesDecide(t)
	p := newPlacedPeople(t)
	p.page.IdentityBaseURL = func(context.Context) string { return "https://identity.example.test" }
	p.place(t, "another-owner", "owner", false) // the instance has one owner

	asked := func(t *testing.T, person string, ownsTheOrganization bool) {
		t.Helper()
		p.asked(t, waysToLetSomebodyIn, person, ownsTheOrganization)
	}

	t.Run("while the two owner roles are one", func(t *testing.T) { asked(t, "a-viewer", false) })

	require.NoError(t, p.engine.StartOwnership(context.Background(), "a-owner", ""))
	t.Run("while the organization has no owner yet", func(t *testing.T) { asked(t, "a-viewer", false) })

	p.handOn(t, "organization", "a-owner", "a-viewer")
	require.Equal(t, "viewer", p.stored(t, "v1:identity:user:a-viewer", "role"), "the handover leaves their role on the instance as it is")
	t.Run("a Viewer who owns the organization", func(t *testing.T) { asked(t, "a-viewer", true) })
	t.Run("somebody else", func(t *testing.T) { asked(t, "another-viewer", false) })

	p.handOn(t, "organization", "a-viewer", "a-user")
	t.Run("a User who owns the organization", func(t *testing.T) { asked(t, "a-user", true) })
	t.Run("whoever handed it on", func(t *testing.T) { asked(t, "a-viewer", false) })

	// An Admin of the instance who owns the organization makes their own, as ever. A
	// Developer ranks above them, and it does not help.
	p.handOn(t, "organization", "a-user", "a-admin")
	for name, way := range waysToLetSomebodyIn {
		own := way.make(p.page, as("a-admin", "admin"), "v1:identity:user:a-admin")
		assert.True(t, own.OK, "%s for themselves: %s", name, own.ErrorMessage)
	}
	res := p.page.IssueEnrolmentLink(as("a-developer", "developer"), adminops.EnrolmentLink{UserId: "v1:identity:user:a-admin"})
	assert.Equal(t, "organization_owner", res.Reason, "a Developer asks for a link for an Admin who owns the organization: %+v", res)
}

func TestOnlyTheInstanceOwnerChangesTheAccountOfTheOrganizationsOwner(t *testing.T) {
	authtest.RolesDecide(t)
	p := newPlacedPeople(t)
	p.place(t, "another-owner", "owner", false) // the instance has one owner
	theirs := func(user, field string) string { return p.stored(t, user, field) }
	sessions := 0
	acts := map[string]wayIn{
		"another role on the instance": {[]string{"developer", "admin"}, func(page *adminops.Service, ctx context.Context, user string) adminops.Result {
			had, to := theirs(user, "role"), "user"
			if had == "user" {
				to = "viewer"
			}
			res := page.SetUserRole(ctx, user, to)
			assert.Equal(t, res.OK, theirs(user, "role") != had, "%+v", res)
			return res
		}},
		"another name": {[]string{"developer", "admin"}, func(page *adminops.Service, ctx context.Context, user string) adminops.Result {
			had := theirs(user, "displayName")
			res := page.UpdateUserProfile(ctx, adminops.UserProfile{UserId: user, DisplayName: had + " again"})
			assert.Equal(t, res.OK, theirs(user, "displayName") != had, "%+v", res)
			return res
		}},
		"the end of a sign-in": {[]string{"developer", "admin"}, func(page *adminops.Service, ctx context.Context, user string) adminops.Result {
			sessions++
			session := fmt.Sprintf("session-%d", sessions)
			p.write(t, "v1:identity:authSession", session, map[string]any{
				"userId": user, "subject": user, "tokenHash": session, "source": "oidc_cookie", "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
			res := page.RevokeUserSession(ctx, "v1:identity:authSession:"+session)
			assert.Equal(t, res.OK, theirs("v1:identity:authSession:"+session, "revokedAt") != "", "%+v", res)
			return res
		}},
	}

	t.Run("while the two owner roles are one", func(t *testing.T) { p.asked(t, acts, "a-viewer", false) })
	require.NoError(t, p.engine.StartOwnership(context.Background(), "a-owner", ""))
	p.handOn(t, "organization", "a-owner", "a-viewer")
	t.Run("whoever owns the organization", func(t *testing.T) { p.asked(t, acts, "a-viewer", true) })
	// The organization is handed on before its owner is suspended, whoever asks.
	for _, role := range []string{"developer", "admin", "owner"} {
		res := p.page.SetUserSuspended(as("a-"+role, role), "v1:identity:user:a-viewer", true, "policy")
		assert.False(t, res.OK, role)
		assert.Equal(t, role != "owner", res.Reason == "organization_owner", "%s: %+v", role, res)
	}
	t.Run("somebody else", func(t *testing.T) { p.asked(t, acts, "another-viewer", false) })
	p.handOn(t, "organization", "a-viewer", "a-user")
	t.Run("whoever handed it on", func(t *testing.T) { p.asked(t, acts, "a-viewer", false) })
}
