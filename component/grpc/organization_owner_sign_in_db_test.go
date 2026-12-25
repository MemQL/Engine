package memql

// WHO MAKES A WAY IN AS THE ORGANIZATION'S OWNER. Once two people hold the two
// owner roles, the Organization Owner's role on the instance can be as low as a
// Viewer's, and everybody who manages people ranks above it. Whoever signs in as
// them has the whole organization, so a way in as them is the Instance Owner's alone
// to make. The people page is asked for each here, against one engine, before and
// after handovers that are made as the ownership page makes them.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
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

func TestOnlyTheInstanceOwnerMakesAWayInAsTheOrganizationsOwner(t *testing.T) {
	p := newPlacedPeople(t)
	p.page.IdentityBaseURL = func(context.Context) string { return "https://identity.example.test" }
	p.place(t, "another-owner", "owner", false) // the instance has one owner

	as := func(person, role string) context.Context {
		return auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
			UserId: "v1:identity:user:" + person, PrimaryEmail: person + "@example.test", Role: auth.Role(role),
		}), &auth.TokenInfo{Subject: "v1:identity:user:" + person})
	}
	// asked has everybody who may let people in ask for each way in as the person.
	asked := func(t *testing.T, person string, ownsTheOrganization bool) {
		t.Helper()
		for name, way := range waysToLetSomebodyIn {
			for _, role := range way.roles {
				res := way.make(p.page, as("a-"+role, role), "v1:identity:user:"+person)
				if !ownsTheOrganization {
					assert.True(t, res.OK, "%s for %s, asked for by the role %s: %s", name, person, role, res.ErrorMessage)
					continue
				}
				assert.False(t, res.OK, "%s for %s, asked for by the role %s: it was made", name, person, role)
				assert.EqualValues(t, adminops.CodePermissionDenied, res.Code, "%s, asked for by the role %s: %s", name, role, res.ErrorMessage)
				assert.Equal(t, "organization_owner", res.Reason, "%s, asked for by the role %s", name, role)
				assert.Empty(t, res.EnrolmentURL+res.RecoveryKey, "%s, asked for by the role %s: something to sign in with came back", name, role)
			}
			res := way.make(p.page, as("a-owner", "owner"), "v1:identity:user:"+person)
			assert.True(t, res.OK, "%s for %s, asked for by the Instance Owner: %s", name, person, res.ErrorMessage)
		}
	}
	// handOn hands the organization on.
	handOn := func(t *testing.T, from, to string) {
		t.Helper()
		for _, step := range []memqlengine.OwnershipRequest{
			{Actor: from, Action: "invite", Scope: "organization", Email: to + "@example.test", Subject: to, Digest: "for-" + to},
			{Actor: to, Action: "accept", Digest: "for-" + to},
		} {
			_, err := p.engine.Ownership(context.Background(), step)
			require.NoError(t, err, "%s: %s", to, step.Action)
		}
	}

	t.Run("while the two owner roles are one", func(t *testing.T) { asked(t, "a-viewer", false) })

	require.NoError(t, p.engine.StartOwnership(context.Background(), "a-owner", ""))
	t.Run("while the organization has no owner yet", func(t *testing.T) { asked(t, "a-viewer", false) })

	handOn(t, "a-owner", "a-viewer")
	require.Equal(t, "viewer", p.stored(t, "v1:identity:user:a-viewer", "role"), "the handover leaves their role on the instance as it is")
	t.Run("a Viewer who owns the organization", func(t *testing.T) { asked(t, "a-viewer", true) })
	t.Run("somebody else", func(t *testing.T) { asked(t, "another-viewer", false) })

	handOn(t, "a-viewer", "a-user")
	t.Run("a User who owns the organization", func(t *testing.T) { asked(t, "a-user", true) })
	t.Run("whoever handed it on", func(t *testing.T) { asked(t, "a-viewer", false) })

	// An Admin of the instance who owns the organization makes their own, as ever. A
	// Developer ranks above them, and it does not help.
	handOn(t, "a-user", "a-admin")
	for name, way := range waysToLetSomebodyIn {
		own := way.make(p.page, as("a-admin", "admin"), "v1:identity:user:a-admin")
		assert.True(t, own.OK, "%s for themselves: %s", name, own.ErrorMessage)
	}
	res := p.page.IssueEnrolmentLink(as("a-developer", "developer"), adminops.EnrolmentLink{UserId: "v1:identity:user:a-admin"})
	assert.Equal(t, "organization_owner", res.Reason, "a Developer asks for a link for an Admin who owns the organization: %+v", res)
}
