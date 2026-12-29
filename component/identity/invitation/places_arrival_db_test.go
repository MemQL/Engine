package invitation_test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/invitation"
	"github.com/MemQL/Engine/component/identity/magiclink"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// Where places decide, everybody who comes in is a member, by an invitation: no setting of the
// node and no saved one lets somebody in without one, or stores another role than a viewer's.
func TestNoSettingMakesAnOwner(t *testing.T) {
	eng, db := realEngine(t)
	gates, err := database.NewGatePool(dbtest.DSN(), 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = gates.Close() })
	store := &identity.Store{Engine: eng, Logger: discardLogger(), DirectDB: func() *sql.DB { return db.DB }, GateDB: func() *sql.DB { return gates }}
	ctx := identity.ContextWithSystemCredentialActor(t.Context())
	stamp := fmt.Sprint(time.Now().UnixNano())
	noSettings := func() {
		_, err := db.NewDelete().Model((*concept.MemoryNode)(nil)).Where("concept = ?", "v1:identity:clusterSettings").Exec(context.Background())
		require.NoError(t, err)
	}
	noSettings()
	t.Cleanup(noSettings)

	owner := "places-owner-" + stamp
	t.Cleanup(func() {
		_, err := db.NewDelete().Model((*concept.MemoryNode)(nil)).Where("id = ?", "v1:identity:user:"+owner).Exec(context.Background())
		require.NoError(t, err)
	})
	grants, members, standings := auth.InstalledGrantSource(), auth.InstalledMembershipSource(), auth.InstalledStandingSource()
	eng.InstallGrantResolution()
	t.Cleanup(func() {
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(members)
		auth.SetStandingSource(standings)
	})
	places := auth.SetPlacesDecide(true)
	t.Cleanup(places)
	require.NoError(t, store.CreateFirstOwner(ctx, owner, "Owner", owner+"@team.test", true, identity.UserProfileSeed{}))
	first, err := store.LookupUserById(ctx, owner)
	require.NoError(t, err)
	require.Equal(t, "owner", first.Role, "the first owner is one")

	seedPrimaryAccountNaming(t, db, "v1:identity:user:"+owner)
	ownerCtx := auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: "v1:identity:user:" + owner, Role: auth.RoleOwner, PrimaryEmail: owner + "@team.test"})
	boot := identity.Config{BaseURL: "https://identity.example.test", RegistrationMode: identity.RegistrationModeOpen, InternalDefaultRole: "owner", InternalDomains: []string{"team.test"}}
	admin, err := adminops.New(&adminops.Service{Engine: eng, AccessRequests: store, Audit: &identity.SlogAuditLogger{Logger: discardLogger()}, Logger: discardLogger(),
		IdentityBaseURL: func(context.Context) string { return boot.BaseURL }})
	require.NoError(t, err)
	issuer := &magiclink.Issuer{Cfg: boot, Store: store, Sender: &joiningMail{}, Logger: discardLogger()}
	verifier := &magiclink.Verifier{Cfg: boot, Store: store, Logger: discardLogger()}

	signsUp := func(email, how string) {
		t.Helper()
		issued, err := issuer.Issue(ctx, magiclink.IssueInput{Email: email, AdminSession: true})
		require.NoError(t, err, how)
		_, err = verifier.Finish(ctx, magiclink.FinishInput{RequestId: issued.RequestId})
		require.ErrorIs(t, err, magiclink.ErrInvitationNotAcceptable, how)
		person, err := store.LookupUserByEmail(ctx, email)
		require.NoError(t, err)
		require.Nil(t, person, how)
	}

	signsUp("node-"+stamp+"@team.test", "the setting of the node")
	for i, word := range []string{"owner", "admin", "developer", "writer", "reader"} {
		require.NoError(t, store.PersistClusterSettings(ctx, identity.ClusterSettingsRow{RegistrationMode: "open", InternalDomains: "team.test", InternalDefaultRole: word}))
		signsUp(fmt.Sprintf("saved-%d-%s@team.test", i, stamp), "the saved word "+word)

		saved := admin.UpdateClusterSettings(ownerCtx, adminops.ClusterSettings{BrandName: "Saved " + word, RegistrationMode: "open", InternalDomains: "team.test", InternalDefaultRole: word})
		require.True(t, saved.OK, "the settings are saved while %q stands in them: %s", word, saved.ErrorMessage)
		row, err := store.ReadClusterSettings(ctx)
		require.NoError(t, err)
		assert.Equal(t, word, row.InternalDefaultRole, "the word stays")
		assert.Equal(t, "Saved "+word, row.BrandName)
	}
	for _, word := range []string{"owner", "manager", "admin"} {
		changed := admin.UpdateClusterSettings(ownerCtx, adminops.ClusterSettings{RegistrationMode: "open", InternalDomains: "team.test", InternalDefaultRole: word})
		assert.False(t, changed.OK, "%q is no word to change to", word)
	}

	made, err := eng.ChangeRoles(ctx, owner, memqlengine.RoleChange{Does: memqlengine.RoleSaved, Name: "Arrives " + stamp, Permissions: []string{"settings/automations"}})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.NewDelete().Model((*concept.MemoryNode)(nil)).Where("concept IN ('v1:rbac:permissionSet', 'v1:rbac:personSet')").Exec(context.Background())
		require.NoError(t, err)
	})
	email, token := "invited-"+stamp+"@team.test", "token-"+stamp
	_, err = eng.Invite(ctx, owner, memqlengine.NewInvitation{ID: "places-" + token, Email: email, TokenHash: invitation.Hash(token), InviterName: "Owner", ExpiresAt: time.Now().Add(time.Hour), Roles: []string{made.Role.ID}})
	require.NoError(t, err)
	_, err = invitation.Accept(ctx, invitation.AcceptDeps{Store: store, Enrolments: &enrolment.Store{Engine: eng, Logger: discardLogger()},
		InternalEmail: boot.IsInternalEmail, InternalDefaultRole: boot.InternalDefaultRole}, token, "")
	require.NoError(t, err)
	person, err := store.LookupUserByEmail(ctx, email)
	require.NoError(t, err)
	require.NotNil(t, person)
	assert.Equal(t, "viewer", person.Role)
	standing, err := eng.StandingOf(ctx, person.ID)
	require.NoError(t, err)
	assert.Equal(t, auth.Standing{Place: auth.PlaceMember, Ticks: []string{"settings/automations"}, Roles: []string{made.Role.Name}}, standing)

	places()
	require.NoError(t, authtest.FromBefore(func() error {
		return store.CreateUserOnFirstLogin(ctx, "places-off-"+stamp, "Off", "off-"+stamp+"@team.test", "developer", true, identity.UserProfileSeed{})
	}))
	off, err := store.LookupUserById(ctx, "places-off-"+stamp)
	require.NoError(t, err)
	assert.Equal(t, "developer", off.Role, "where places do not decide, the role is the one that is named")
}
