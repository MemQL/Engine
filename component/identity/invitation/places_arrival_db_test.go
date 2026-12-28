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
	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/invitation"
	"github.com/MemQL/Engine/component/identity/magiclink"
)

// Where places decide, everybody who comes in is a member: no setting of the node, no saved
// one and no invitation that was sent before stores another role than a viewer's for them.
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

	isAMember := func(email, how string) {
		t.Helper()
		person, err := store.LookupUserByEmail(ctx, email)
		require.NoError(t, err)
		require.NotNil(t, person, how)
		assert.Equal(t, "viewer", person.Role, how)
		standing, err := eng.StandingOf(ctx, person.ID)
		require.NoError(t, err)
		assert.Equal(t, auth.Standing{Place: auth.PlaceMember}, standing, how)
	}
	signsUp := func(email, how string) {
		t.Helper()
		issued, err := issuer.Issue(ctx, magiclink.IssueInput{Email: email, AdminSession: true})
		require.NoError(t, err, how)
		finished, err := verifier.Finish(ctx, magiclink.FinishInput{RequestId: issued.RequestId})
		require.NoError(t, err, how)
		require.True(t, finished.NewUser)
		isAMember(email, how)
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

	for i, word := range []string{"owner", "admin", "developer", "writer", ""} {
		email, token := fmt.Sprintf("invited-%d-%s@team.test", i, stamp), fmt.Sprintf("token-%d-%s", i, stamp)
		_, err := eng.Execute(auth.ContextWithInternalOrigin(ctx), fmt.Sprintf(
			`mutation createUserInvitation(invitationId: %q, email: %q, tokenHash: %q, expiresAt: %q, inviterId: %q, inviterName: "Owner", role: %q, groupIds: [], accountId: "self")`,
			"places-"+token, email, invitation.Hash(token), time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "v1:identity:user:"+owner, word))
		require.NoError(t, err)
		_, err = invitation.Accept(ctx, invitation.AcceptDeps{Store: store, Enrolments: &enrolment.Store{Engine: eng, Logger: discardLogger()},
			InternalEmail: boot.IsInternalEmail, InternalDefaultRole: boot.InternalDefaultRole}, token, "")
		require.NoError(t, err)
		isAMember(email, "an invitation that says "+word)
	}

	places()
	require.NoError(t, store.CreateUserOnFirstLogin(ctx, "places-off-"+stamp, "Off", "off-"+stamp+"@team.test", "developer", true, identity.UserProfileSeed{}))
	off, err := store.LookupUserById(ctx, "places-off-"+stamp)
	require.NoError(t, err)
	assert.Equal(t, "developer", off.Role, "where places do not decide, the role is the one that is named")
}
