package memql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

func nothingToRecord(context.Context, *sql.Tx) error { return nil }

func nothingMissing(context.Context, *sql.Tx) (bool, error) { return false, nil }

// installerLeaves is what the installer's two acts may write, counted: a
// refused act leaves the numbers as they were.
func installerLeaves(t *testing.T, e *MemQLEngine) (rows, settings int) {
	t.Helper()
	require.NoError(t, e.database().NewRaw(`SELECT count(*) FROM identity_ownership`).Scan(context.Background(), &settings))
	return allRowVersions(t, e), settings
}

// installerAudit is the audit entries the installer's acts left, by action.
func installerAudit(t *testing.T, e *MemQLEngine) map[string]map[string]any {
	t.Helper()
	rows, err := authorityRows(context.Background(), e.database(), conceptIdentityAuditEvent)
	require.NoError(t, err)
	out := map[string]map[string]any{}
	for _, row := range rows {
		p := accountRowPayload(row)
		out[stringFromAny(p["action"])] = p
	}
	return out
}

func TestSeparatingTheRolesLeavesBothWithTheirOwner(t *testing.T) {
	e, other := claimedInstance(t)
	ctx := context.Background()
	recorded := 0
	require.NoError(t, e.SeparateOwnership(ctx, func(ctx context.Context, tx *sql.Tx) error {
		recorded++
		// The callback is in the transaction: it sees the roles as separate,
		// and nobody else does yet.
		var separate bool
		require.NoError(t, tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM identity_ownership WHERE account_id = $1)`, "self").Scan(&separate))
		require.True(t, separate)
		_, settings := installerLeaves(t, other)
		require.Zero(t, settings)
		return nil
	}))
	require.Equal(t, 1, recorded)

	v, err := other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "home"})
	require.NoError(t, err)
	require.True(t, v.Instance && v.Organization && v.Reminder, "%+v", v)
	require.False(t, v.Choose || v.Managed || v.Deferred, "%+v", v)
	for _, on := range []*MemQLEngine{e, other} {
		owner := ownSession(t, on, "operator", auth.RoleOwner)
		require.True(t, on.MayAccessAccountContent(owner, "self"))
		require.True(t, on.OrganizationCapable(owner, "self", auth.VerbUpdate, auth.ResourceData))
	}

	entry := installerAudit(t, e)["ownership_separate"]
	require.Equal(t, "success", entry["outcome"])
	require.NotContains(t, entry, "actorUserId", "no person did this")
	require.Equal(t, map[string]any{"actor": "installer", "instance": "operator", "organization": "operator"}, entry["detail"])
}

// The browser's own claim makes the organization's owner a member of it.
// An older owner who never was one is placed the same way.
func TestSeparatingTheRolesPlacesAnOwnerWhoIsNoMember(t *testing.T) {
	e, other := claimedInstance(t)
	seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-self-operator", map[string]any{
		"groupId": conceptIdentityGroup + ":acct-self", "userId": userRef("operator"), "accountId": conceptAccount + ":self", "origin": "added", "status": "removed",
	})
	_, member := boundaryState(t, e, "self").member("operator")
	require.False(t, member)
	require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	_, member = boundaryState(t, other, "self").member("operator")
	require.True(t, member)
}

// Until now an instance role of admin or above opened the organization, with a
// membership on record or without. Those people keep what they had.
func TestSeparatingTheRolesTakesNobodysPlace(t *testing.T) {
	e, other := claimedInstance(t)
	seedPrincipal(t, e, "manager", auth.RoleAdmin)
	seedMembership(t, e, "acct-self", "manager", "active")
	people := map[string]auth.Role{"operator": auth.RoleOwner, "staff": auth.RoleDeveloper, "manager": auth.RoleAdmin, "recipient": "viewer"}
	places := func() map[string]string {
		t.Helper()
		s, out := boundaryState(t, other, "self"), map[string]string{}
		for person, role := range people {
			session := ownSession(t, other, person, role)
			out[person] = fmt.Sprintf("%q opens %v changes %v", s.role(person), other.MayAccessAccountContent(session, "self"),
				other.OrganizationCapable(session, "self", auth.VerbUpdate, auth.ResourceData))
		}
		return out
	}
	before := places()
	require.Equal(t, `"developer" opens true changes true`, before["staff"])
	require.Equal(t, `"admin" opens true changes true`, before["manager"])

	require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	require.Equal(t, before, places())
	require.NoError(t, e.UndoSeparateOwnership(context.Background(), nothingToRecord))
	require.Equal(t, before, places())
}

func TestSeparatingTheRolesIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(*testing.T, *MemQLEngine)
		says    string
	}{
		"nobody owns the instance": {func(t *testing.T, e *MemQLEngine) {
			seedPrincipal(t, e, "operator", auth.RoleDeveloper)
		}, "exactly one active Instance Owner"},
		"two people own the instance": {func(t *testing.T, e *MemQLEngine) {
			seedPrincipal(t, e, "second", auth.RoleOwner)
		}, "exactly one active Instance Owner"},
		"somebody else owns the organization": {func(t *testing.T, e *MemQLEngine) {
			seedSelfAccount(t, e, userRef("recipient"))
		}, "one person has to own both"},
		"the roles are separate": {func(t *testing.T, e *MemQLEngine) {
			require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
		}, "already separate"},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := claimedInstance(t)
			tc.arrange(t, e)
			rows, settings := installerLeaves(t, e)
			err := e.SeparateOwnership(context.Background(), func(context.Context, *sql.Tx) error {
				t.Error("a refused act recorded something")
				return nil
			})
			require.ErrorContains(t, err, tc.says)
			rowsAfter, settingsAfter := installerLeaves(t, e)
			require.Equal(t, rows, rowsAfter)
			require.Equal(t, settings, settingsAfter)
		})
	}
}

// What the callback records and the roles are kept together or not at all.
func TestTheRolesStayAsTheyWereWhenTheRecordFails(t *testing.T) {
	e, _ := claimedInstance(t)
	ctx := context.Background()
	failed := errors.New("the claim could not be recorded")
	fails := func(context.Context, *sql.Tx) error { return failed }

	rows, settings := installerLeaves(t, e)
	require.ErrorIs(t, e.SeparateOwnership(ctx, fails), failed)
	rowsAfter, settingsAfter := installerLeaves(t, e)
	require.Equal(t, rows, rowsAfter)
	require.Equal(t, settings, settingsAfter)

	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	rows, settings = installerLeaves(t, e)
	require.ErrorIs(t, e.UndoSeparateOwnership(ctx, fails), failed)
	rowsAfter, settingsAfter = installerLeaves(t, e)
	require.Equal(t, rows, rowsAfter)
	require.Equal(t, settings, settingsAfter)
}

func TestTheRolesAreSeparatedOnceFromTwoReplicas(t *testing.T) {
	e, other := claimedInstance(t)
	answers := make(chan error, 2)
	for _, on := range []*MemQLEngine{e, other} {
		go func() { answers <- on.SeparateOwnership(context.Background(), nothingToRecord) }()
	}
	a, b := <-answers, <-answers
	if a == nil {
		a, b = b, a
	}
	require.NoError(t, b)
	require.ErrorContains(t, a, "already separate")
}

// The undo leaves the organization's row as it was before the roles were
// separate, so a version that does not know them can save it again.
func TestUndoingTheSeparationRestoresTheOrganization(t *testing.T) {
	e, other := claimedInstance(t)
	ctx := context.Background()
	stored := func() map[string]any {
		p := storedVersionOf(t, other, conceptAccount, "self")
		delete(p, "accessRevision")
		return p
	}
	before := stored()
	for range 2 {
		require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
		require.Equal(t, true, stored()["separateOwnership"])
		recorded := 0
		require.NoError(t, other.UndoSeparateOwnership(ctx, func(context.Context, *sql.Tx) error { recorded++; return nil }))
		require.Equal(t, 1, recorded)
		require.Equal(t, before, stored())
		_, settings := installerLeaves(t, e)
		require.Zero(t, settings)
	}
	entry := installerAudit(t, e)["ownership_undo"]
	require.NotContains(t, entry, "actorUserId", "no person did this")
	require.Equal(t, map[string]any{"actor": "installer", "instance": "operator", "organization": "operator"}, entry["detail"])

	// The browser cannot separate them, as before.
	for _, action := range []string{"start", "claim", "home"} {
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: action})
		require.Error(t, err, action)
	}
	require.True(t, other.MayAccessAccountContent(ownSession(t, other, "operator", auth.RoleOwner), "self"))
}

func TestTheSeparationIsUndoneOnlyWhileOnePersonHoldsBothRoles(t *testing.T) {
	e, _ := claimedInstance(t)
	ctx := context.Background()
	act := func(r OwnershipRequest) {
		t.Helper()
		_, err := e.Ownership(ctx, r)
		require.NoError(t, err, r.Action)
	}
	invite := func(from, to string) {
		t.Helper()
		_, err := e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=state-'LastSent'`)
		require.NoError(t, err)
		act(OwnershipRequest{Actor: from, Action: "invite", Scope: "organization", Email: to + "@example.test", Digest: "proof"})
	}
	refused := func(says string) {
		t.Helper()
		rows, settings := installerLeaves(t, e)
		require.ErrorContains(t, e.UndoSeparateOwnership(ctx, func(context.Context, *sql.Tx) error {
			t.Error("a refused act recorded something")
			return nil
		}), says)
		rowsAfter, settingsAfter := installerLeaves(t, e)
		require.Equal(t, rows, rowsAfter)
		require.Equal(t, settings, settingsAfter)
	}

	refused("not separate")
	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	invite("operator", "recipient")
	refused("invitation is open")
	act(OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
	refused("one person has to own both")

	// Back with one person, and the invitation that followed ran out.
	invite("recipient", "operator")
	act(OwnershipRequest{Actor: "operator", Action: "accept", Digest: "proof"})
	invite("operator", "recipient")
	refused("invitation is open")
	_, err := e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=jsonb_set(state,'{Pending,Expires}', '"2020-01-01T00:00:00Z"')`)
	require.NoError(t, err)
	require.NoError(t, e.UndoSeparateOwnership(ctx, nothingToRecord))
	require.NotContains(t, storedVersionOf(t, e, conceptAccount, "self"), "separateOwnership")
	_, member := boundaryState(t, e, "self").member("recipient")
	require.False(t, member, "the handover's own membership outlived it")
}

// While the roles are separate, a role in the organization says nothing about
// the instance. Once they are one again, everybody is in the organization what
// their instance role is, so the undo waits until nobody is an Admin or
// Developer by the organization alone.
func TestTheUndoWaitsForRolesOfTheOrganizationAlone(t *testing.T) {
	e, _ := claimedInstance(t)
	ctx := context.Background()
	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	give := func(role string) {
		t.Helper()
		roster, err := hierarchyCall(t, e, "operator", auth.RoleOwner, "self", nil)
		require.NoError(t, err)
		_, err = hierarchyCall(t, e, "operator", auth.RoleOwner, "self", map[string]any{
			"operation": "members", "role": role, "userIds": []string{"recipient"}, "revision": roster["revision"]})
		require.NoError(t, err)
	}
	for _, role := range []string{"admin", "developer"} {
		give(role)
		rows, settings := installerLeaves(t, e)
		require.ErrorContains(t, e.UndoSeparateOwnership(ctx, nothingToRecord), "make them Member or Viewer first", role)
		// It goes by what is stored, so the answer is the same where places decide.
		back := auth.SetPlacesDecide(true)
		require.ErrorContains(t, e.CloseOwnershipPage(ctx, nothingToRecord), "make them Member or Viewer first", role)
		back()
		rowsAfter, settingsAfter := installerLeaves(t, e)
		require.Equal(t, rows, rowsAfter)
		require.Equal(t, settings, settingsAfter)
	}
	// Nor does a place count: a Manager by place has no role on the instance there.
	person := storedVersionOf(t, e, conceptIdentityUser, "recipient")
	person["place"] = "manager"
	seedAuthorityFixture(t, e, conceptIdentityUser, "recipient", person)
	back := auth.SetPlacesDecide(true)
	require.ErrorContains(t, e.CloseOwnershipPage(ctx, nothingToRecord), "make them Member or Viewer first")
	back()
	give("member")
	require.NoError(t, e.UndoSeparateOwnership(ctx, nothingToRecord))
}

// TestARoleOnTheInstanceIsNoPlaceInTheOrganization: with separate ownership a place is
// the organization's to give. While somebody has an operator's role on the instance, and
// when they have it no more, they are in the organization what somebody there made them,
// and nothing if nobody did: whatever the role wrote by itself, or was given with. They
// are then among the people in no account, and the organization's owner takes them in
// like anybody.
func TestARoleOnTheInstanceIsNoPlaceInTheOrganization(t *testing.T) {
	installSeededCatalog(t)
	e, other := claimedInstance(t)
	ctx := context.Background()
	seedGroup(t, e, "team", "Team", "custom", "self")
	in := func(group, user string, says map[string]any) {
		t.Helper()
		row := map[string]any{"groupId": conceptIdentityGroup + ":" + group, "userId": userRef(user), "accountId": conceptAccount + ":self", "status": "active"}
		maps.Copy(row, says)
		seedAuthorityFixture(t, e, conceptIdentityGroupMembership, group+"-"+user, row)
	}
	byItself := func(user string) map[string]any { return map[string]any{"origin": "added", "addedBy": user} }
	places := func(by, user, role string) {
		t.Helper()
		_, err := accessChange(t, e, by, auth.RoleOwner, "self", map[string]any{"operation": "members", "role": role, "userIds": []string{user}})
		require.NoError(t, err)
	}
	is := func(user string, role auth.Role) string {
		t.Helper()
		s, session := boundaryState(t, other, "self"), ownSession(t, other, user, role)
		accounts, err := other.PersonAccounts(ctx, user)
		require.NoError(t, err)
		people, err := other.AccountlessPeople(ctx)
		require.NoError(t, err)
		groups := other.membershipsFor(ctx, user).groupIds
		require.Len(t, other.accessGrantGroups(ctx, user, nil), len(groups), "%s: the groups their own access lists", user)
		return fmt.Sprintf("%q opens %t in %d accounts and %d groups, waits %t", s.role(user), other.MayAccessAccountContent(session, "self"), len(accounts), len(groups),
			slices.ContainsFunc(people, func(p AccountlessPerson) bool { return p.ID == user }))
	}

	const (
		admin     = `"admin" opens true in 1 accounts and 1 groups, waits false`
		developer = `"developer" opens true in 1 accounts and 1 groups, waits false`
		member    = `"member" opens true in 1 accounts and 1 groups, waits false`
		viewer    = `"viewer" opens true in 1 accounts and 1 groups, waits false`
		none      = `"" opens false in 1 accounts and 1 groups, waits false`
		waiting   = `"" opens false in 0 accounts and 0 groups, waits true`

		inTheTeamToo = `"admin" opens true in 1 accounts and 2 groups, waits false`
	)

	seedPrincipal(t, e, "appointed", auth.RoleWriter)
	places("operator", "appointed", "admin")
	seedPrincipal(t, e, "suspended", auth.RoleWriter)
	places("operator", "suspended", "admin")
	in("team", "suspended", map[string]any{"origin": "added", "addedBy": "operator"})
	seedInactivePerson(t, e, "suspended", auth.RoleAdmin)
	seedInactivePerson(t, e, "hired-and-suspended", auth.RoleDeveloper)
	in("acct-self", "hired-and-suspended", byItself("hired-and-suspended"))
	seedPrincipal(t, e, "suspended-member", auth.RoleWriter)
	places("operator", "suspended-member", "member")
	seedInactivePerson(t, e, "suspended-member", auth.RoleWriter)
	given := membershipRow(t, e, "acct-self", "suspended-member")
	// They keep what they are when the ownership is separated, like everybody, and find
	// it when they are active again.
	//
	// As long as it is not separate, whoever loses a role is in the organization what
	// their row says, and that they keep.
	seedPrincipal(t, e, "set-back", auth.RoleWriter)
	in("acct-self", "set-back", byItself("set-back"))
	require.Equal(t, member, is("set-back", auth.RoleWriter))
	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	require.Equal(t, given, membershipRow(t, e, "acct-self", "suspended-member"), "a place that did not come with a role is written again")
	seedPrincipal(t, e, "suspended-member", auth.RoleWriter)
	require.Equal(t, member, is("suspended-member", auth.RoleWriter))
	in("acct-self", "hired", byItself("hired"))
	in("acct-self", "invited-as-admin", map[string]any{"origin": "invitation", "addedBy": "operator", "organizationRole": "admin"})
	in("acct-self", "joined", map[string]any{"origin": "domain", "addedBy": ""})
	in("acct-self", "invited", map[string]any{"origin": "invitation", "addedBy": "operator", "organizationRole": "viewer"})
	seedPrincipal(t, e, "chosen", auth.RoleWriter)
	places("operator", "chosen", "member")

	for _, person := range []struct{ user, with, without string }{
		{"appointed", admin, admin},
		{"chosen", member, member},
		{"set-back", member, member},
		{"joined", none, member},
		{"invited", none, viewer},
		{"hired", none, waiting},
		{"suspended", inTheTeamToo, inTheTeamToo},
		{"hired-and-suspended", developer, developer},
		{"invited-as-admin", none, waiting},
	} {
		seedPrincipal(t, e, person.user, auth.RoleAdmin)
		require.Equal(t, person.with, is(person.user, auth.RoleAdmin), "%s, an administrator of the instance", person.user)
		seedPrincipal(t, e, person.user, auth.RoleWriter)
		require.Equal(t, person.without, is(person.user, auth.RoleWriter), "%s, no operator any more", person.user)
		places("operator", person.user, "member")
		taken := member
		if person.user == "suspended" { // and in the team again
			taken = `"member" opens true in 1 accounts and 2 groups, waits false`
		}
		require.Equal(t, taken, is(person.user, auth.RoleWriter), "%s, once they are taken in", person.user)
	}

	// Its owner is in it by owning it.
	seedPrincipal(t, e, "operator", auth.RoleWriter)
	require.Equal(t, `"owner" opens true in 1 accounts and 1 groups, waits false`, is("operator", auth.RoleWriter))

	// Whether they are cannot always be read, and then nobody is.
	blind := &blindTo{names: []string{"'" + conceptAccount + ":self'"}}
	other.database().AddQueryHook(blind)
	blind.while.Store(true)
	require.Empty(t, other.membershipsFor(ctx, "chosen").groupIds)
	_, err := other.freshMemberships(ctx, "chosen")
	require.Error(t, err, "that it could not be read is not told")
	blind.while.Store(false)
	require.Equal(t, member, is("chosen", auth.RoleWriter))
}

// TestSeparatingTheRolesAgainGivesNobodyWhatTheyLost: an administrator keeps their place
// when the ownership is separated, by their owner's word. It is undone, and they are a
// writer now. Separated again they are a member, whether they are active on that day or
// suspended: what was given them once is not theirs again.
func TestSeparatingTheRolesAgainGivesNobodyWhatTheyLost(t *testing.T) {
	installSeededCatalog(t)
	e, other := claimedInstance(t)
	ctx := context.Background()
	people := []string{"active", "suspended"}
	are := func() map[string]auth.AccountRole {
		t.Helper()
		s, is := boundaryState(t, other, "self"), map[string]auth.AccountRole{}
		for _, user := range people {
			is[user] = s.role(user)
		}
		return is
	}
	for _, user := range people {
		seedPrincipal(t, e, user, auth.RoleAdmin)
		seedMembership(t, e, "acct-self", user, "active")
	}
	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	require.Equal(t, map[string]auth.AccountRole{"active": auth.AccountAdmin, "suspended": auth.AccountAdmin}, are())
	require.NoError(t, e.UndoSeparateOwnership(ctx, nothingToRecord))
	for _, user := range people {
		seedPrincipal(t, e, user, auth.RoleWriter)
	}
	seedInactivePerson(t, e, "suspended", auth.RoleWriter)

	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	require.Equal(t, map[string]auth.AccountRole{"active": auth.AccountMember, "suspended": ""}, are(), "nobody suspended has a place")
	seedPrincipal(t, e, "suspended", auth.RoleWriter)
	require.Equal(t, map[string]auth.AccountRole{"active": auth.AccountMember, "suspended": auth.AccountMember}, are())
}

// TestARoleOfTheOrganizationsOwnIsNoPlaceInItEither: a role that is good in the
// organization alone is on the instance's side like every other. With separate ownership
// whoever has one, and whom nobody in the organization took in, waits to be placed. A
// role that is good in a client account alone is a place there, as it always is.
func TestARoleOfTheOrganizationsOwnIsNoPlaceInItEither(t *testing.T) {
	installSeededCatalog(t)
	e, other := claimedInstance(t)
	ctx := context.Background()
	writesSeeds(t, e, nil)
	seedAccountOwnedBy(t, e, "operator", auth.RoleOwner, "client", "Client")
	seedGroup(t, e, "acct-client", "Client", "account", "client")
	for role, account := range map[string]string{"billing": "self", "clerk": "client"} {
		runServerMutation(t, systemActorContext(ctx), e, "createRole", map[string]any{"slug": role, "name": role, "rank": 60, "aliases": []string{}, "accountId": account})
	}
	require.NoError(t, e.ReloadCapabilityCatalog(ctx))
	seedPrincipal(t, e, "of-a-client", "clerk")
	waits := func() []string {
		t.Helper()
		people, err := other.AccountlessPeople(ctx)
		require.NoError(t, err)
		ids := []string{}
		for _, p := range people {
			ids = append(ids, p.ID)
		}
		slices.Sort(ids)
		return ids
	}
	seedPrincipal(t, e, "taken-in", auth.RoleWriter)
	_, err := accessChange(t, e, "operator", auth.RoleOwner, "self", map[string]any{"operation": "members", "role": "member", "userIds": []string{"taken-in"}})
	require.NoError(t, err)
	for _, user := range []string{"taken-in", "was-an-administrator", "never-in-it"} {
		seedPrincipal(t, e, user, "billing")
	}
	// What the instance wrote while they were an administrator.
	seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-self-was-an-administrator", map[string]any{
		"groupId": conceptIdentityGroup + ":acct-self", "userId": userRef("was-an-administrator"), "accountId": conceptAccount + ":self",
		"status": "active", "origin": "added", "addedBy": "was-an-administrator",
	})
	// While the two owner roles are one, a role that names an account is the place.
	require.Equal(t, []string{"recipient"}, waits())
	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	seedPrincipal(t, e, "arrived-since", "billing")
	require.Equal(t, []string{"arrived-since", "never-in-it", "recipient"}, waits(), "whoever was in it before keeps their place")
	// What the instance wrote while somebody was an administrator is no place either.
	seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-self-arrived-since", map[string]any{
		"groupId": conceptIdentityGroup + ":acct-self", "userId": userRef("arrived-since"), "accountId": conceptAccount + ":self",
		"status": "active", "origin": "added", "addedBy": "arrived-since",
	})
	require.Equal(t, []string{"arrived-since", "never-in-it", "recipient"}, waits())
	for _, user := range []string{"arrived-since", "never-in-it"} {
		_, err := accessChange(t, e, "operator", auth.RoleOwner, "self", map[string]any{"operation": "members", "role": "viewer", "userIds": []string{user}})
		require.NoError(t, err)
	}
	require.Equal(t, []string{"recipient"}, waits())
}
