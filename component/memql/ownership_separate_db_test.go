package memql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

func nothingToRecord(context.Context, *sql.Tx) error { return nil }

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
// the instance. Once they are one again, an Admin or Developer of the
// organization would choose instance roles, so the undo waits until nobody
// holds one by the organization alone.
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
		rowsAfter, settingsAfter := installerLeaves(t, e)
		require.Equal(t, rows, rowsAfter)
		require.Equal(t, settings, settingsAfter)
	}
	give("member")
	require.NoError(t, e.UndoSeparateOwnership(ctx, nothingToRecord))
}
