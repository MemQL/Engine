package memql

// WHAT THE LOG HOLDS OF AN ORGANIZATION'S PEOPLE AND GROUPS. Whoever is given a place,
// another one or none, and whatever is done to a group, leaves an entry of its own, stored
// with the change or not at all.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// seedsAnOrganizationOwner gives the primary account an owner of its own, org-owner, who has no
// role of the instance's. Each of these people is a Developer there with their approval.
func seedsAnOrganizationOwner(t *testing.T, e *MemQLEngine, developers ...string) {
	t.Helper()
	seedPrincipal(t, e, "org-owner", clientOwnerRole)
	admitToAccount(t, e, "self", "org-owner", auth.AccountMember)
	for _, who := range developers {
		admitToAccount(t, e, "self", who, auth.AccountDeveloper)
	}
	seedAuthorityFixture(t, e, conceptAccount, "self", map[string]any{"ownerUserId": userRef("org-owner"), "name": "Primary", "status": "active", "domainStatus": "unverified", "separateOwnership": true})
}

// ownedByTwo is ownedByAnOwner's engine with the two owner roles separate: an-owner has
// the instance, and org-owner the organization.
func ownedByTwo(t *testing.T) *MemQLEngine {
	t.Helper()
	e := ownedByAnOwner(t)
	seedsAnOrganizationOwner(t, e)
	return e
}

// peopleLog is what the log says of places and groups, oldest first, and the entries.
func peopleLog(t *testing.T, e *MemQLEngine) (said []string, entries []map[string]any) {
	t.Helper()
	var rows []memorynodes.MemoryNode
	require.NoError(t, e.database().NewSelect().Model(&rows).Where("concept = ?", conceptIdentityAuditEvent).
		Where("payload->>'action' LIKE ?", "group%").OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
	for _, row := range rows {
		entry := accountRowPayload(row)
		detail := entry["detail"].(map[string]any)
		by := BareShortId(stringFromAny(entry["actorUserId"]))
		if as := stringFromAny(detail["actor"]); as != "" {
			by = strings.TrimSpace(by + " " + as)
		}
		line := fmt.Sprintf("%s: %s", by, entry["action"])
		switch entry["targetType"] {
		case "groupMembership":
			require.Equal(t, stringFromAny(detail["groupId"])+"-"+stringFromAny(detail["userId"]), entry["targetId"])
			line += fmt.Sprintf(" %s in %s", detail["userId"], detail["groupId"])
		case "group":
			line += " " + stringFromAny(detail["name"])
		default:
			t.Fatalf("an entry about %v", entry["targetType"])
		}
		for _, what := range []string{"oldRole", "newRole", "oldApps", "newApps", "oldName", "membershipsRemoved", "self"} {
			if value, said := detail[what]; said {
				line += fmt.Sprintf(" %s=%v", what, value)
			}
		}
		require.Equal(t, conceptAccount+":self", detail["accountId"])
		require.Equal(t, []any{"admin", "success"}, []any{entry["category"], entry["outcome"]})
		require.NotEmpty(t, entry["correlationId"])
		said, entries = append(said, line), append(entries, entry)
	}
	return said, entries
}

// TestEveryPlaceInTheOrganizationIsInTheLog: with two owners a place is a role in the
// organization, and nobody's role on the instance changes with it.
func TestEveryPlaceInTheOrganizationIsInTheLog(t *testing.T) {
	e := ownedByTwo(t)
	for who, place := range map[string]auth.AccountRole{"a-member": auth.AccountMember, "a-viewer": auth.AccountViewer, "an-admin": auth.AccountAdmin} {
		seedPrincipal(t, e, who, auth.RoleWriter)
		admitToAccount(t, e, "self", who, place)
	}
	for _, who := range []string{"a-guest", "a-lead"} {
		seedPrincipal(t, e, who, auth.RoleWriter)
	}
	// An operator of the instance whom the organization never took in: the row is
	// there, and it is no place.
	seedPrincipal(t, e, "a-dev", auth.RoleDeveloper)
	belongs(t, e, "a-dev", "developer")

	members := func(change map[string]any, users ...string) map[string]any {
		change["operation"], change["userIds"] = "members", users
		return change
	}
	team := func(change map[string]any, users ...string) map[string]any {
		change["operation"], change["groupId"], change["userIds"] = "groupMembers", "team", users
		return change
	}
	for _, did := range []struct {
		what, by string
		as       auth.Role
		change   map[string]any
		refused  string
		recorded []string
	}{
		{what: "another role, and one of them twice", by: "org-owner", as: clientOwnerRole,
			change: members(map[string]any{"role": "admin"}, "a-member", "a-viewer", "a-member"),
			recorded: []string{
				"org-owner: group_member_changed a-member in acct-self oldRole=member newRole=admin",
				"org-owner: group_member_changed a-viewer in acct-self oldRole=viewer newRole=admin"}},
		{what: "the role that they have", by: "org-owner", as: clientOwnerRole,
			change: members(map[string]any{"role": "admin"}, "a-member")},
		{what: "somebody new", by: "org-owner", as: clientOwnerRole,
			change:   members(map[string]any{"role": "member"}, "a-guest"),
			recorded: []string{"org-owner: group_member_added a-guest in acct-self newRole=member"}},
		{what: "somebody new to whom no role is given", by: "org-owner", as: clientOwnerRole,
			change:   members(map[string]any{}, "a-lead"),
			recorded: []string{"org-owner: group_member_added a-lead in acct-self newRole=viewer"}},
		{what: "somebody of the instance is taken in", by: "org-owner", as: clientOwnerRole,
			change:   members(map[string]any{"role": "developer"}, "a-dev"),
			recorded: []string{"org-owner: group_member_changed a-dev in acct-self newRole=developer"}},
		{what: "only these apps", by: "org-owner", as: clientOwnerRole,
			change:   members(map[string]any{"role": "member", "apps": []string{"app:first"}}, "a-guest"),
			recorded: []string{"org-owner: group_member_changed a-guest in acct-self newApps=[app:first]"}},
		{what: "the apps that they have", by: "org-owner", as: clientOwnerRole,
			change: members(map[string]any{"role": "member", "apps": []string{"app:first"}}, "a-guest")},
		{what: "into a group", by: "an-admin", as: auth.RoleWriter,
			change:   team(map[string]any{}, "a-guest"),
			recorded: []string{"an-admin: group_member_added a-guest in team"}},
		{what: "somebody who is in the group", by: "an-admin", as: auth.RoleWriter,
			change: team(map[string]any{}, "a-guest")},
		{what: "somebody above whoever asks is refused, and with them the others", by: "an-admin", as: auth.RoleWriter, refused: "account_member_refused",
			change: members(map[string]any{"role": "viewer"}, "a-guest", "a-dev")},
		{what: "out of the organization, and so out of its groups", by: "org-owner", as: clientOwnerRole,
			change: members(map[string]any{"remove": true}, "a-guest"),
			recorded: []string{
				"org-owner: group_member_removed a-guest in acct-self oldRole=member oldApps=[app:first]",
				"org-owner: group_member_removed a-guest in team"}},
		{what: "somebody leaves", by: "a-lead", as: auth.RoleWriter,
			change:   map[string]any{"operation": "leave", "groupId": "acct-self"},
			recorded: []string{"a-lead: group_member_removed a-lead in acct-self oldRole=viewer self=true"}},
	} {
		before, _ := peopleLog(t, e)
		roles := len(roleEntries(t, e))
		_, err := accessChange(t, e, did.by, did.as, "self", did.change)
		if did.refused != "" {
			require.ErrorContains(t, err, did.refused, did.what)
		} else {
			require.NoError(t, err, did.what)
		}
		said, entries := peopleLog(t, e)
		require.Equal(t, did.recorded, append([]string(nil), said[len(before):]...), did.what)
		for _, entry := range entries[len(before):] {
			require.Equal(t, entries[len(before)]["correlationId"], entry["correlationId"], did.what)
			require.Equal(t, string(did.as), entry["actorRole"], did.what)
		}
		require.Len(t, roleEntries(t, e), roles, "%s: a role on the instance changed", did.what)
	}
}

// TestEveryChangeOfAGroupIsInTheLog, whoever owns what.
func TestEveryChangeOfAGroupIsInTheLog(t *testing.T) {
	for what, instance := range map[string]struct {
		of func(*testing.T) *MemQLEngine
		by string
		as auth.Role
	}{
		"one owner":  {ownedByAnOwner, "an-owner", auth.RoleOwner},
		"two owners": {ownedByTwo, "org-owner", clientOwnerRole},
	} {
		t.Run(what, func(t *testing.T) {
			e := instance.of(t)
			seedPrincipal(t, e, "a-member", auth.RoleWriter)
			admitToAccount(t, e, "self", "a-member", auth.AccountMember)
			account := storedVersionOf(t, e, conceptAccount, "self")
			account["allowedApps"] = []string{"app:first"}
			seedAuthorityFixture(t, e, conceptAccount, "self", account)
			for _, did := range []struct {
				change   map[string]any
				recorded []string
			}{
				{map[string]any{"operation": "groupMembers", "groupId": "team", "userIds": []string{"a-member"}}, []string{"group_member_added a-member in team"}},
				{map[string]any{"operation": "createGroup", "name": "Second"}, []string{"group_created Second"}},
				{map[string]any{"operation": "updateGroup", "groupId": "team", "name": "The team"}, []string{"group_updated The team oldName=Team"}},
				{map[string]any{"operation": "updateGroup", "groupId": "team", "description": "who does it"}, []string{"group_updated The team"}},
				{map[string]any{"operation": "groupApps", "groupId": "team", "apps": []string{"app:first"}}, []string{"group_updated The team newApps=[app:first]"}},
				{map[string]any{"operation": "groupApps", "groupId": "team", "apps": []string{}}, []string{"group_updated The team oldApps=[app:first] newApps=[]"}},
				{map[string]any{"operation": "archiveGroup", "groupId": "team"}, []string{"group_member_removed a-member in team", "group_archived The team membershipsRemoved=1"}},
			} {
				before, _ := peopleLog(t, e)
				_, err := accessChange(t, e, instance.by, instance.as, "self", did.change)
				require.NoError(t, err, "%v", did.change)
				said, _ := peopleLog(t, e)
				var recorded []string
				for _, line := range did.recorded {
					recorded = append(recorded, instance.by+": "+line)
				}
				require.Equal(t, recorded, append([]string(nil), said[len(before):]...), "%v", did.change)
			}
		})
	}
}

// TestNoPlaceAndNoGroupIsChangedWithoutItsEntry: while the log takes no entry, nothing of
// the change is stored, and whoever asked is told why.
func TestNoPlaceAndNoGroupIsChangedWithoutItsEntry(t *testing.T) {
	e := ownedByTwo(t)
	seedPrincipal(t, e, "a-member", auth.RoleWriter)
	admitToAccount(t, e, "self", "a-member", auth.AccountMember)
	seedMembership(t, e, "team", "a-member", "active")
	database := func(statement string) {
		_, err := e.database().ExecContext(context.Background(), statement)
		require.NoError(t, err)
	}
	database(`CREATE FUNCTION no_entry() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the log is full'; END $$`)
	database(`CREATE TRIGGER no_entry BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (NEW.concept = 'v1:identity:auditEvent') EXECUTE FUNCTION no_entry()`)
	changes := map[string]map[string]any{
		"another place":           {"operation": "members", "role": "admin", "userIds": []string{"a-member"}},
		"out of the organization": {"operation": "members", "remove": true, "userIds": []string{"a-member"}},
		"out of a group":          {"operation": "groupMembers", "groupId": "team", "remove": true, "userIds": []string{"a-member"}},
		"a new group":             {"operation": "createGroup", "name": "Second"},
		"another name":            {"operation": "updateGroup", "groupId": "team", "name": "The team"},
		"no group any more":       {"operation": "archiveGroup", "groupId": "team"},
	}
	versions := allRowVersions(t, e)
	for what, change := range changes {
		_, err := accessChange(t, e, "org-owner", clientOwnerRole, "self", change)
		require.ErrorContains(t, err, "account_access: recording", what)
		require.ErrorContains(t, err, "the log is full", what)
		require.Equal(t, versions, allRowVersions(t, e), "%s: something of it was written", what)
	}
	database(`DROP FUNCTION no_entry() CASCADE`)
	_, err := accessChange(t, e, "org-owner", clientOwnerRole, "self", changes["another place"])
	require.NoError(t, err)
	require.Equal(t, "admin", membershipRow(t, e, "acct-self", "a-member")["organizationRole"])
}

// TestAPlaceThatNoPersonGivesSaysSo: separating the two roles gives people the places they
// had by their role on the instance, on the owner's approval and by the installer's hand.
func TestAPlaceThatNoPersonGivesSaysSo(t *testing.T) {
	e := ownedByAnOwner(t)
	seedPrincipal(t, e, "a-dev", auth.RoleDeveloper)
	require.NoError(t, e.SeparateOwnership(context.Background(), func(context.Context, *sql.Tx) error { return nil }))
	said, entries := peopleLog(t, e)
	require.Equal(t, []string{"installer: group_member_added an-owner in acct-self", "an-owner installer: group_member_added a-dev in acct-self newRole=developer"}, said)
	require.Equal(t, entries[0]["correlationId"], entries[1]["correlationId"])
}
