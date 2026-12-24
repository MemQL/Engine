package memql

// WHAT SOMEBODY IS IN THE PRIMARY ACCOUNT. While the two owner roles are one, a
// membership of it says that a person belongs there, and the role on their own row
// says what they are.

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// ownedByAnOwner is an engine with a primary account and a custom group in it. It has
// read the roles the program ships and three of the instance's own: a lead's, below
// an administrator, a head's above one, and one that is retired.
func ownedByAnOwner(t *testing.T) *MemQLEngine {
	t.Helper()
	first, second, _ := twoNodes(t)
	writesSeeds(t, first, nil)
	for slug, rank := range map[string]int{"lead": 120, "head": 250, "was-head": 260} {
		ownRole(t, first, slug, rank)
	}
	runServerMutation(t, systemActorContext(context.Background()), first, "createRole", map[string]any{"slug": "was-head", "name": "was-head", "rank": 260, "active": false})
	startsCatalog(t, second)
	seedPrincipal(t, second, "an-owner", auth.RoleOwner)
	seedSelfAccount(t, second, "an-owner")
	seedGroup(t, second, "acct-self", "Primary", "account", "self")
	seedGroup(t, second, "team", "Team", "custom", "self")
	return second
}

// belongs gives a person a membership of the primary account that names a role in it.
func belongs(t *testing.T, e *MemQLEngine, user, named string) {
	t.Helper()
	seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-self-"+user, map[string]any{
		"groupId": conceptIdentityGroup + ":acct-self", "userId": userRef(user), "accountId": conceptAccount + ":self",
		"origin": "added", "status": "active", "organizationRole": named, "addedBy": "an-owner",
	})
}

// shownAs is what an account's list of its people shows each of them as, to whoever asks.
func shownAs(t *testing.T, e *MemQLEngine, asks string, role auth.Role, account string) (map[string]string, error) {
	t.Helper()
	roster, err := hierarchyCall(t, e, asks, role, account, nil)
	if err != nil {
		return nil, err
	}
	shown := map[string]string{}
	for _, raw := range roster["people"].([]any) {
		person := raw.(map[string]any)
		shown[stringFromAny(person["id"])] = stringFromAny(person["role"])
	}
	return shown, nil
}

// TestWhatAPersonIsInThePrimaryAccountIsOnTheirRow: whatever role a membership names,
// more than theirs or less, the account lists a person as what their own role is, and
// they see and change its people when that is an administrator's or more. Somebody
// without a membership is in it by an operator's role alone.
func TestWhatAPersonIsInThePrimaryAccountIsOnTheirRow(t *testing.T) {
	e := ownedByAnOwner(t)
	const none = "without a membership"
	memberships := []string{"developer", "admin", "member", "viewer", "", none}
	for _, person := range []struct {
		role     auth.Role
		is       string // what they are in the account
		operator bool
	}{
		{auth.RoleDeveloper, "developer", true}, {auth.RoleAdmin, "admin", true}, {"head", "viewer", true},
		{auth.RoleWriter, "member", false}, {auth.RoleReader, "viewer", false}, {"lead", "viewer", false},
		{"was-head", "viewer", false}, {"not-read-yet", "viewer", false}, {"", "viewer", false},
	} {
		who := func(named string) string { return "role-" + string(person.role) + "-named-" + named }
		for _, named := range memberships {
			seedPrincipal(t, e, who(named), person.role)
			if named != none {
				belongs(t, e, who(named), named)
			}
		}
		shown, err := shownAs(t, e, "an-owner", auth.RoleOwner, "self")
		require.NoError(t, err)
		for _, named := range memberships {
			is := person.is
			if named == none && !person.operator {
				is = ""
			}
			require.Equal(t, is, shown[who(named)], "what %s is listed as", who(named))

			_, sees := shownAs(t, e, who(named), person.role, "self")
			_, makes := accessChange(t, e, who(named), person.role, "self", map[string]any{"operation": "createGroup", "name": "a group"})
			for what, err := range map[string]error{"sees the people": sees, "makes a group": makes} {
				if is == "developer" || is == "admin" {
					require.NoError(t, err, "%s %s", who(named), what)
				} else {
					require.ErrorContains(t, err, "account_access_refused", "%s %s", who(named), what)
				}
			}
		}
	}
}

// TestSomebodyPutIntoThePrimaryAccountKeepsTheirRole: a change that names no role gives
// none, neither to somebody who is in the account already nor to somebody who is not.
func TestSomebodyPutIntoThePrimaryAccountKeepsTheirRole(t *testing.T) {
	e := ownedByAnOwner(t)
	for _, role := range []string{"developer", "admin", "head", "writer", "lead", "reader", "was-head", "not-read-yet"} {
		is := string(accountRoleForClusterRole(role))
		for _, person := range []string{"a-" + role, "a-new-" + role} {
			seedPrincipal(t, e, person, auth.Role(role))
			if person == "a-"+role {
				belongs(t, e, person, "")
			}
			for _, args := range []map[string]any{
				{"operation": "members"},
				{"operation": "members", "apps": []string{"app:first"}},
				{"operation": "groupMembers", "groupId": "team"},
				{"operation": "groupMembers", "groupId": "team", "remove": true},
			} {
				args["userIds"] = []string{person}
				_, err := accessChange(t, e, "an-owner", auth.RoleOwner, "self", args)
				require.NoError(t, err, "%s: %v", person, args)
				require.Equal(t, role, storedVersionOf(t, e, conceptIdentityUser, person)["role"], "%s: %v", person, args)
				place := membershipRow(t, e, "acct-self", person)
				require.Equal(t, []any{"active", is}, []any{place["status"], place["organizationRole"]}, "%s: %v", person, args)
			}
			require.Equal(t, []any{"app:first"}, membershipRow(t, e, "acct-self", person)["allowedApps"], person)
		}
	}
}

// roleEntries is what the log says of changed roles, oldest first.
func roleEntries(t *testing.T, e *MemQLEngine) []map[string]any {
	t.Helper()
	var rows []memorynodes.MemoryNode
	require.NoError(t, e.database().NewSelect().Model(&rows).Where("concept = ?", conceptIdentityAuditEvent).
		Where("payload->>'action' = ?", "user_role_changed").OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
	entries := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, accountRowPayload(row))
	}
	return entries
}

// TestEveryRoleThatAnAccountChangesIsInTheLog: each person whose role the primary account
// changes has an entry, and nobody whose role stays, whatever else the change is about.
// The entries of one change share a correlationId, and name whoever made it.
func TestEveryRoleThatAnAccountChangesIsInTheLog(t *testing.T) {
	e := ownedByAnOwner(t)
	for person, role := range map[string]auth.Role{
		"a-writer": auth.RoleWriter, "a-user": "user", "a-reader": auth.RoleReader, "a-head": "head", "an-admin": auth.RoleAdmin,
	} {
		seedPrincipal(t, e, person, role)
		belongs(t, e, person, "")
	}
	seedPrincipal(t, e, "a-guest", auth.RoleWriter)
	used := map[any]bool{} // the correlationIds of the changes before
	for _, did := range []struct {
		what, by string
		as       auth.Role
		change   map[string]any
		refused  string
		recorded []string
	}{
		{what: "several, and one of them twice", by: "an-owner", as: auth.RoleOwner,
			change:   map[string]any{"operation": "members", "role": "developer", "userIds": []string{"a-head", "a-reader", "a-head"}},
			recorded: []string{"an-owner, owner: a-head from head to developer", "an-owner, owner: a-reader from reader to developer"}},
		{what: "one whose role is that already", by: "an-owner", as: auth.RoleOwner,
			change:   map[string]any{"operation": "members", "role": "developer", "userIds": []string{"a-head", "a-user"}},
			recorded: []string{"an-owner, owner: a-user from user to developer"}},
		{what: "one whose role is that by its other name", by: "an-owner", as: auth.RoleOwner,
			change: map[string]any{"operation": "members", "role": "member", "userIds": []string{"a-writer"}}},
		{what: "no role is named", by: "an-owner", as: auth.RoleOwner,
			change: map[string]any{"operation": "members", "apps": []string{"app:first"}, "userIds": []string{"a-writer"}}},
		{what: "into the account, and no role is named", by: "an-owner", as: auth.RoleOwner,
			change: map[string]any{"operation": "members", "userIds": []string{"a-guest"}}},
		{what: "into a group", by: "an-owner", as: auth.RoleOwner,
			change: map[string]any{"operation": "groupMembers", "groupId": "team", "userIds": []string{"a-writer"}}},
		{what: "one of them is refused", by: "an-admin", as: auth.RoleAdmin, refused: "account_member_refused",
			change: map[string]any{"operation": "members", "role": "viewer", "userIds": []string{"a-writer", "a-head"}}},
		{what: "out of the account", by: "an-admin", as: auth.RoleAdmin,
			change:   map[string]any{"operation": "members", "remove": true, "userIds": []string{"a-writer"}},
			recorded: []string{"an-admin, admin: a-writer from user to viewer"}},
	} {
		before := len(roleEntries(t, e))
		_, err := accessChange(t, e, did.by, did.as, "self", did.change)
		if did.refused != "" {
			require.ErrorContains(t, err, did.refused, did.what)
		} else {
			require.NoError(t, err, did.what)
		}
		var recorded []string
		var correlationId any
		for _, entry := range roleEntries(t, e)[before:] {
			detail := entry["detail"].(map[string]any)
			recorded = append(recorded, fmt.Sprintf("%s, %s: %s from %s to %s",
				BareShortId(stringFromAny(entry["actorUserId"])), entry["actorRole"], entry["targetId"], detail["oldRole"], detail["newRole"]))
			if correlationId == nil {
				correlationId = entry["correlationId"]
				require.NotEmpty(t, correlationId, did.what)
				require.False(t, used[correlationId], "%s: it shares its correlationId with another change", did.what)
				used[correlationId] = true
			}
			require.Equal(t, correlationId, entry["correlationId"], "%s: its entries do not share their correlationId", did.what)
		}
		require.Equal(t, did.recorded, recorded, did.what)
	}
}

// TestNoRoleIsChangedWithoutItsEntry: while the log takes no entry, an account changes
// nobody's role and says why. What changes no role goes on.
func TestNoRoleIsChangedWithoutItsEntry(t *testing.T) {
	e := ownedByAnOwner(t)
	seedPrincipal(t, e, "a-lead", "lead")
	belongs(t, e, "a-lead", "")
	database := func(statement string) {
		_, err := e.database().ExecContext(context.Background(), statement)
		require.NoError(t, err)
	}
	database(`CREATE FUNCTION no_entry() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the log is full'; END $$`)
	database(`CREATE TRIGGER no_entry BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (NEW.concept = 'v1:identity:auditEvent') EXECUTE FUNCTION no_entry()`)
	asks := func(change map[string]any) error {
		_, err := accessChange(t, e, "an-owner", auth.RoleOwner, "self", change)
		return err
	}
	place := func() map[string]any {
		return map[string]any{"operation": "members", "role": "admin", "userIds": []string{"a-lead"}}
	}

	versions := allRowVersions(t, e)
	for what, change := range map[string]map[string]any{
		"another place":      place(),
		"out of the account": {"operation": "members", "remove": true, "userIds": []string{"a-lead"}},
	} {
		err := asks(change)
		require.ErrorContains(t, err, "recording a changed role", what)
		require.ErrorContains(t, err, "the log is full", what)
		require.Equal(t, versions, allRowVersions(t, e), "%s: something of it was written", what)
		require.Equal(t, "lead", storedVersionOf(t, e, conceptIdentityUser, "a-lead")["role"], what)
	}
	require.NoError(t, asks(map[string]any{"operation": "groupMembers", "groupId": "team", "userIds": []string{"a-lead"}}))

	database(`DROP FUNCTION no_entry() CASCADE`)
	require.NoError(t, asks(place()))
	require.Equal(t, "admin", storedVersionOf(t, e, conceptIdentityUser, "a-lead")["role"])
	require.Len(t, roleEntries(t, e), 1)
}
