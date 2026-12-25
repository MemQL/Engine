package memql

import (
	"fmt"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// groupOf is a group of a roster.
func groupOf(t *testing.T, roster map[string]any, id string) map[string]any {
	t.Helper()
	for _, group := range roster["groups"].([]any) {
		if group := group.(map[string]any); group["id"] == id {
			return group
		}
	}
	t.Fatalf("the roster has no group %q: %v", id, roster["groups"])
	return nil
}

// WHOEVER PUTS SOMEBODY INTO A GROUP LEARNS WHAT IT GIVES AND WHAT IT TAKES. A client's
// administrator may read no grant, and reads the names of what this account's groups have
// been granted: no other subject's, none that was revoked, and never the grant itself.
func TestAnAccountsManagersReadWhatItsGroupsGive(t *testing.T) {
	e, account, revision := hierarchyFixture(t)
	owner := func(args map[string]any) map[string]any {
		args["revision"] = revision
		next, err := hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, args)
		require.NoError(t, err)
		revision = fmt.Sprint(next["revision"])
		return next
	}
	owner(map[string]any{"operation": "members", "userIds": []string{"member"}, "role": "admin"})
	made := owner(map[string]any{"operation": "createGroup", "name": "Sellers"})
	sellers := fmt.Sprint(made["groupId"])
	quiet := fmt.Sprint(owner(map[string]any{"operation": "createGroup", "name": "Quiet"})["groupId"])

	allow := func(subjectKind, subject, verb, resource string) string {
		return writeGrant(t, e, subjectKind, subject, verb, resource, auth.GrantAllow)
	}
	allow(auth.SubjectKindGroup, sellers, auth.VerbRead, "app:whole-sale")
	allow(auth.SubjectKindGroup, "v1:identity:group:"+sellers, auth.VerbExecute, "app:people/manage")
	allow(auth.SubjectKindGroup, sellers, auth.VerbCreate, auth.ResourcePrincipal)
	allow(auth.SubjectKindGroup, "acct-other", auth.VerbRead, "app:others")
	allow(auth.SubjectKindUser, sellers, auth.VerbRead, "app:persons")
	deactivateGrant(t, e, allow(auth.SubjectKindGroup, sellers, auth.VerbRead, "app:revoked"))
	writeGrant(t, e, auth.SubjectKindGroup, sellers, auth.VerbRead, "app:commerce", auth.GrantDeny)

	state, err := hierarchyCall(t, e, "member", auth.Role("viewer"), account, nil)
	require.NoError(t, err)
	group := groupOf(t, state, sellers)
	require.Equal(t, []any{"Add people", "People: manage", "Whole sale"}, group["gives"])
	require.Equal(t, []any{"Commerce"}, group["denies"])
	require.EqualValues(t, 0, group["givesMore"])
	require.EqualValues(t, 0, group["deniesMore"])
	group = groupOf(t, state, quiet)
	require.Equal(t, []any{}, group["gives"])
	require.Equal(t, []any{}, group["denies"])
	require.Equal(t, true, state["ownershipSeparate"], "a client account has its own owner")

	// More than a person reads are counted.
	for i := range accessNames + 3 {
		allow(auth.SubjectKindGroup, quiet, auth.VerbRead, fmt.Sprintf("app:many%02d", i))
	}
	state, err = hierarchyCall(t, e, "member", auth.Role("viewer"), account, nil)
	require.NoError(t, err)
	group = groupOf(t, state, quiet)
	require.Len(t, group["gives"], accessNames)
	require.Equal(t, "Many00", group["gives"].([]any)[0])
	require.EqualValues(t, 3, group["givesMore"])

	// The primary owner outside the account sees its people, to replace its owner, and a
	// developer of the instance its list of apps. Neither manages it.
	seedSelfAccount(t, e, userRef("primary-owner"))
	seedPrincipal(t, e, "staff", auth.RoleDeveloper)
	revision = fmt.Sprint(state["revision"])
	owner(map[string]any{"operation": "members", "userIds": []string{"primary-owner"}, "remove": true})
	for who, role := range map[string]auth.Role{"primary-owner": auth.RoleOwner, "staff": auth.RoleDeveloper} {
		state, err := hierarchyCall(t, e, who, role, account, nil)
		require.NoError(t, err)
		require.Equal(t, false, state["canManageMembers"], who)
		require.NotContains(t, state, "ownershipSeparate", who)
		require.Equal(t, who == "primary-owner", len(state["groups"].([]any)) > 0, who)
		for _, group := range state["groups"].([]any) {
			for _, field := range []string{"gives", "denies", "givesMore", "deniesMore", "listsApps"} {
				require.NotContains(t, group, field, who)
			}
		}
	}
	_, err = hierarchyCall(t, e, "developer-a", auth.Role("viewer"), account, nil)
	require.ErrorContains(t, err, "account_access_refused")
}

// A GROUP WITHOUT A LIST OF APPS IS NOT ONE WHOSE LIST IS EMPTY. The first leaves its people
// what else gives them an app, the second closes every app to them, and so does a list that
// is stored as null. An account's managers read which it is, as the engine goes by it.
func TestAnAccountsManagersReadWhetherAGroupListsApps(t *testing.T) {
	e, account, _ := hierarchyFixture(t)
	for name, c := range map[string]struct {
		stored map[string]any
		lists  bool
		apps   []any
		opens  bool
	}{
		"no list":             {nil, false, []any{}, true},
		"an emptied list":     {map[string]any{"allowedApps": []string{}}, true, []any{}, false},
		"a list that is null": {map[string]any{"allowedApps": nil}, true, []any{}, false},
		"a list":              {map[string]any{"allowedApps": []string{"app:first"}}, true, []any{"app:first"}, true},
		"a list of others":    {map[string]any{"allowedApps": []string{"app:second"}}, true, []any{"app:second"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			row, found, err := authorityRow(t.Context(), e.database(), conceptIdentityGroup, "acct-client")
			require.NoError(t, err)
			require.True(t, found)
			group := accountRowPayload(row)
			delete(group, "allowedApps")
			maps.Copy(group, c.stored)
			seedAuthorityFixture(t, e, conceptIdentityGroup, "acct-client", group)

			state, err := hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, nil)
			require.NoError(t, err)
			read := groupOf(t, state, "acct-client")
			require.Equal(t, c.lists, read["listsApps"])
			require.Equal(t, c.apps, read["apps"])

			granted := auth.Decision{Held: true, Source: auth.SourceGroup, Verb: auth.VerbRead, Resource: "app:first"}
			member := auth.Subject{UserId: "member", Role: auth.Role("viewer")}
			require.Equal(t, c.opens, e.accountHierarchyDecision(rankActorCtx("member", auth.Role("viewer")), account, member, granted).Held)
		})
	}
}

// In the instance's own account it is as the changes there have it: the roles of the
// instance count for it until its ownership is separate.
func TestAnAccountsManagersReadWhetherItsOwnershipIsSeparate(t *testing.T) {
	e, _ := claimedInstance(t)
	state, err := hierarchyCall(t, e, "staff", auth.RoleDeveloper, "self", nil)
	require.NoError(t, err)
	require.Equal(t, false, state["ownershipSeparate"])
	require.Equal(t, true, state["primary"])

	e, _ = ownerFixture(t, "")
	_, err = e.Ownership(t.Context(), OwnershipRequest{Actor: "operator", Action: "claim"})
	require.NoError(t, err)
	state, err = hierarchyCall(t, e, "operator", auth.RoleOwner, "self", nil)
	require.NoError(t, err)
	require.Equal(t, true, state["ownershipSeparate"])
}

// WHOEVER MANAGES AN ACCOUNT READS WHOM THEY MAY INVITE, before they ask anybody to approve
// an invitation that is refused afterwards: the roles below their own there, and in the
// instance's own account none that looks after the instance. It is absent for whoever
// invites nobody, and where no page takes an invitation.
func TestAnAccountsManagersReadWhomTheyMayInvite(t *testing.T) {
	e, account, revision := hierarchyFixture(t)
	reads := func(e *MemQLEngine, who string, role auth.Role, account string) map[string]any {
		t.Helper()
		state, err := hierarchyCall(t, e, who, role, account, nil)
		require.NoError(t, err)
		return state
	}
	require.NotContains(t, reads(e, "client-owner", "viewer", account), "invites", "no page takes an invitation")

	e.SetInvitationPage(true)
	require.Equal(t, []any{"developer", "admin", "member", "viewer"}, reads(e, "client-owner", "viewer", account)["invites"])
	_, err := hierarchyCall(t, e, "client-owner", "viewer", account, map[string]any{"revision": revision, "operation": "members", "userIds": []string{"member"}, "role": "admin"})
	require.NoError(t, err)
	require.Equal(t, []any{"member", "viewer"}, reads(e, "member", "viewer", account)["invites"], "a client's administrator")

	// Whoever looks after the instance invites into a client's account by the place that it
	// gave them, which is a developer's for one of these, and by none of their own.
	seedSelfAccount(t, e, userRef("primary-owner"))
	seedPrincipal(t, e, "staff", auth.RoleDeveloper)
	require.Equal(t, []any{"admin", "member", "viewer"}, reads(e, "primary-owner", auth.RoleOwner, account)["invites"])
	require.NotContains(t, reads(e, "staff", auth.RoleDeveloper, account), "invites", "they see its people, and are not of them")

	e, _ = claimedInstance(t)
	e.SetInvitationPage(true)
	require.Equal(t, []any{"member", "viewer"}, reads(e, "staff", auth.RoleDeveloper, "self")["invites"])
	// This catalog gives no role the right to admit people to the instance.
	previous := auth.InstalledCapabilityCatalog()
	t.Cleanup(func() { auth.SetCapabilityCatalog(previous) })
	auth.SetCapabilityCatalog(staffCatalog{})
	require.NotContains(t, reads(e, "staff", auth.RoleDeveloper, "self"), "invites", "whoever may admit nobody")
}

func TestWhatAGrantIsCalled(t *testing.T) {
	for _, c := range []struct{ verb, resource, want string }{
		{"read", "app:deployables", "Deployables"},
		{"execute", "app:people/manage", "People: manage"},
		{"execute", "app:people/see_all/of-it", "People: see all of it"},
		{"read", "app:people/manage", "People: manage (see)"},
		{"update", "app:commerce", "Commerce (change)"},
		{"read", "principal", "See people"},
		{"delete", "principal", "Remove people"},
		{"execute", "deployment", "Run deployments"},
		{"create", "admission", "Add invitations"},
		{"create", "ledger-entry", "Add ledger entry"},
		{"read", "app:", "Something without a name"},
		{"read", " \u202e", "Something without a name"},
		{"read", "app:pay\u202e\n<b>roll", "Pay b roll"},
	} {
		require.Equal(t, c.want, accessName(c.verb, c.resource), "%s %q", c.verb, c.resource)
	}
	long := accessName("read", "app:"+fmt.Sprintf("%0200d", 7))
	require.LessOrEqual(t, len([]rune(long)), 60)
}
