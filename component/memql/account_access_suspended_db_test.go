package memql

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// WHETHER SOMEBODY IS SUSPENDED MAKES NO DIFFERENCE TO WHO TAKES THEM OUT OF AN
// ACCOUNT.
//
// Whoever suspends a person ends what that person has, and a place in an account is
// part of it. So the same change is asked for about an active person and about a
// suspended one: by people above, at and below the role that each has in the account,
// through the account's own group and through a custom group in it. Both have one
// answer, and so has the same about a person whose account was deleted, whose row keeps
// their role and nothing personal. A place is given to active people only, and nobody
// takes out an id that names no person.
func TestASuspendedPersonIsTakenOutOfAnAccountLikeAnActiveOne(t *testing.T) {
	const viewer, notBelow, outside = auth.Role("viewer"), "account_member_refused", "account_access_refused"
	e, client, _ := hierarchyFixture(t)
	installSeededCatalog(t)
	seedAccountOwnedBy(t, e, "primary-owner", auth.RoleOwner, "self", "Primary")
	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	seedPrincipal(t, e, "staff-developer", auth.RoleDeveloper)
	seedPrincipal(t, e, "staff-admin", auth.RoleAdmin)
	for _, account := range []string{client, "self"} {
		seedGroup(t, e, "team-"+account, "Team", "custom", account)
	}
	// in puts a person in the account, as one of its managers left them there, and in
	// its custom group.
	in := func(account, user string, place auth.AccountRole) {
		for _, group := range []string{"acct-" + account, "team-" + account} {
			seedAuthorityFixture(t, e, conceptIdentityGroupMembership, group+"-"+user, map[string]any{
				"groupId": group, "userId": user, "accountId": account, "status": "active", "origin": "added",
				"organizationRole": string(place), "clientApprovedBy": "client-owner",
			})
		}
	}
	in(client, "client-admin", auth.AccountAdmin)
	seedPrincipal(t, e, "client-admin", viewer)

	for i, tc := range []struct {
		account, by string
		as          auth.Role        // the role on the instance of whoever asks
		role        auth.Role        // and of the person
		place       auth.AccountRole // the person's role in the account
		refused     string
	}{
		{client, "client-owner", clientOwnerRole, viewer, auth.AccountDeveloper, ""},
		{client, "client-owner", clientOwnerRole, auth.RoleDeveloper, auth.AccountAdmin, ""},
		{client, "client-admin", viewer, viewer, auth.AccountMember, ""},
		{client, "client-admin", viewer, auth.RoleDeveloper, auth.AccountViewer, ""},
		{client, "client-admin", viewer, viewer, auth.AccountAdmin, notBelow},
		{client, "client-admin", viewer, viewer, auth.AccountDeveloper, notBelow},
		{client, "client-admin", viewer, auth.RoleOwner, auth.AccountMember, ""},
		{client, "client-admin", viewer, auth.RoleOwner, auth.AccountAdmin, notBelow},
		{client, "staff-developer", auth.RoleDeveloper, viewer, auth.AccountViewer, outside},

		{"self", "primary-owner", auth.RoleOwner, auth.RoleOwner, auth.AccountOwner, notBelow},
		{"self", "staff-developer", auth.RoleDeveloper, auth.RoleOwner, auth.AccountOwner, notBelow},
		{"self", "primary-owner", auth.RoleOwner, auth.RoleDeveloper, auth.AccountDeveloper, ""},
		{"self", "staff-developer", auth.RoleDeveloper, auth.RoleAdmin, auth.AccountAdmin, ""},
		{"self", "staff-developer", auth.RoleDeveloper, auth.RoleDeveloper, auth.AccountDeveloper, notBelow},
		{"self", "staff-admin", auth.RoleAdmin, viewer, auth.AccountViewer, ""},
		{"self", "staff-admin", auth.RoleAdmin, auth.RoleAdmin, auth.AccountAdmin, notBelow},
		{"self", "staff-admin", auth.RoleAdmin, auth.RoleDeveloper, auth.AccountDeveloper, notBelow},
	} {
		for _, operation := range []string{"members", "groupMembers"} {
			for _, state := range []string{"active", "suspended", "deleted"} {
				what := fmt.Sprintf("a %s and %s of %s, by %s", tc.role, tc.place, tc.account, tc.by)
				t.Run(fmt.Sprintf("%s: %s, %s", operation, what, state), func(t *testing.T) {
					user := fmt.Sprintf("person-%d-%s-%s", i, operation, state)
					seedPrincipal(t, e, user, tc.role)
					in(tc.account, user, tc.place)
					row := map[string]any{"displayName": user, "primaryEmail": user + "@example.test", "role": string(tc.role), "active": state == "active"}
					if state != "active" {
						row["suspendedAt"], row["suspendedReason"] = time.Now().UTC().Format(time.RFC3339Nano), "left"
					}
					if state == "deleted" {
						row["displayName"], row["primaryEmail"] = "", ""
					}
					seedAuthorityFixture(t, e, conceptIdentityUser, user, row)
					change := func(more map[string]any) error {
						t.Helper()
						more["operation"], more["groupId"], more["userIds"] = operation, "team-"+tc.account, []string{user}
						_, err := accessChange(t, e, tc.by, tc.as, tc.account, more)
						return err
					}
					err := change(map[string]any{"remove": true})
					own, team := "active", "active"
					if tc.refused != "" {
						require.ErrorContains(t, err, tc.refused)
					} else {
						require.NoError(t, err)
						team = "removed"
						if operation == "members" {
							own = "removed" // and with it the groups in the account
							if tc.account == "self" {
								row["role"] = "viewer"
							}
						}
					}
					require.Equal(t, own, membershipRow(t, e, "acct-"+tc.account, user)["status"], "their place in the account")
					require.Equal(t, team, membershipRow(t, e, "team-"+tc.account, user)["status"], "their place in its group")
					stored, _, err := authorityRow(t.Context(), e.database(), conceptIdentityUser, user)
					require.NoError(t, err)
					for field, says := range row {
						require.Equal(t, says, accountRowPayload(stored)[field], "what their own row says: %s", field)
					}

					if state != "active" && tc.refused == "" {
						require.ErrorContains(t, change(map[string]any{"role": "viewer"}), "account_member_unavailable", "they are put in again")
					}
					// Whoever stays active in the owner's role owns the instance too, in the rows
					// that follow.
					row["active"] = false
					seedAuthorityFixture(t, e, conceptIdentityUser, user, row)
				})
			}
			t.Run(fmt.Sprintf("%s: nobody of %s, by %s", operation, tc.account, tc.by), func(t *testing.T) {
				_, err := accessChange(t, e, tc.by, tc.as, tc.account, map[string]any{
					"operation": operation, "groupId": "team-" + tc.account, "userIds": []string{"nobody-has-this-id"}, "remove": true})
				if tc.refused == outside {
					require.ErrorContains(t, err, outside)
				} else {
					require.ErrorContains(t, err, "account_member_unavailable")
				}
			})
		}
	}
}
