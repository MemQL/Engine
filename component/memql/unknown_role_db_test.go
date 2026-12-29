package memql

// A PERSON WHOSE ROLE THIS NODE HAS NOT READ. A role made on one node can be on
// somebody's row before another node has read the role. Until it has, that node
// does not know where they stand: nobody reads or writes what is theirs by rank,
// and nobody changes their place in the primary account, but an owner.

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
)

// aRoleNotReadYet is two nodes over one store. The second one read the roles,
// and then the first one made another: a lead's, below an administrator. a-lead
// has it. Beside them stand a person whose role is above an administrator's, one
// whose role is retired and one with none.
func aRoleNotReadYet(t *testing.T) (first, second *MemQLEngine) {
	t.Helper()
	first, second, _ = twoNodes(t)
	second.rbacRereadInterval = time.Hour
	writesSeeds(t, first, nil)
	ownRole(t, first, "head", 250)
	ownRole(t, first, "retired-lead", 250)
	runServerMutation(t, systemActorContext(context.Background()), first, "createRole", map[string]any{"slug": "retired-lead", "name": "retired-lead", "rank": 250, "active": false})
	startsCatalog(t, second)
	ownRole(t, first, "lead", 120)
	for person, role := range map[string]auth.Role{
		"an-owner": auth.RoleOwner, "a-developer": auth.RoleDeveloper, "an-admin": auth.RoleAdmin,
		"a-lead": "lead", "a-head": "head", "a-retired-lead": "retired-lead", "nobody-yet": "",
	} {
		seedPrincipal(t, second, person, role)
	}
	require.True(t, auth.PrincipalOf("a-lead", "lead").RoleUnknown, "the second node has read the role")
	return first, second
}

// TestTheRecordsOfAPersonWhoseRoleIsNotKnown: they are neither read nor written
// by rank, and an owner has them as ever. A role that is retired and no role at
// all are known, and below an administrator. Once the node has read the role its
// rank decides.
func TestTheRecordsOfAPersonWhoseRoleIsNotKnown(t *testing.T) {
	authtest.RolesDecide(t)
	_, second := aRoleNotReadYet(t)
	for _, person := range []string{"a-lead", "a-head", "a-retired-lead", "nobody-yet"} {
		seedAccountOwnedBy(t, second, person, "", "of-"+person, person)
	}
	reaches := func(user string, role auth.Role, person string) (read, written bool) {
		t.Helper()
		scope := second.resolveRankScope(rankActorCtx(user, role))
		if role != auth.RoleDeveloper { // who reads every account, whatever its owner's rank
			require.Equal(t, scope.admitsRead(person), accountsVisibleTo(t, second, user, role)["of-"+person], "%s, and the account of %s", user, person)
		}
		return scope.admitsRead(person), scope.admitsWrite(person)
	}
	answers := func(leadIsKnown bool) {
		t.Helper()
		for _, actor := range []struct {
			user string
			role auth.Role
		}{{"an-admin", auth.RoleAdmin}, {"a-developer", auth.RoleDeveloper}, {"an-owner", auth.RoleOwner}} {
			for person, want := range map[string]bool{
				"a-lead": leadIsKnown || actor.role == auth.RoleOwner, "a-head": actor.role != auth.RoleAdmin, "a-retired-lead": true, "nobody-yet": true,
			} {
				read, written := reaches(actor.user, actor.role, person)
				require.Equal(t, want, read, "%s reads what is %s's", actor.user, person)
				require.Equal(t, want, written, "%s writes what is %s's", actor.user, person)
			}
		}
		own := second.resolveRankScope(rankActorCtx("a-lead", "lead"))
		require.True(t, own.admitsRead("a-lead") && own.admitsWrite("a-lead"), "what is theirs stays theirs")
		require.Equal(t, leadIsKnown, own.admitsWrite("nobody-yet"), "the role gives its rank once it is known")
	}
	answers(false)
	require.NoError(t, second.ReloadCapabilityCatalog(context.Background()))
	answers(true)

	// Before a catalog stands the ladder comes from the rows, and has each of
	// them where it stands.
	second.rbacCatalog.Store(nil)
	auth.SetCapabilityCatalog(nil)
	answers(true)
}

// TestTheRoleOnTheInstanceSaysNothingInAClientAccount: there the roles the account
// gave decide. Its owner, a viewer on the instance, places somebody whose role this
// node does not know, and somebody whose role stands above an administrator's, and
// takes them out again. What they are on the instance stays.
func TestTheRoleOnTheInstanceSaysNothingInAClientAccount(t *testing.T) {
	_, second := aRoleNotReadYet(t)
	seedHierarchy(t, second)
	for person, role := range map[string]string{"a-lead": "lead", "a-head": "head"} {
		seedMembership(t, second, "acct-client", person, "active")
		for _, change := range []map[string]any{
			{"operation": "members", "role": "admin"},
			{"operation": "members", "remove": true},
		} {
			change["userIds"] = []string{person}
			_, err := accessChange(t, second, "client-owner", clientOwnerRole, "client", change)
			require.NoError(t, err, "%s: %v", person, change)
			require.Equal(t, role, storedVersionOf(t, second, conceptIdentityUser, person)["role"])
		}
		require.Equal(t, "removed", membershipRow(t, second, "acct-client", person)["status"])
	}
}

// TestThePlaceInThePrimaryAccountOfAPersonWhoseRoleIsNotKnown: a change of a
// place there is a change of the cluster role, so it is an owner's to make.
// Somebody suspended is taken out by the same people, going by the role on their
// own row, and put in by nobody.
func TestThePlaceInThePrimaryAccountOfAPersonWhoseRoleIsNotKnown(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"another place":  {"operation": "members", "role": "member"},
		"taken out":      {"operation": "members", "remove": true},
		"into a group":   {"operation": "groupMembers", "groupId": "team"},
		"out of a group": {"operation": "groupMembers", "groupId": "team", "remove": true},
	} {
		for _, suspended := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, suspended=%t", name, suspended), func(t *testing.T) {
				_, second := aRoleNotReadYet(t)
				seedSelfAccount(t, second, "an-owner")
				seedGroup(t, second, "acct-self", "Primary", "account", "self")
				seedGroup(t, second, "team", "Team", "custom", "self")
				for person, role := range map[string]string{"a-lead": "lead", "nobody-yet": ""} {
					seedMembership(t, second, "acct-self", person, "active")
					seedAuthorityFixture(t, second, conceptIdentityUser, person, map[string]any{
						"displayName": person, "primaryEmail": person + "@example.test", "role": role, "active": !suspended,
					})
				}
				stored := func(person string) map[string]any {
					row, _, err := authorityRow(context.Background(), second.database(), conceptIdentityUser, person)
					require.NoError(t, err)
					return accountRowPayload(row)
				}
				changes := func(user string, role auth.Role, person string) error {
					args := map[string]any{"userIds": []string{person}}
					maps.Copy(args, change)
					_, err := accessChange(t, second, user, role, "self", args)
					return err
				}

				if suspended && change["remove"] == nil {
					for user, role := range map[string]auth.Role{"an-admin": auth.RoleAdmin, "a-developer": auth.RoleDeveloper, "an-owner": auth.RoleOwner} {
						require.ErrorContains(t, changes(user, role, "a-lead"), "account_member_unavailable")
					}
					return
				}
				require.ErrorContains(t, changes("an-admin", auth.RoleAdmin, "a-lead"), "account_member_refused")
				require.ErrorContains(t, changes("a-developer", auth.RoleDeveloper, "a-lead"), "account_member_refused")
				require.Equal(t, "lead", stored("a-lead")["role"])
				require.NoError(t, changes("an-admin", auth.RoleAdmin, "nobody-yet"), "a person with no role is a member like any other")

				require.NoError(t, changes("an-owner", auth.RoleOwner, "a-lead"))
				require.Equal(t, change["operation"] == "groupMembers", stored("a-lead")["role"] == "lead")
				require.Equal(t, !suspended, stored("a-lead")["active"])
			})
		}
	}
}
