package memql

// THE INSTANCE OWNER STANDS OVER THE ORGANIZATION. Where it has an owner of its own, whoever
// owns the instance counts there as its owner too, with a place in it and without. Nobody else
// gets anything by a role on the instance.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// twoOwnersOnTwo is two replicas of an instance whose owner, operator, handed the
// organization to recipient. staff is a developer of the instance, and appointed an admin of it.
func twoOwnersOnTwo(t *testing.T) (*MemQLEngine, *MemQLEngine) {
	t.Helper()
	mountCatalogKinds(t)
	installSeededCatalog(t)
	e, other := claimedInstance(t)
	require.NoError(t, e.StartOwnership(context.Background(), "operator", "recipient@example.test"))
	seedPrincipal(t, e, "appointed", auth.RoleAdmin)
	handOn(t, e, "organization", "operator", "recipient")
	return e, other
}

// TestTheInstanceOwnerDoesWhatTheOrganizationsOwnerDoes, whatever place they were given there.
func TestTheInstanceOwnerDoesWhatTheOrganizationsOwnerDoes(t *testing.T) {
	e, other := twoOwnersOnTwo(t)
	owner := func(on *MemQLEngine) context.Context { return ownSession(t, on, "operator", auth.RoleOwner) }
	change := func(on *MemQLEngine, args map[string]any) error {
		_, err := accessChange(t, on, "operator", auth.RoleOwner, "self", args)
		return err
	}
	opens := func(who string, role auth.Role, what string) {
		t.Helper()
		want := who == "operator"
		for _, on := range []*MemQLEngine{e, other} {
			for how, call := range map[string]context.Context{"in person": ownSession(t, on, who, role), "for them": borrowedRequest(on, who)} {
				require.Equal(t, want, on.MayAccessAccountContent(call, "self"), "%s, %s, %s", what, who, how)
				for _, verb := range []string{auth.VerbRead, auth.VerbCreate, auth.VerbUpdate, auth.VerbDelete} {
					require.Equal(t, want, on.OrganizationCapable(call, "self", verb, auth.ResourceData), "%s, %s, %s: %s", what, who, how, verb)
				}
				require.Equal(t, want, on.AccountBulkAccess(call, "self"), "%s, %s, %s", what, who, how)
			}
		}
	}
	for _, place := range []string{"none", "viewer", "member", "admin", "developer"} {
		if place != "none" {
			givesPlace(t, e, auth.AccountRole(place), "operator")
		}
		opens("operator", auth.RoleOwner, place)
		opens("staff", auth.RoleDeveloper, place)
		opens("appointed", auth.RoleAdmin, place)
		require.False(t, other.looksOnly(owner(other), "self"), place)
	}

	// The people. Whom they take in is there with the approval that counts.
	require.NoError(t, change(other, map[string]any{"operation": "members", "role": "developer", "userIds": []string{"staff"}}))
	require.True(t, e.MayAccessAccountContent(ownSession(t, e, "staff", auth.RoleDeveloper), "self"))
	require.Equal(t, "operator", BareShortId(stringFromAny(membershipRow(t, e, "acct-self", "staff")["clientApprovedBy"])))
	require.Equal(t, string(auth.RoleDeveloper), storedVersionOf(t, e, conceptIdentityUser, "staff")["role"], "a place there is no role on the instance")
	require.NoError(t, change(e, map[string]any{"operation": "members", "remove": true, "userIds": []string{"staff"}}))
	require.False(t, other.MayAccessAccountContent(ownSession(t, other, "staff", auth.RoleDeveloper), "self"))
	require.NoError(t, change(e, map[string]any{"operation": "createGroup", "name": "Second"}))
	for what, args := range map[string]map[string]any{
		"lowers its owner":    {"operation": "members", "role": "viewer", "userIds": []string{"recipient"}},
		"takes its owner out": {"operation": "members", "remove": true, "userIds": []string{"recipient"}},
		"changes themselves":  {"operation": "members", "role": "developer", "userIds": []string{"operator"}},
	} {
		require.ErrorContains(t, change(e, args), "account_member_refused", what)
	}
	require.ErrorContains(t, change(e, map[string]any{"operation": "transfer", "userId": "staff"}), "ownership page")

	roster, err := hierarchyCall(t, other, "operator", auth.RoleOwner, "self", nil)
	require.NoError(t, err)
	require.Equal(t, []any{"owner", true, true, "recipient"}, []any{roster["actorRole"], roster["canManageMembers"], roster["ownershipSeparate"], BareShortId(stringFromAny(roster["ownerUserId"]))})
	for _, candidate := range rosterEntries(t, roster, "candidates") {
		require.NotEqual(t, "operator", candidate["id"], "they bring themselves in")
	}
	// What the others see says what place they were given, and changes it as before.
	roster, err = hierarchyCall(t, e, "recipient", "viewer", "self", nil)
	require.NoError(t, err)
	for _, person := range rosterEntries(t, roster, "people") {
		if person["id"] == "operator" {
			require.Equal(t, "developer", person["role"])
		}
	}

	// Handing the instance on ends all of it, for a session that still says owner too.
	seedPrincipal(t, e, "next", clientOwnerRole)
	handOn(t, e, "instance", "operator", "next")
	require.False(t, other.MayAccessAccountContent(owner(other), "self"))
	require.False(t, other.OrganizationCapable(owner(other), "self", auth.VerbRead, auth.ResourceData))
	require.True(t, other.MayAccessAccountContent(ownSession(t, other, "next", auth.RoleOwner), "self"))
}

// TestAnOrganizationWithoutAnOwnerIsRunByTheInstanceOwner: nobody owns it before it was handed on
// or claimed. They take somebody in, and own it no more than before.
func TestAnOrganizationWithoutAnOwnerIsRunByTheInstanceOwner(t *testing.T) {
	installSeededCatalog(t)
	e, _ := ownerFixture(t, "")
	seedPrincipal(t, e, "somebody", auth.RoleWriter)
	take := map[string]any{"operation": "members", "role": "admin", "userIds": []string{"somebody"}}
	_, err := accessChange(t, e, "operator", auth.RoleOwner, "self", take)
	require.NoError(t, err)
	require.Equal(t, "admin", membershipRow(t, e, "acct-self", "somebody")["organizationRole"])
	require.Empty(t, storedVersionOf(t, e, conceptAccount, "self")["ownerUserId"])
	v, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "read"})
	require.NoError(t, err)
	require.True(t, v.Choose && !v.Organization, "%+v", v)
	seedPrincipal(t, e, "waits", auth.RoleWriter)
	require.NoError(t, e.PlaceAccountlessPerson(ownSession(t, e, "operator", auth.RoleOwner), "waits", "self", auth.AccountMember))
	require.Empty(t, storedVersionOf(t, e, conceptAccount, "self")["ownerUserId"])
	// An Admin of it waits for its owner, as before.
	_, err = accessChange(t, e, "somebody", auth.RoleWriter, "self", map[string]any{"operation": "createGroup", "name": "Second"})
	require.ErrorContains(t, err, "account_owner_required")
}

// TestABadgeOfTheInstanceOwnerInTheOrganization: a terminal lends no owner's role, so with a badge
// they are there what its own role stands for, like the organization's owner.
func TestABadgeOfTheInstanceOwnerInTheOrganization(t *testing.T) {
	e, _ := twoOwnersOnTwo(t)
	for terminal := range lentRoles {
		mine, theirs := shownOf(t, e, badgeAt(t, e, "operator", terminal), "self"), shownOf(t, e, badgeAt(t, e, "recipient", terminal), "self")
		if roster, ok := theirs.(map[string]any); ok {
			require.Equal(t, roster["actorRole"], mine.(map[string]any)["actorRole"], terminal)
			require.NotEqual(t, "owner", roster["actorRole"], terminal)
			continue
		}
		require.Equal(t, theirs, mine, terminal)
	}
}

// TestSomebodyInNoAccountIsPlacedByTheInstanceOwner: a place in an organization with an owner of
// its own leaves the person's role on the instance as it is.
func TestSomebodyInNoAccountIsPlacedByTheInstanceOwner(t *testing.T) {
	e, _ := twoOwnersOnTwo(t)
	seedPrincipal(t, e, "waits", auth.RoleWriter)
	place := func(who string, role auth.Role) error {
		return e.PlaceAccountlessPerson(ownSession(t, e, who, role), "waits", "self", auth.AccountAdmin)
	}
	require.Error(t, place("recipient", "viewer"))
	require.Error(t, place("staff", auth.RoleDeveloper))
	require.NoError(t, place("operator", auth.RoleOwner))
	require.Equal(t, string(auth.RoleWriter), storedVersionOf(t, e, conceptIdentityUser, "waits")["role"])
	require.Equal(t, "admin", membershipRow(t, e, "acct-self", "waits")["organizationRole"])
}

// TestTheWallStandsWithTwoOwners runs the tests of the wall between accounts once more on an
// instance whose organization has an owner of its own.
func TestTheWallStandsWithTwoOwners(t *testing.T) {
	castHasTwoOwners = true
	defer func() { castHasTwoOwners = false }()
	for name, test := range map[string]func(*testing.T){
		"the two halves agree":                TestTheBoundarySqlMatchesTheRowGate,
		"a borrowed person":                   TestABorrowedPrimaryPersonIsJudgedByTheirStoredRole,
		"somebody is added":                   TestAPersonAddedIsInTheAllowedSetOnTheNextRequest,
		"an account's own people":             TestTheBoundaryLeavesAnAccountsOwnPeopleTheirAccessToItsContent,
		"a client's person":                   TestManagingAClientsPerson,
		"a client's account":                  TestManagingAClientAccount,
		"records of the instance's, no place": TestTheOwnerRoleReadsAndChangesAClientsOperatorRecordsWithNoPlace,
		"records of the instance's, a Viewer": TestTheOwnerRolePlacedAsAViewerStillReadsAndChangesThem,
		"a new record of the instance's":      TestTheOwnerRoleFilesANewOperatorRecordInAClientAccountWithNoPlace,
		"their badge":                         TestAnOwnersBadgeReachesNoOperatorRecordOfAnAccountTheyAreNotIn,
		"a member's own rows":                 TestAtEveryPlaceTheOwnerHoldsOnlyItsRoleOnAMembersPrivateRow,
		"a developer of the instance":         TestAPrimaryDeveloperWithNoPlaceStillReadsNoClientStore,
		"a client's own owner":                TestAClientsOwnOwnerReachesNoOperatorRecord,
		"somebody who was the owner":          TestADemotedOwnerWhoseSessionStillSaysOwnerGetsNothing,
		"the instance itself":                 TestTheClusterAndTheOperatorCredentialStillReachEveryOperatorRecord,
		"two replicas":                        TestTwoReplicasAgreeOnTheOwnerRolesOperatorRecords,
		"an owner added as a Viewer":          TestThePrimaryOwnerAddedAsAViewerCannotWriteInThatAccount,
	} {
		t.Run(name, test)
	}
}

// TestWhoHandsTheInstanceOnLeavesTheOrganization: a place that the organization gave them ends
// with the role, and its owner can give them one again. Who owns the organization keeps it.
func TestWhoHandsTheInstanceOnLeavesTheOrganization(t *testing.T) {
	for _, place := range []string{"none", "viewer", "admin", "owner"} {
		t.Run(place, func(t *testing.T) {
			e, other := ownerFixture(t, "")
			seedPrincipal(t, e, "next", auth.Role("viewer"))
			if place == "owner" {
				_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "claim"})
				require.NoError(t, err)
			} else {
				handOn(t, e, "organization", "operator", "recipient")
			}
			if place == "viewer" || place == "admin" {
				givesPlace(t, e, auth.AccountRole(place), "operator")
			}
			opens := func() bool {
				return other.MayAccessAccountContent(ownSession(t, other, "operator", auth.Role("viewer")), "self")
			}

			handOn(t, e, "instance", "operator", "next")
			require.Equal(t, "viewer", storedVersionOf(t, e, conceptIdentityUser, "operator")["role"])
			require.Equal(t, place == "owner", opens())
			if place != "owner" {
				givesPlace(t, e, auth.AccountViewer, "operator")
				require.True(t, opens())
			}
		})
	}
}
