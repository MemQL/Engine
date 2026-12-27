package memql

// THE INSTANCE OWNER STANDS OVER THE ORGANIZATION. Where it has an owner of its own, whoever
// owns the instance counts there as its owner too, with a place in it and without. Nobody else
// gets anything by a role on the instance.

import (
	"context"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// twoOwnersOnTwo is two replicas of an instance whose owner, operator, handed the
// organization to recipient. staff is a developer of the instance, and appointed an admin of it.
func twoOwnersOnTwo(t *testing.T) (*MemQLEngine, *MemQLEngine) {
	t.Helper()
	mountBoundaryReads(t)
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

// TestARoleOnTheInstanceReachesNoRecordOfTheOrganization: of every kind whose rows are part of an
// account, a Developer and an Admin of the instance read none of the organization's, alone or in a
// list, and change, archive and add none. Once it takes them in, their place there decides. The
// Instance Owner needs none.
func TestARoleOnTheInstanceReachesNoRecordOfTheOrganization(t *testing.T) {
	e, other := twoOwnersOnTwo(t)
	type record struct{ concept, id string }
	records := []record{}
	for _, concept := range sortedConceptNames() {
		if !accountContentConcept(concept) {
			continue
		}
		owner, _ := ownRowField(concept)
		seedRowIn(t, e, concept, "theirs", owner, userRef("recipient"), "self", nil)
		records = append(records, record{concept, "theirs"})
		// A row of some kinds names in another field the accounts that it is shared with.
		if decl := rowAuthzDeclFor(concept); decl != nil && decl.Account != "" && decl.Account != accountField {
			seedRowIn(t, e, concept, "shared", owner, userRef("recipient"), "", map[string]any{decl.Account: []string{"self"}})
			records = append(records, record{concept, "shared"})
		}
	}
	require.Greater(t, len(records), 15, "the engine's own kinds and the catalog's")

	for _, place := range []string{"none", "viewer", "member"} {
		if place != "none" {
			givesPlace(t, e, auth.AccountRole(place), "operator", "staff", "appointed")
		}
		for who, role := range map[string]auth.Role{"operator": auth.RoleOwner, "staff": auth.RoleDeveloper, "appointed": auth.RoleAdmin} {
			opens := who == "operator" || place != "none"
			var change, add error // what each is refused with
			switch {
			case !opens:
				change, add = ErrOrganizationRowForbidden, ErrClientAccountNotJoined
			case who != "operator" && place == "viewer":
				change, add = ErrClientAccountViewer, ErrClientAccountViewer
			}
			own := ownSession(t, other, who, role)
			calls := map[string]context.Context{"in person": own, "for them": borrowedRequest(other, who)}
			// writes stores a record as the server does for them, so that the kinds no client writes
			// are asked too. What the wall lets through can still be no whole record of its kind.
			writes := func(what string, r record, payload map[string]any, refusal error) {
				t.Helper()
				before := storedVersionOf(t, other, r.concept, r.id)
				err := writeOn(other, auth.ContextWithInternalOrigin(own), rawInsertOf(t, r.concept, r.id, payload))
				if refusal != nil {
					require.ErrorIs(t, err, refusal, what)
					require.Equal(t, before, storedVersionOf(t, other, r.concept, r.id), what)
				} else if err != nil {
					require.NotContains(t, err.Error(), "organization_forbidden", what)
				}
			}
			for _, r := range records {
				what := fmt.Sprintf("%s, %s: %s %s", place, who, r.concept, r.id)
				for how, ctx := range calls {
					require.Equal(t, opens, boundaryRowsSelectedBySQL(t, other, ctx, r.concept, []string{r.id})[r.id], "%s, %s", what, how)
					require.Equal(t, opens, boundaryRowsAdmittedByTheGate(t, other, ctx, r.concept, []string{r.id})[r.id], "%s, %s", what, how)
					if !opens {
						require.False(t, rootsVisibleTo(t, other, ctx, rawRead(r.concept))[r.id], "%s, %s", what, how)
						require.False(t, rootsVisibleTo(t, other, ctx, byIdRead(r.concept, r.id))[r.id], "%s, %s", what, how)
					}
				}
				writes(what, r, map[string]any{"status": "archived"}, change)
				writes(what+", a new one", record{r.concept, "new-" + who + "-" + place}, map[string]any{accountField: "self"}, add)
			}
			// Whatever asks first whether they may is told the same.
			for verb, may := range map[string]bool{auth.VerbRead: opens, auth.VerbCreate: add == nil, auth.VerbUpdate: change == nil, auth.VerbDelete: change == nil} {
				require.Equal(t, may, other.OrganizationCapable(own, "self", verb, auth.ResourceData), "%s, %s: %s", place, who, verb)
			}
			// The kind decides about the rest: a board is the organization's, and a sheet one person's.
			require.Equal(t, opens, rootsVisibleTo(t, other, own, rawRead(catalogBoard))["theirs"], "%s, %s", place, who)
			require.False(t, rootsVisibleTo(t, other, own, rawRead(catalogSheet))["theirs"], "%s, %s", place, who)
		}
	}
}

// TestAnAnswerKeptForSomebodyEndsWithTheirPlace: what a query answered is kept for a while, and
// taken out of the organization they are not shown it, though nothing else has changed.
func TestAnAnswerKeptForSomebodyEndsWithTheirPlace(t *testing.T) {
	e, _ := twoOwnersOnTwo(t)
	seedRowIn(t, e, catalogSupplier, "theirs", "", "", "self", map[string]any{"name": "Theirs"})
	shown := func() bool {
		t.Helper()
		return rootsVisibleTo(t, e, ownSession(t, e, "staff", auth.RoleDeveloper), `query suppliersBrowseAll()`)["theirs"]
	}
	require.False(t, shown(), "before they have a place")
	givesPlace(t, e, auth.AccountMember, "staff")
	require.True(t, shown(), "with a place")
	_, err := accessChange(t, e, "recipient", "viewer", "self", map[string]any{"operation": "members", "remove": true, "userIds": []string{"staff"}})
	require.NoError(t, err)
	require.False(t, shown(), "after it has ended")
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

// wallTests is every test of the wall between accounts that asks an instance, by the file it is in
// (TestEachTestOfTheWallIsRunWithTwoOwners).
var wallTests = []func(*testing.T){
	// client_boundary_db_test.go
	TestTheBoundarySqlMatchesTheRowGate,
	TestABlankAccountIsNoAccountToEveryPartOfTheBoundary,
	TestABorrowedPrimaryPersonIsJudgedByTheirStoredRole,
	TestAPersonAddedIsInTheAllowedSetOnTheNextRequest,
	TestTheBoundaryLeavesAnAccountsOwnPeopleTheirAccessToItsContent,
	TestManagingAClientsPerson,
	TestASuspendedPersonIsManagedByWhomAnActiveOneIs,
	TestManagingAClientAccount,
	TestTheBoundarysExportedQuestionsAnswerFromTheResolver,
	TestWouldTheBoundaryLetThisPersonReadThisRow,
	TestTheResolverStillAgreesAfterItReadsLess,
	TestBothSpellingsOfAnIdAreOnePlace,
	TestAnAuthorsWriterContextIsJudgedByTheirStoredRole,
	TestAPersonsOwnSessionReadsNoStoredRole,
	TestAStaleOperatorRoleIsJudgedAgainstTheRealRow,
	TestSeedClientAccountPlacesItsOwner,
	// client_boundary_cluster_owner_db_test.go
	TestAPlacedPrimaryPersonReadsWhatAClientsOwnMemberAtTheSameRoleReads,
	TestAPlacedPrimaryPersonChangesWhatAClientsOwnMemberAtTheSameRoleChanges,
	TestTheClusterOwnerArmsKeyMovesWithTheJudgedAnswer,
	TestAReadFloorStillReachesInsideAClientAccount,
	// client_boundary_invitation_db_test.go
	TestAnOldInvitationFromOutsideTheAccountPlacesNobody,
	TestTheOwnerRemovingAnIssuerEndsTheirPendingInvitations,
	// client_boundary_operator_records_db_test.go
	TestTheStampLetsTheOwnerRoleNameAClientAccountOnAnOperatorRecord,
	TestTheOwnerRoleReadsAndChangesAClientsOperatorRecordsWithNoPlace,
	TestTheOwnerRolePlacedAsAViewerStillReadsAndChangesThem,
	TestTheOwnerRoleFilesANewOperatorRecordInAClientAccountWithNoPlace,
	TestAnOwnersBadgeReachesNoOperatorRecordOfAnAccountTheyAreNotIn,
	TestAtEveryPlaceTheOwnerHoldsOnlyItsRoleOnAMembersPrivateRow,
	TestAPrimaryDeveloperWithNoPlaceStillReadsNoClientStore,
	TestAClientsOwnOwnerReachesNoOperatorRecord,
	TestADemotedOwnerWhoseSessionStillSaysOwnerGetsNothing,
	TestTheClusterAndTheOperatorCredentialStillReachEveryOperatorRecord,
	TestTwoReplicasAgreeOnTheOwnerRolesOperatorRecords,
	// client_boundary_reads_db_test.go
	TestAPrimaryPersonsScopeIsThePrimaryAccountAndTheAccountsTheyAreIn,
	TestTheClusterActingKeepsEveryAccount,
	TestUnattendedWorkReachesItsOwnAccount,
	TestAMarkAddedInsideARequestIsSeenByItsScope,
	TestANestedBorrowInsideMarkedWorkInheritsTheFirstPersonsScope,
	TestTheClusterOwnerEscapeDoesNotOpenAClientsRows,
	TestRankDoesNotOpenAClientsRows,
	TestTheAccountGrantDoesNotOpenAClientsRows,
	TestTheBoundaryLeavesReadsOfRowsWithNoRecordedAccountAlone,
	TestTheBoundaryLeavesReadsOfPrimaryAccountRowsAlone,
	TestAPageOfAKindWithAClientsRowsComesBackFull,
	TestAPersonsOwnRowStaysTheirsWhateverAccountItRecords,
	TestARecordAPersonMadeInAClientAccountIsNotTheirOwnRow,
	TestAnUndeclaredKindIsCutForAJudgedReaderOnly,
	TestAPageOfAnUndeclaredKindWithAClientsRowsComesBackFull,
	TestBeingAddedOpensTheClientsRowsOnAnotherReplica,
	TestAClientsDenyOnItsOwnGroupBindsAPlacedPrimaryPersonsReads,
	TestAnExpansionNamesNoRowOfAClientThePersonIsNotIn,
	TestAnArchivedClientAccountsRowsAreReadByNobodyFromThePrimarySide,
	TestAOneRowReadByIdOfAClientsRowIsRefusedOutsideTheAccount,
	TestAnInvitationRecordedUnderAnAccountIsReadThroughBothHalves,
	// client_boundary_role_db_test.go
	TestThePrimaryOwnerAddedAsAViewerCannotWriteInThatAccount,
	TestAPrimaryDeveloperOutsideAnAccountCannotAddItsPeople,
	TestThePrimaryOwnerStillSeesAClientAccountsPeople,
	TestPrimaryStaffStillEditAndArchiveAClientAccount,
	TestAPlacedPrimaryDeveloperOpensWhatTheirClusterRoleHolds,
	TestAPrimaryPersonOutsideIsBarredFromEveryDecisionOfThatAccount,
	TestUnattendedWorkIsDecidedByTheBorrowedOwnersRoleAlone,
	TestARoleGivenOnOneReplicaDecidesOnTheOther,
	TestTheClusterActingKeepsItsDecisionsAboutAClientAccount,
	TestAPrimaryPersonInThreeAccountsReadsNoMoreThanInOne,
	TestTheRosterSaysHowEachPrimaryPersonCameIn,
	TestAnOperatorWhoseMembershipDoesNotCountIsNotListedAsAMember,
	TestAnOutsidersEditOfAMembersAppsIsRefused,
	TestARoleInOneClientAccountIsNoRoleInAnother,
	// client_boundary_stream_db_test.go
	TestAnOpenStreamGoesByWhereItsReaderIsNow,
	TestAReadThatFailsBindsAnOpenStreamForOneWindow,
	TestARankThatCouldNotBeReadBindsAnOpenStreamForOneWindow,
	TestAnOpenStreamGoesByWhomItsReaderOutranksNow,
	TestTheEventsOfAWindowShareWhomTheirReaderOutranks,
	TestTheEventsOfAWindowShareWhatOneOfThemRead,
	TestAStreamsAccountDirectoryIsReadAgainWithinTheWindow,
	// client_boundary_writes_db_test.go
	TestAPrimaryPersonCannotCreateARowInAClientAccountTheyAreNotIn,
	TestAPrimaryPersonCannotMoveARowIntoOne,
	TestAPrimaryPersonCannotEditAClientsRowThroughTheClusterOwnerEscape,
	TestAViewerOfAClientAccountCannotChangeAnyOfItsRows,
	TestAPersonEditsTheirOwnRowWhereverItIsRecorded,
	TestTheBoundaryLeavesRowsWithNoRecordedAccountAlone,
	TestTheClusterActingStillWritesAClientsRows,
	TestABuiltRowsOwnerOutsideTheAccountIsRefusedInTheirOwnName,
	TestAnOrganizationActionIsBarredOutsideTheAccount,
	TestClientBoundaryWriteRefusalIsWhatTheWriteReturns,
	TestRecordedAccountOfRowIsTheEnginesOwnRead,
	TestWorkStartedInAClientAccountStopsAfterItsOwnerLeaves,
}

// testName is the name that a test is declared with.
func testName(test func(*testing.T)) string {
	name := runtime.FuncForPC(reflect.ValueOf(test).Pointer()).Name()
	return name[strings.LastIndex(name, ".")+1:]
}

// TestTheWallStandsWithTwoOwners runs the tests of the wall between accounts once more on an
// instance whose organization has an owner of its own.
func TestTheWallStandsWithTwoOwners(t *testing.T) {
	castHasTwoOwners = true
	defer func() { castHasTwoOwners, castsWithTwoOwners = false, nil }()
	for _, test := range wallTests {
		t.Run(testName(test), func(t *testing.T) {
			castsWithTwoOwners = nil
			test(t)
			// A test that has made no such instance has only asked again what the first run asks.
			require.NotEmpty(t, castsWithTwoOwners, "it makes no instance of its own (twoReplicaEngines)")
			for _, e := range castsWithTwoOwners {
				require.Equal(t, true, storedVersionOf(t, e, conceptAccount, "self")["separateOwnership"], "the organization has no owner of its own: give it one with seedCastOwner, after anything else that stores the organization")
			}
		})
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
