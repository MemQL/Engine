package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/stretchr/testify/require"
)

// Owner deletion runs against an isolated graph: each account has one owner.
// A former owner can be deleted after an atomic ownership transfer; an owner's
// older versions never count as another active owner.

// newOwner creates an active owner and returns its user id.
func newOwner(t *testing.T, eng *MemQLEngine, ctx context.Context, suffix string) string {
	t.Helper()
	userId := "user-" + uniqueSuffix(suffix)
	runMutation(t, ctx, eng, "createUserOnFirstLogin", map[string]any{
		"userId":       userId,
		"displayName":  "Owner " + suffix,
		"primaryEmail": userId + "@example.com",
		"role":         "owner",
		"internal":     true,
	})
	return userId
}

func TestDeletingTheLastOwnerIsRefused(t *testing.T) {
	eng := hierarchyTestEngine(t)
	ctx := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	owner := newOwner(t, eng, ctx, "lastowner")
	err := tryMutation(t, ctx, eng, "deleteUserHard", map[string]any{"userId": owner})
	require.ErrorContains(t, err, "last owner")
}

// Whoever is the only owner is refused when the deletion is asked for, with a
// code of its own, and anybody else is not. The rest of the owner's row stays
// theirs to change.
func TestAskingForTheDeletionOfTheLastOwnerIsRefused(t *testing.T) {
	eng := hierarchyTestEngine(t)
	ctx := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	owner := newOwner(t, eng, ctx, "asking")
	reader := newReader(t, eng, ctx, "asking-too")
	ask := func(userId string) error {
		return tryMutation(t, ctx, eng, "scheduleAccountDeletion", map[string]any{"userId": userId})
	}
	var refusal *BuiltinRefusal
	require.ErrorAs(t, ask(owner), &refusal)
	require.Equal(t, CodeLastOwner, refusal.Code)
	require.NoError(t, ask(reader))
	require.NoError(t, tryMutation(t, ctx, eng, "updateUser", map[string]any{"userId": owner, "payload": map[string]any{"displayName": "Renamed"}}))
}

// The owner of a client account that is active is refused with the code the
// store gives for deactivating them, and asks once the account is closed. An
// account that comes to them after they asked changes nothing about the other
// edits of their row.
func TestAskingForTheDeletionOfAnAccountsOwnerIsRefused(t *testing.T) {
	authtest.RolesDecide(t)
	eng := hierarchyTestEngine(t)
	ctx := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	person := newReader(t, eng, ctx, "asking-owner")
	change := func(mutation string, args map[string]any) error {
		return tryMutation(t, ctx, eng, mutation, args)
	}
	ask := func() error { return change("scheduleAccountDeletion", map[string]any{"userId": person}) }
	seedAccountOwnedBy(t, eng, person, auth.RoleReader, "first", "First")

	for name, err := range map[string]error{"the request": ask(), "the deletion": change("deleteUserHard", map[string]any{"userId": person})} {
		var refusal *BuiltinRefusal
		require.ErrorAs(t, err, &refusal, name)
		require.Equal(t, CodeAccountOwnerRequired, refusal.Code, name)
		require.True(t, strings.HasPrefix(err.Error(), CodeAccountOwnerRequired+": "), "%s: %s", name, err)
		require.Equal(t, 1, strings.Count(err.Error(), person), "%s names the person: %s", name, err)
	}

	require.NoError(t, change("archiveClientAccount", map[string]any{"accountId": "first"}))
	require.NoError(t, ask())
	seedAccountOwnedBy(t, eng, person, auth.RoleReader, "second", "Second")
	require.NoError(t, change("updateUser", map[string]any{"userId": person, "payload": map[string]any{"displayName": "Renamed"}}))
	require.ErrorContains(t, ask(), CodeAccountOwnerRequired)
}

// A write to a person's row that fails names them, whatever failed. Here nothing
// refuses it: there is no database to read the row from.
func TestAWriteToAPersonsRowThatFailsNamesThem(t *testing.T) {
	eng := newQuietEngine(t)
	require.NoError(t, eng.Init(loadedConceptRegistry(t)))
	ctx := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	for _, id := range []string{"somebody", "v1:identity:user:somebody"} {
		_, _, err := eng.executeWrite(ctx, MutationNode{Concept: conceptIdentityUser, ID: id, PayloadRaw: `{"active": false}`}, true)
		require.ErrorContains(t, err, "requires a database (v1:identity:user:somebody)")
	}
}

func TestDeletingAFormerOwnerAfterTransferIsAllowed(t *testing.T) {
	eng := hierarchyTestEngine(t)
	ctx := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	first := newOwner(t, eng, ctx, "former-owner")
	second := newReader(t, eng, ctx, "successor")
	seedAccountOwnedBy(t, eng, first, auth.RoleOwner, "self", "Primary")
	seedGroup(t, eng, "acct-self", "Primary", "account", "self")
	seedMembership(t, eng, "acct-self", second, "active")
	require.NoError(t, eng.SeparateOwnership(ctx, nothingToRecord))
	handOn(t, eng, "instance", first, second)
	require.ErrorContains(t, tryMutation(t, ctx, eng, "scheduleAccountDeletion", map[string]any{"userId": first}), CodeAccountOwnerRequired, "the organization is still theirs")
	handOn(t, eng, "organization", first, second)
	require.NoError(t, tryMutation(t, ctx, eng, "scheduleAccountDeletion", map[string]any{"userId": first}))
	require.Error(t, tryMutation(t, ctx, eng, "scheduleAccountDeletion", map[string]any{"userId": second}))
	require.NoError(t, tryMutation(t, ctx, eng, "deleteUserHard", map[string]any{"userId": first}))
	require.Error(t, tryMutation(t, ctx, eng, "deleteUserHard", map[string]any{"userId": second}))
}

func TestDeletingANonOwnerIsUntouched(t *testing.T) {
	eng := hierarchyTestEngine(t)
	ctx := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	reader := newReader(t, eng, ctx, "nonowner")
	require.NoError(t, tryMutation(t, ctx, eng, "deleteUserHard", map[string]any{"userId": reader}))
}

func TestAnAlreadyDeactivatedOwnerDoesNotCount(t *testing.T) {
	eng := hierarchyTestEngine(t)
	ctx := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	// An owner's row can hold an active version and a newer deactivated one.
	// It is evidence for the latest-version count, not a second active owner.
	seedAuthorityFixture(t, eng, conceptIdentityUser, "historical-owner", map[string]any{"role": "owner", "active": true})
	seedAuthorityFixture(t, eng, conceptIdentityUser, "historical-owner", map[string]any{"role": "owner", "active": false})
	current := newOwner(t, eng, ctx, "current-owner")
	require.Error(t, tryMutation(t, ctx, eng, "deleteUserHard", map[string]any{"userId": current}))
}

// WHERE PLACES DECIDE THE OWNER OF A CLIENT'S ACCOUNT IS DELETED LIKE ANYBODY ELSE, because
// nobody could hand the account on: they ask, and the sweep's write goes through. Where roles
// decide again the account is refused every edit until the instance's owner has transferred it.
func TestTheOwnerOfAClientsAccountIsDeletedWherePlacesDecide(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	renamed := func() error {
		return a.runs(a.as(t, "primary-owner"), `mutation updateClientAccount(accountId: "client", name: "Another name")`)
	}
	require.NoError(t, a.runs(a.as(t, "client-owner"), `mutation scheduleMyAccountDeletion()`))
	require.NoError(t, a.runs(auth.ContextWithInternalOrigin(groupSeedCtx()), `mutation deleteUserHard(userId: "client-owner")`))
	require.Equal(t, false, a.stored(t, conceptIdentityUser, "client-owner")["active"])
	require.Equal(t, "client-owner", BareShortId(stringFromAny(a.stored(t, conceptAccount, "client")["ownerUserId"])), "the account keeps their id")

	t.Cleanup(auth.SetPlacesDecide(false))
	require.ErrorContains(t, renamed(), CodeAccountOwnerRequired)
	_, err := accessChange(t, e, "primary-owner", auth.RoleOwner, "client", map[string]any{"operation": "transfer", "userId": "member"})
	require.NoError(t, err)
	require.NoError(t, renamed())
	require.Equal(t, "Another name", a.stored(t, conceptAccount, "client")["name"])
}
