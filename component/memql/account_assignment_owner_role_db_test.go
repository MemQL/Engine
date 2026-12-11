package memql

import (
	"context"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// failedRoleReadOf is a context whose request memo already holds a read of
// user's stored role that failed: every judgment made on it answers that
// person's role from the memo (contentIdentityRole), as the rest of a batch
// does after the first read of one owner fails. Every other read on it is
// live.
func failedRoleReadOf(t *testing.T, e *MemQLEngine, user string) context.Context {
	t.Helper()
	request := contextWithAccountScopeMemo(context.Background(), e)
	dead, cancel := context.WithCancel(request)
	cancel()
	_, _, err := e.contentIdentityRole(dead, user)
	require.Error(t, err, "fixture: the read of %s's role failed", user)
	return request
}

// A read of an owner's role that failed fails the batch, and writes nothing:
// it is never read as "no such person", which rule 6 would answer with the
// primary account. Rule 2's narrowing asks the same read and does not fall back
// to the tags as written, and the export's judge, which is the job's own
// judgment, refuses to count on it. Once the read works, the row is filed under
// the account its owner is in.
func TestAnOwnerWhoseRoleCannotBeReadFailsTheAssignmentBatch(t *testing.T) {
	mountCatalogKinds(t)
	e, _ := requiredDefaultFixture(t, true)
	db := e.database()
	ctx := context.Background()
	sheet := seedOldSheet(t, e, "member-old", "member")
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, []string{catalogSheet}))

	_, err := e.assignOneBatch(failedRoleReadOf(t, e, "member"), db, []string{catalogSheet}, assignmentBatchIds)
	require.ErrorContains(t, err, "the account of owner member", "the assignment judged an owner whose role could not be read")
	_, has := recordedAccount(t, e, catalogSheet, sheet)
	require.False(t, has, "a batch that could not read the owner's role filed the row")

	_, _, err = e.accountOfUser(failedRoleReadOf(t, e, "member"), userRef("member"))
	require.Error(t, err, "rule 5: a failed role read answered as an owner nobody can resolve")
	_, _, err = e.placeableAccountsOfUser(failedRoleReadOf(t, e, "member"), userRef("member"), []string{"client", "self"})
	require.Error(t, err, "rule 2: a failed role read let the tags be taken as written")
	_, err = e.AccountRowsStillAssignable(failedRoleReadOf(t, e, "member"), db.DB, time.Now().Add(-24*time.Hour), []string{catalogSheet})
	require.Error(t, err, "the export's judge counted a row on a role it could not read")

	makeDue(t, db, catalogSheet)
	runOnePassOf(t, e, db, catalogSheet)
	account, _ := recordedAccount(t, e, catalogSheet, sheet)
	require.Equal(t, "client", account, "once the role could be read")
}

// The job judges no row before this node has the cluster's role catalog, as
// the required-accounts pass waits for it (RunAccountRequiredPass): without it
// the client's Viewer reads as nobody and their row would be filed under the
// primary account for good. It claims nothing meanwhile, so another node's
// runner, which has the catalog, takes the same progress rows. Once the
// catalog is loaded the row goes to the account its owner is in.
func TestTheAssignmentWaitsForTheRoleCatalog(t *testing.T) {
	mountCatalogKinds(t)
	e, _ := requiredDefaultFixture(t, true)
	db := e.database()
	sheet := seedOldSheet(t, e, "member-before-the-roles", "member")
	catalog := auth.InstalledCapabilityCatalog()
	require.NotNil(t, catalog, "fixture: the role catalog is installed")
	auth.SetCapabilityCatalog(nil)
	t.Cleanup(func() { auth.SetCapabilityCatalog(catalog) })

	call := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), accountOwnershipDeadline)
		defer cancel()
		require.NoError(t, e.runAccountAssignmentBatch(ctx))
	}
	for i := 0; i < 20; i++ {
		call()
		_, has := recordedAccount(t, e, catalogSheet, sheet)
		require.False(t, has, "call %d: the job filed a row by its owner's role with no role catalog", i)
	}
	var started int
	require.NoError(t, db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM account_assignment_progress WHERE pass_started_at IS NOT NULL`).Scan(&started))
	require.Zero(t, started, "the job claimed work before the role catalog was loaded")

	auth.SetCapabilityCatalog(catalog)
	for i := 0; i < 200; i++ {
		call()
		if account, has := recordedAccount(t, e, catalogSheet, sheet); has {
			require.Equal(t, "client", account, "the row's owner is the client's Viewer")
			return
		}
	}
	t.Fatal("the job never assigned the row once the role catalog was loaded")
}
