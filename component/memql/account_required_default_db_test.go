package memql

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// THE DEFAULT ANSWERS ONLY FOR THE LISTED (call_account.go, "In no account";
// account_assignment_rules.go, rule 4).
//
// A person in no account acts in the primary account only while the day-one
// list (account_required.go) answers for them: before the list is recorded
// nothing changes for anybody, a person on it acts in the primary account,
// and anybody else in no account acts in none, with the assignment of
// existing rows agreeing.
//
// Every test runs on a store of its own (accountRequiredFixture). The list is
// installation-wide: recorded in the shared schema, it would change the call
// of every person in no account in every other test of the package. The
// assignment job's tables are in that store as well, so its passes judge this
// test's rows and nobody else's. The rows are of the catalog kinds: sheet, a
// person's own row; item, a person's row; and entry, a row that follows an
// item. A test that writes them mounts the kinds (mountCatalogKinds) before
// the fixture boots its engines.
//
// The cast is the hierarchy fixture's, plus:
//   - w, a writer in no account seeded before the list is recorded, so on it,
//     with stranger, the hierarchy's viewer in no account;
//   - noAccountPersona, a role-test persona of the writer role seeded before
//     it, which the list leaves out whenever it was made (accountlessFrom);
//   - late, a writer in no account seeded after it, so not on it.

// noAccountPersona is a role-test persona of a role that names no account.
const noAccountPersona = auth.RoleTestUserPrefix + "writer"

// requiredDefaultFixture is that cast on two engines over one schema, with the
// role catalog the pass waits for. With record, the day-one list is recorded
// between w and late; without it, the list is not recorded, as on an
// installation where the pass has not run yet.
func requiredDefaultFixture(t *testing.T, record bool) (*MemQLEngine, *MemQLEngine) {
	t.Helper()
	e, other := accountRequiredFixture(t)
	seedPrincipal(t, e, "w", auth.RoleWriter)
	seedPrincipal(t, e, noAccountPersona, auth.RoleWriter)
	installAccountRequiredCatalog(t, nil)
	if record {
		require.True(t, runAccountRequiredPass(t, e))
		require.Equal(t, []string{"stranger", "w"}, dayOneList(t, e), "fixture: the people in no account on the day")
	}
	seedPrincipal(t, e, "late", auth.RoleWriter)
	return e, other
}

// callsOf is the ways a call is made for user on engine e, each a request of
// its own: their own signed-in session, the request path's bare actor, the
// same actor under the canonical spelling of their id, and the server's work
// in their name (borrowed authority, and work restored for its owner), whose
// stand-in role sends CallAccount to the person's stored role.
func callsOf(t *testing.T, e *MemQLEngine, user string, role auth.Role) map[string]context.Context {
	t.Helper()
	restored, err := auth.ContextWithPersistedOwner(context.Background(), user, nil, nil)
	require.NoError(t, err)
	return map[string]context.Context{
		"their own session":      ownSession(t, e, user, role),
		"a bare actor":           rankActorCtx(user, role),
		"their canonical id":     rankActorCtx(conceptIdentityUser+":"+user, role),
		"borrowed authority":     auth.ContextWithUserActor(context.Background(), user),
		"work restored for them": restored,
	}
}

// writeSheet creates a sheet through the engine as the caller on ctx and
// answers its stored id: the template surface, where the stamp asks the call's
// account (account_stamp.go, source 5).
func writeSheet(t *testing.T, e *MemQLEngine, ctx context.Context, id string) string {
	t.Helper()
	res, err := e.Execute(ctx, fmt.Sprintf(`mutation createSheet(sheetId: %s, body: "written in no account")`, langparser.QuoteString(id)))
	require.NoError(t, err)
	require.NotEmpty(t, res.Bundle.GetNodes(), "createSheet wrote no node")
	return res.Bundle.GetNodes()[0].GetId()
}

// seedOldSheet stores a sheet owned by owner with no accountId at all: the
// shape of a row the stamp never saw, which the assignment job judges.
func seedOldSheet(t *testing.T, e *MemQLEngine, id, owner string) string {
	t.Helper()
	seedRowIn(t, e, catalogSheet, id, "ownerUserId", conceptIdentityUser+":"+owner, "", map[string]any{"body": "written with no account"})
	return catalogSheet + ":" + id
}

// recordedAccount is the account a row's newest version records, bare, and
// whether it records one at all. "Records no account" is the claim these tests
// make, so an absent key is told apart from any value.
func recordedAccount(t *testing.T, e *MemQLEngine, concept, id string) (string, bool) {
	t.Helper()
	payload := latestPayload(t, context.Background(), e.database(), concept, id)
	value, has := payload[accountField]
	return bareAccount(value), has
}

// passCounts is what the assignment job's last pass of a kind judged.
type passCounts struct {
	assigned, shared, waiting, conflicts int
}

// assignKind runs one pass of the assignment job over a kind of the test's
// schema, the batches the runner would run, and answers what the pass judged.
func assignKind(t *testing.T, e *MemQLEngine, concept string) passCounts {
	t.Helper()
	db := e.database()
	require.NoError(t, ensureAssignmentProgressRows(context.Background(), db, []string{concept}))
	runOnePassOf(t, e, db, concept)
	return passCountsOf(t, db, concept)
}

func passCountsOf(t *testing.T, db *bun.DB, concept string) passCounts {
	t.Helper()
	var c passCounts
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT assigned, shared, waiting, conflicts
		FROM account_assignment_progress WHERE concept = ?`, concept).Scan(&c.assigned, &c.shared, &c.waiting, &c.conflicts))
	return c
}

// openConflictsOf is the rows of a kind with a conflict nobody has decided.
func openConflictsOf(t *testing.T, e *MemQLEngine, concept string) []string {
	t.Helper()
	rows := []string{}
	require.NoError(t, e.database().NewRaw(`SELECT row_id FROM account_assignment_conflict
		WHERE concept = ? AND resolved_at IS NULL ORDER BY row_id`, concept).Scan(context.Background(), &rows))
	return rows
}

// A person in no account who is on the day-one list acts in the primary
// account: until a person is placed nothing about them changes. Every way a
// call is made for them says so, on both replicas, and a sheet they write is
// filed there.
func TestAListedPersonsCallStillActsInThePrimaryAccount(t *testing.T) {
	mountCatalogKinds(t)
	e, other := requiredDefaultFixture(t, true)
	for _, person := range []struct {
		id   string
		role auth.Role
	}{{"w", auth.RoleWriter}, {"stranger", auth.Role("viewer")}} {
		for replica, engine := range map[string]*MemQLEngine{"the replica that recorded the list": e, "the other replica": other} {
			for name, ctx := range callsOf(t, engine, person.id, person.role) {
				listening, failures := auth.ContextWithReadFailures(ctx)
				require.Equal(t, "self", engine.CallAccount(listening), "%s, %s, on %s", person.id, name, replica)
				require.NoError(t, failures.Err(), "%s, %s, on %s", person.id, name, replica)
			}
		}
	}

	sheet := writeSheet(t, e, ownSession(t, e, "w", auth.RoleWriter), "listed-sheet")
	account, _ := recordedAccount(t, e, catalogSheet, sheet)
	require.Equal(t, "self", account, "a listed person's new sheet was not filed under the primary account")
}

// Nobody new is filed under the primary account. Once the day-one list is
// recorded, a person in no account who is not on it acts in no account: every
// way a call is made for them states none, on the replica that recorded the
// list and on the other, which reads it from rows at its next request. That
// is an answer, not a read that failed, so nothing is noted as a failure. A
// sheet they write records no account, and the assignment of existing rows
// agrees: its pass leaves the sheet with none, counts it with the rows kept
// without an account on purpose, records no conflict for anybody to decide,
// and a day later brings no full pass for it. An older sheet of theirs is in
// the same batch, so the second judgment of the person comes from the batch's
// memo of owners and must say the same.
func TestNobodyNewIsFiledUnderThePrimaryAccount(t *testing.T) {
	mountCatalogKinds(t)
	e, other := requiredDefaultFixture(t, true)
	for replica, engine := range map[string]*MemQLEngine{"the replica that recorded the list": e, "the other replica": other} {
		for name, ctx := range callsOf(t, engine, "late", auth.RoleWriter) {
			listening, failures := auth.ContextWithReadFailures(ctx)
			require.Empty(t, engine.CallAccount(listening), "%s, on %s: a person in no account who is not listed acted in an account", name, replica)
			require.NoError(t, failures.Err(), "%s, on %s: in no account is an answer, not a read that failed", name, replica)
		}
	}

	sheet := writeSheet(t, e, ownSession(t, e, "late", auth.RoleWriter), "late-sheet")
	_, has := recordedAccount(t, e, catalogSheet, sheet)
	require.False(t, has, "the sheet of a person in no account who is not listed records an account")
	old := seedOldSheet(t, e, "old-late", "late")

	counts := assignKind(t, e, catalogSheet)
	for _, id := range []string{sheet, old} {
		_, has = recordedAccount(t, e, catalogSheet, id)
		require.False(t, has, "the assignment filed %s, a sheet of a person in no account who is not listed", id)
	}
	require.Equal(t, passCounts{shared: 2}, counts, "the sheets are kept without an account on purpose and wait for nothing")
	require.Empty(t, openConflictsOf(t, e, catalogSheet), "a person in no account is not a conflict for somebody to decide")

	ageLastFullPass(t, e.database(), catalogSheet)
	runOnePassOf(t, e, e.database(), catalogSheet)
	require.False(t, assignmentProgressOf(t, e.database(), catalogSheet).passFull, "the sheets brought a full pass a day later")
	_, has = recordedAccount(t, e, catalogSheet, sheet)
	require.False(t, has)
}

// A person placed after the list keeps the rows they wrote while in no account
// where they are. Placing them brings no pass for those rows, so the kind's
// next pass leaves an hour-old row as it is, theirs, while the person's own
// calls act in the account that placed them. What judges such a row again is
// only the job's own re-reading: a full pass of its kind, a new version of the
// row, or a pass while the row is still within the minute the job reads back
// for late commits. The row is then filed under the account its owner is in by
// then. That is the limit rule 4 states (account_assignment_rules.go), and
// this pins it.
func TestTheAssignmentKeepsTheRowsOfAPersonPlacedLaterWhereTheyAre(t *testing.T) {
	mountCatalogKinds(t)
	e, _ := requiredDefaultFixture(t, true)
	db := e.database()
	old := catalogSheet + ":old-late"
	seedRowAt(t, e, catalogSheet, "old-late", "ownerUserId", conceptIdentityUser+":late", "", time.Now().Add(-time.Hour),
		map[string]any{"body": "written in no account, an hour before the person was placed"})
	require.Equal(t, passCounts{shared: 1}, assignKind(t, e, catalogSheet))

	revision := stringFromAny(accountRowPayload(boundaryState(t, e, "client").account)["accessRevision"])
	_, err := hierarchyCall(t, e, "primary-owner", auth.RoleOwner, "client", map[string]any{
		"operation": "members", "userIds": []string{"late"}, "role": "member", "revision": revision,
	})
	require.NoError(t, err)
	require.Equal(t, "client", e.CallAccount(rankActorCtx("late", auth.RoleWriter)), "control: the person is placed")

	ageLastFullPass(t, db, catalogSheet)
	runOnePassOf(t, e, db, catalogSheet)
	require.False(t, assignmentProgressOf(t, db, catalogSheet).passFull)
	_, has := recordedAccount(t, e, catalogSheet, old)
	require.False(t, has, "placing the person moved a row they wrote while in no account")

	require.NoError(t, RequestAccountFullPass(context.Background(), db, []string{catalogSheet}))
	makeDue(t, db, catalogSheet)
	runOnePassOf(t, e, db, catalogSheet)
	account, _ := recordedAccount(t, e, catalogSheet, old)
	require.Equal(t, "client", account, "a full pass of the kind judges the row again, by the account its owner is in by then")
}

// Before the day-one list is recorded on an installation, nothing about
// anybody has changed: everybody in no account, whenever they arrived, acts
// in the primary account and their unplaced rows are filed there. The same
// holds on a database the list's migration has not reached, which a node can
// serve before the migration job has run: no list has ever been recorded
// there.
func TestBeforeTheListIsRecordedNothingChanges(t *testing.T) {
	mountCatalogKinds(t)
	e, other := requiredDefaultFixture(t, false)
	require.Nil(t, dayOneListedAt(t, e), "precondition: the list is not recorded")
	for _, person := range []struct {
		id   string
		role auth.Role
	}{{"w", auth.RoleWriter}, {"late", auth.RoleWriter}, {"stranger", auth.Role("viewer")}} {
		for replica, engine := range map[string]*MemQLEngine{"one replica": e, "the other replica": other} {
			for name, ctx := range callsOf(t, engine, person.id, person.role) {
				require.Equal(t, "self", engine.CallAccount(ctx), "%s, %s, on %s", person.id, name, replica)
			}
		}
	}

	old := seedOldSheet(t, e, "old-late", "late")
	counts := assignKind(t, e, catalogSheet)
	account, _ := recordedAccount(t, e, catalogSheet, old)
	require.Equal(t, "self", account)
	require.Equal(t, passCounts{assigned: 1}, counts)

	// The day-one list's two tables dropped: a database the migration that
	// makes them has not reached.
	_, err := e.database().ExecContext(context.Background(), `DROP TABLE account_required_list, account_required_state`)
	require.NoError(t, err)
	require.Equal(t, "self", e.CallAccount(rankActorCtx("late", auth.RoleWriter)), "a database with no list tables has never recorded a list")
}

// The assignment of existing rows agrees with the call, as personAccount's
// rule requires. Rows the stamp never saw go to the primary account for a
// listed person, and to the account a member is in; the same row of a person
// in no account who is not listed is left with none. An owner the principal
// table does not resolve, a person no longer active or an id with no user row,
// is not a person in no account: nothing says where they belong, and rule 5
// files their rows under the primary account.
func TestAListedPersonsOldRowsStillGoToThePrimaryAccount(t *testing.T) {
	mountCatalogKinds(t)
	e, _ := requiredDefaultFixture(t, true)
	seedInactivePerson(t, e, "gone", auth.RoleWriter)
	rows := map[string]string{}
	for _, owner := range []string{"w", "stranger", "member", "late", "gone", "unknown-owner"} {
		rows[owner] = seedOldSheet(t, e, "old-"+owner, owner)
	}

	counts := assignKind(t, e, catalogSheet)

	for owner, want := range map[string]string{"w": "self", "stranger": "self", "member": "client", "gone": "self", "unknown-owner": "self"} {
		account, _ := recordedAccount(t, e, catalogSheet, rows[owner])
		require.Equal(t, want, account, "the old sheet of %s", owner)
	}
	_, has := recordedAccount(t, e, catalogSheet, rows["late"])
	require.False(t, has, "the old sheet of a person in no account who is not listed was filed under an account")
	require.Equal(t, passCounts{assigned: 5, shared: 1}, counts)
}

// A read of the day-one list that fails is an error, never "not listed" and
// never "listed": the call of a person in no account then states no account,
// the failure is passed on to a caller listening for one and said once in the
// log, and a sheet written meanwhile records none. The assignment does not
// guess either: its batch fails and the old row stays as it was. Once the read
// works again, the listed person acts in the primary account and both rows are
// filed there.
func TestAFailedListReadStatesNoAccount(t *testing.T) {
	mountCatalogKinds(t)
	e, _ := requiredDefaultFixture(t, true)
	db := e.database()
	ctx := context.Background()
	old := seedOldSheet(t, e, "old-w", "w")
	require.Equal(t, "self", e.CallAccount(rankActorCtx("w", auth.RoleWriter)), "control: w is listed")
	require.NoError(t, ensureAssignmentProgressRows(ctx, db, []string{catalogSheet}))

	// A read failure that is not a missing table, which reads as "no list
	// recorded" (dayOneListed).
	_, err := db.ExecContext(ctx, `ALTER TABLE account_required_list RENAME COLUMN user_id TO user_id_moved`)
	require.NoError(t, err)
	var logs bytes.Buffer
	previous := e.Logger
	e.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	t.Cleanup(func() { e.Logger = previous })

	for _, user := range []string{"w", "late"} {
		listening, failures := auth.ContextWithReadFailures(rankActorCtx(user, auth.RoleWriter))
		require.Empty(t, e.CallAccount(listening), "%s: an account was chosen while the list could not be read", user)
		require.ErrorContains(t, failures.Err(), "day-one list", "%s: the failed read was not passed on", user)
	}
	require.Contains(t, logs.String(), "call account: the caller's account could not be read")

	written := writeSheet(t, e, rankActorCtx("w", auth.RoleWriter), "while-unreadable")
	_, has := recordedAccount(t, e, catalogSheet, written)
	require.False(t, has, "a sheet written while the list could not be read records an account")

	_, err = e.assignOneBatch(ctx, db, []string{catalogSheet}, assignmentBatchIds)
	require.ErrorContains(t, err, "day-one list", "the assignment judged an owner whose list could not be read")
	_, has = recordedAccount(t, e, catalogSheet, old)
	require.False(t, has, "a batch that could not read the list wrote an account")

	_, err = db.ExecContext(ctx, `ALTER TABLE account_required_list RENAME COLUMN user_id_moved TO user_id`)
	require.NoError(t, err)
	require.Equal(t, "self", e.CallAccount(rankActorCtx("w", auth.RoleWriter)))
	makeDue(t, db, catalogSheet)
	runOnePassOf(t, e, db, catalogSheet)
	for _, id := range []string{old, written} {
		account, _ := recordedAccount(t, e, catalogSheet, id)
		require.Equal(t, "self", account, "%s, once the list could be read", id)
	}
}

// The list narrows the default for people in no account and decides nothing
// for anybody else. Primary staff act in the primary account by rule, a
// client's people in their account, a person whose role names an account in
// that account, the operator credential in the primary account and the
// cluster acting for itself in none; an account an entry point stated is the
// answer whoever the actor is, a person in no account who is not listed
// included. None of them reads anything that could fail here.
func TestTheDayOneListLeavesEveryOtherCallAccountAlone(t *testing.T) {
	e, _ := requiredDefaultFixture(t, true)
	seedPrincipal(t, e, "dev", auth.RoleDeveloper)
	seedPrincipal(t, e, "scoped", auth.Role("client-lead"))
	installAccountRequiredCatalog(t, map[string]string{"client-lead": "client"})

	for name, c := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"the primary owner":                       {ownSession(t, e, "primary-owner", auth.RoleOwner), "self"},
		"a primary developer in no account":       {ownSession(t, e, "dev", auth.RoleDeveloper), "self"},
		"work done for a primary developer":       {auth.ContextWithUserActor(context.Background(), "dev"), "self"},
		"a client's member":                       {rankActorCtx("member", auth.Role("viewer")), "client"},
		"a client's owner":                        {rankActorCtx("client-owner", auth.Role("viewer")), "client"},
		"a person whose role names their account": {rankActorCtx("scoped", auth.Role("client-lead")), "client"},
		"the operator credential":                 {auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: auth.OperatorSubject, Role: auth.RoleOwner}), "self"},
		"the cluster acting for itself":           {auth.ContextWithSystemActor(context.Background(), "edge"), ""},
		"an account stated for a person who is not listed": {
			auth.ContextWithCallAccount(rankActorCtx("late", auth.RoleWriter), "other"), "other"},
	} {
		listening, failures := auth.ContextWithReadFailures(c.ctx)
		require.Equal(t, c.want, e.CallAccount(listening), name)
		require.NoError(t, failures.Err(), name)
	}
}

// A row that follows a parent whose owner is in no account and not listed is
// LEFT ALONE, not waiting: the parent gets no account from the job, so nothing
// the job does will give the follower one, and the follower must not bring a
// full pass of its kind every day for it. The parent itself is kept without an
// account like the owner's other rows.
func TestTheAssignmentLeavesAloneTheFollowersOfAnUnplacedOwnersRow(t *testing.T) {
	mountCatalogKinds(t)
	e, _ := requiredDefaultFixture(t, true)
	owner := conceptIdentityUser + ":late"
	seedRowIn(t, e, catalogItem, "unplaced-item", "ownerUserId", owner, "", map[string]any{"title": "i", "status": "open"})
	seedRowIn(t, e, catalogEntry, "unplaced-entry", "ownerUserId", owner, "", map[string]any{"itemId": "unplaced-item"})
	entry := catalogEntry + ":unplaced-entry"

	counts := assignKind(t, e, catalogEntry)
	require.Equal(t, passCounts{shared: 1}, counts, "the entry waits on an item the job will never give an account")
	_, has := recordedAccount(t, e, catalogEntry, entry)
	require.False(t, has)

	ageLastFullPass(t, e.database(), catalogEntry)
	runOnePassOf(t, e, e.database(), catalogEntry)
	require.False(t, assignmentProgressOf(t, e.database(), catalogEntry).passFull, "an entry left alone brought a full pass a day later")

	require.Equal(t, passCounts{shared: 1}, assignKind(t, e, catalogItem), "the item of a person in no account who is not listed")
	_, has = recordedAccount(t, e, catalogItem, catalogItem+":unplaced-item")
	require.False(t, has)
}

// The day-one list names who was in no account on the day it was recorded, and
// it keeps naming them, so it is the day that decides and not where a person
// is now. A client's member whom their account removes afterwards was in an
// account that day: they act in no account, and the assignment leaves their
// old rows with none. A listed person whom an account places acts in that
// account, and once it removes them acts in the primary account again, until
// somebody places them again. A role-test persona, which the list never names,
// acts in no account whenever it was made. Both replicas read each answer from
// rows, and none of them is a read that failed.
func TestTheListedAreThePeopleInNoAccountOnTheDay(t *testing.T) {
	mountCatalogKinds(t)
	e, other := requiredDefaultFixture(t, true)
	actsIn := func(user string, role auth.Role, want, why string) {
		t.Helper()
		for replica, engine := range map[string]*MemQLEngine{"the replica that wrote the change": e, "the other replica": other} {
			listening, failures := auth.ContextWithReadFailures(rankActorCtx(user, role))
			require.Equal(t, want, engine.CallAccount(listening), "%s, on %s: %s", user, replica, why)
			require.NoError(t, failures.Err(), "%s, on %s", user, replica)
		}
	}

	actsIn(noAccountPersona, auth.RoleWriter, "", "a role-test persona is never on the list")

	actsIn("member", auth.Role("viewer"), "client", "control: the member is in the client account")
	old := seedOldSheet(t, e, "old-member", "member")
	_, err := accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{
		"operation": "members", "userIds": []string{"member"}, "remove": true,
	})
	require.NoError(t, err)
	actsIn("member", auth.Role("viewer"), "", "a person an account removed after the day was not in no account on it")
	require.Equal(t, passCounts{shared: 1}, assignKind(t, e, catalogSheet))
	_, has := recordedAccount(t, e, catalogSheet, old)
	require.False(t, has, "the assignment filed the old sheet of a person an account removed after the day")

	_, err = accessChange(t, e, "primary-owner", auth.RoleOwner, "client", map[string]any{
		"operation": "members", "userIds": []string{"w"}, "role": "member",
	})
	require.NoError(t, err)
	actsIn("w", auth.RoleWriter, "client", "a listed person an account places acts in it")
	_, err = accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{
		"operation": "members", "userIds": []string{"w"}, "remove": true,
	})
	require.NoError(t, err)
	actsIn("w", auth.RoleWriter, "self", "a listed person an account removed again acts in the primary account until they are placed again")
}

// The export's judge (AccountRowsStillAssignable) counts the recent rows the
// job would still assign, or would leave waiting on a parent that can still
// get an account, and the job never assigns a row whose owner is in no account
// and not on the list: such a row must not hold an export back as one still
// to be assigned, and nor must a row that follows it. A listed person's rows
// are still counted, because the job files them under the primary account:
// their sheet and item now, and the entry that waits on their item.
func TestAccountRowsStillAssignableLeaveOutAPersonInNoAccount(t *testing.T) {
	mountCatalogKinds(t)
	e, _ := requiredDefaultFixture(t, true)
	ctx := context.Background()
	db := e.database()
	var since time.Time
	require.NoError(t, db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&since))
	at := since.Add(time.Second)
	for _, owner := range []string{"late", "w"} {
		user := conceptIdentityUser + ":" + owner
		seedRowAt(t, e, catalogSheet, "recent-"+owner, "ownerUserId", user, "", at,
			map[string]any{"body": "written since the export last looked"})
		seedRowAt(t, e, catalogItem, "recent-item-"+owner, "ownerUserId", user, "", at,
			map[string]any{"title": "i", "status": "open"})
		seedRowAt(t, e, catalogEntry, "recent-entry-"+owner, "ownerUserId", user, "", at,
			map[string]any{"itemId": "recent-item-" + owner})
	}

	counts, err := e.AccountRowsStillAssignable(ctx, db.DB, since, []string{catalogSheet, catalogItem, catalogEntry})
	require.NoError(t, err)
	require.Equal(t, map[string]int64{catalogSheet: 1, catalogItem: 1, catalogEntry: 1}, counts,
		"only the listed person's rows are still to be assigned")
}
