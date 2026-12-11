package memql

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// FOLLOWERS FOLLOW, AGAINST REAL TABLES (account_follow.go, and the follow and
// re-apply rules of account_assignment_rules.go).
//
// An item is moved through the governed move, which records the change and asks
// the job for full passes of the kinds below an item. The job is then called as
// the runner calls it until those passes have finished. The rows are of the
// catalog kinds (mountCatalogKinds), mounted before each test's engine boots.
// Postgres-gated like their neighbours.

// recordingEngine is an engine with a progress row for every loaded kind the
// job manages.
func recordingEngine(t *testing.T) (*MemQLEngine, *bun.DB) {
	t.Helper()
	engine, db, _ := readMergeTestEngine(t)
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(context.Background(), db, order))
	return engine, db
}

// progressXmins is each progress row's xmin: a row any statement updated has a
// new one.
func progressXmins(t *testing.T, db *bun.DB) map[string]string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT concept, xmin::text FROM account_assignment_progress`)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var concept, xmin string
		require.NoError(t, rows.Scan(&concept, &xmin))
		out[concept] = xmin
	}
	return out
}

func changeRecordsFor(t *testing.T, db *bun.DB, id string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT from_account || '>' || to_account FROM account_follow_tasks
		WHERE parent_id = ? ORDER BY id`, id)
	require.NoError(t, err)
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line))
		out = append(out, line)
	}
	return out
}

type followFixture struct {
	a, b, c           string
	owner             string
	item              string
	entry1, entry2    string
	part1, part2      string
	foreignEntry      string
	foreignEntrysPart string
}

func newFollowFixture(t *testing.T, db *bun.DB, name string) followFixture {
	t.Helper()
	ctx := context.Background()
	s := uniqueSuffix(name)
	f := followFixture{a: "fa-" + s, b: "fb-" + s, c: "fc-" + s, owner: "follow-owner-" + s}
	at := time.Now().Add(-time.Hour)
	for _, account := range []string{f.a, f.b, f.c} {
		seedRawRow(t, ctx, db, conceptAccountsAccount, conceptAccountsAccount+":"+account, at.Add(-time.Hour), "follow-test",
			map[string]any{"name": account, "status": "active"})
	}
	raw := func(concept, id string, payload map[string]any) string {
		full := concept + ":" + id
		seedRawRow(t, ctx, db, concept, full, at, "follow-test", payload)
		return full
	}
	f.item = raw(catalogItem, "item-"+s, map[string]any{"ownerUserId": f.owner, "title": "g", "accountId": f.a})
	f.entry1 = raw(catalogEntry, "entry1-"+s, map[string]any{"ownerUserId": f.owner, "itemId": f.item, "accountId": f.a})
	// The second entry names its item bare, as some writers store it.
	f.entry2 = raw(catalogEntry, "entry2-"+s, map[string]any{"ownerUserId": f.owner, "itemId": "item-" + s, "accountId": f.a})
	f.part1 = raw(catalogPart, "part1-"+s, map[string]any{"ownerUserId": f.owner, "entryId": f.entry1, "accountId": f.a})
	f.part2 = raw(catalogPart, "part2-"+s, map[string]any{"ownerUserId": f.owner, "entryId": f.entry2, "accountId": f.a})
	// Attached to the item from another account: row ownership allows it, and
	// it is not a follower.
	f.foreignEntry = raw(catalogEntry, "foreign-entry-"+s, map[string]any{"ownerUserId": f.owner, "itemId": f.item, "accountId": f.c})
	f.foreignEntrysPart = raw(catalogPart, "foreign-part-"+s, map[string]any{"ownerUserId": f.owner, "entryId": f.foreignEntry, "accountId": f.c})
	return f
}

func (f followFixture) followers() []string {
	return []string{f.entry1, f.entry2, f.part1, f.part2}
}

func (f followFixture) accounts(t *testing.T, db *bun.DB) map[string]any {
	t.Helper()
	out := map[string]any{}
	for _, id := range []string{f.item, f.entry1, f.entry2, f.part1, f.part2, f.foreignEntry, f.foreignEntrysPart} {
		out[id] = newestPayload(t, db, id)["accountId"]
	}
	return out
}

// foldRequests folds the change records into requests, as each job call does
// first.
func foldRequests(t *testing.T, db *bun.DB) {
	t.Helper()
	managed, _, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, foldAccountChangeRequests(context.Background(), db, managed))
}

// runJobUntil calls the job as the runner does until done reports true.
func runJobUntil(t *testing.T, engine *MemQLEngine, db *bun.DB, what string, done func() bool) {
	t.Helper()
	assignmentRolesLoaded(t)
	for i := 0; i < 3000; i++ {
		if done() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), accountOwnershipDeadline)
		err := engine.runAccountAssignmentBatch(ctx)
		cancel()
		require.NoError(t, err)
	}
	t.Fatalf("the job never got to: %s", what)
}

// fullPassPending reads FullPassPending for one kind.
func fullPassPending(t *testing.T, engine *MemQLEngine, db *bun.DB, concept string) bool {
	t.Helper()
	states, err := engine.AccountAssignmentStates(context.Background(), db.DB)
	require.NoError(t, err)
	for _, st := range states {
		if st.Concept == concept {
			return st.FullPassPending
		}
	}
	t.Fatalf("no state for %s", concept)
	return false
}

func moveOne(t *testing.T, engine *MemQLEngine, db *bun.DB, concept, id, to string) {
	t.Helper()
	res, err := engine.MoveAccountRows(moveAsTheCluster(), db, MoveRequest{Rows: []AccountRowRef{{Concept: concept, ID: id}}, To: to, By: "follow-test"})
	require.NoError(t, err)
	require.Equal(t, []MoveLine{{Concept: concept, Rows: 1}}, res.Moved, "refused: %v", res.Refused)
}

// recordSeen reports whether every change record of the row has been seen by
// the job's fold.
func recordSeen(t *testing.T, db *bun.DB, id string) bool {
	t.Helper()
	var seen bool
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT bool_and(seen_at IS NOT NULL) FROM account_follow_tasks
		WHERE parent_id = ?`, id).Scan(&seen))
	return seen
}

// changeItemInOpenTx changes the item's account from a to b in place, with its
// change record, in a transaction left open for the caller to commit: a change
// whose record is inserted well before it becomes visible.
func changeItemInOpenTx(t *testing.T, db *bun.DB, f followFixture) bun.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', to_jsonb(?::text))
		WHERE id = ? AND "createdAt" = (SELECT max("createdAt") FROM "MemoryNodes" WHERE id = ?)`, f.b, f.item, f.item)
	require.NoError(t, err)
	require.NoError(t, EnqueueAccountFollow(ctx, tx, AccountRowRef{Concept: catalogItem, ID: f.item}, f.a, f.b))
	return tx
}

func TestAccountFollowersFollowTheirParent(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	// No requested pass left over from another test of the package, so the
	// one this move asks for is the one observed.
	runJobUntil(t, engine, db, "no pass pending", func() bool {
		return !fullPassPending(t, engine, db, catalogEntry) && !fullPassPending(t, engine, db, catalogPart)
	})

	moveOne(t, engine, db, catalogItem, f.item, f.b)
	require.Equal(t, []string{f.a + ">" + f.b}, changeRecordsFor(t, db, f.item))
	require.EqualValues(t, 1, pendingFor(t, db, f.b), "the move records the item's change")
	foldRequests(t, db)
	require.True(t, fullPassPending(t, engine, db, catalogEntry), "the job folds the record into a request for the entries' pass")

	runJobUntil(t, engine, db, "the followers' passes finished", func() bool {
		n, err := AccountFollowPending(ctx, db.DB, f.b)
		require.NoError(t, err)
		if n > 0 {
			return false
		}
		require.False(t, fullPassPending(t, engine, db, catalogEntry), "the records settled before the entries' requested pass finished")
		require.False(t, fullPassPending(t, engine, db, catalogPart), "the records settled before the parts' requested pass finished")
		return true
	})
	require.Equal(t, map[string]any{
		f.item: f.b, f.entry1: f.b, f.entry2: f.b, f.part1: f.b, f.part2: f.b,
		f.foreignEntry: f.c, f.foreignEntrysPart: f.c,
	}, f.accounts(t, db))
	for _, id := range f.followers() {
		require.Equal(t, []string{f.a + ">" + f.b}, changeRecordsFor(t, db, id), "%s carries a change record of its own", id)
	}
	require.Empty(t, changeRecordsFor(t, db, f.foreignEntry))
}

// An item moved twice before any pass ran: every follower ends where the item
// is now, never where it once went.
func TestAccountFollowersFollowAParentMovedTwice(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	f := newFollowFixture(t, db, t.Name())
	moveOne(t, engine, db, catalogItem, f.item, f.b)
	moveOne(t, engine, db, catalogItem, f.item, f.c)

	runJobUntil(t, engine, db, "the followers' passes finished", func() bool {
		return pendingFor(t, db, f.b) == 0 && pendingFor(t, db, f.c) == 0 && pendingFor(t, db, f.a) == 0
	})
	for _, id := range f.followers() {
		require.Equal(t, f.c, newestPayload(t, db, id)["accountId"], "%s", id)
	}
}

// A follower re-stamped with the account it left, by an ordinary write that
// read it before it was carried, is carried again by the next incremental pass:
// the change record of its parent still stands.
func TestAccountFollowerReStampedByAStaleAppendIsCarriedAgain(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	f := newFollowFixture(t, db, t.Name())
	moveOne(t, engine, db, catalogItem, f.item, f.b)
	runJobUntil(t, engine, db, "the followers' passes finished", func() bool { return pendingFor(t, db, f.b) == 0 })
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"])

	seedRawRow(t, context.Background(), db, catalogEntry, f.entry1, time.Now(), "follow-test",
		map[string]any{"ownerUserId": f.owner, "itemId": f.item, "accountId": f.a, "status": "stale"})
	require.Equal(t, f.a, newestPayload(t, db, f.entry1)["accountId"], "fixture: the stale append put the entry back")

	makeDue(t, db, catalogEntry)
	runOnePassOf(t, engine, db, catalogEntry)
	require.False(t, assignmentProgressOf(t, db, catalogEntry).passFull, "an incremental pass, not a full one")
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"])
}

// A moved root re-stamped by a stale append is moved again by the next
// incremental pass of its kind, from the ledger line.
func TestAccountAssignmentReappliesAMoveAfterAStaleAppend(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	f := newFollowFixture(t, db, t.Name())
	moveOne(t, engine, db, catalogItem, f.item, f.b)

	seedRawRow(t, context.Background(), db, catalogItem, f.item, time.Now(), "follow-test",
		map[string]any{"ownerUserId": f.owner, "title": "stale", "accountId": f.a})
	require.Equal(t, f.a, newestPayload(t, db, f.item)["accountId"], "fixture: the stale append put the item back")

	makeDue(t, db, catalogItem)
	runOnePassOf(t, engine, db, catalogItem)
	require.Equal(t, f.b, newestPayload(t, db, f.item)["accountId"])
	require.Equal(t, "stale", newestPayload(t, db, f.item)["title"], "fixture: the stale version is the newest")

	t.Run("a later change of its own is not undone", func(t *testing.T) {
		// The row changes account by a change of its own after the move: that
		// change records itself, and the re-apply rule leaves it.
		_, err := db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', to_jsonb(?::text))
			WHERE id = ? AND "createdAt" = (SELECT max("createdAt") FROM "MemoryNodes" WHERE id = ?)`, f.a, f.item, f.item)
		require.NoError(t, err)
		require.NoError(t, EnqueueAccountFollow(context.Background(), db, AccountRowRef{Concept: catalogItem, ID: f.item}, f.b, f.a))
		require.NoError(t, RequestAccountFullPass(context.Background(), db, []string{catalogItem}))
		runOnePassOf(t, engine, db, catalogItem)
		require.Equal(t, f.a, newestPayload(t, db, f.item)["accountId"])
	})
}

// A root that a stale append put back AFTER its followers' pass ran: re-apply
// moves it again and records that, so the followers' kind is read once more and
// they end with the root.
func TestAccountFollowersFollowARootPutBackByReapply(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	moveOne(t, engine, db, catalogItem, f.item, f.b)
	// The stale append lands before the entries' pass reads the entries.
	seedRawRow(t, ctx, db, catalogItem, f.item, time.Now(), "follow-test",
		map[string]any{"ownerUserId": f.owner, "title": "stale", "accountId": f.a})
	foldRequests(t, db)
	runOnePassOf(t, engine, db, catalogEntry)
	require.Equal(t, f.a, newestPayload(t, db, f.entry1)["accountId"], "fixture: the entries were read while the item was back in a")

	makeDue(t, db, catalogItem)
	runOnePassOf(t, engine, db, catalogItem)
	require.Equal(t, f.b, newestPayload(t, db, f.item)["accountId"], "fixture: re-apply put the item back in b")
	require.Equal(t, []string{f.a + ">" + f.b, f.a + ">" + f.b}, changeRecordsFor(t, db, f.item), "re-apply records what it did")

	runJobUntil(t, engine, db, "the followers ended with the root", func() bool {
		return newestPayload(t, db, f.entry1)["accountId"] == f.b && newestPayload(t, db, f.part1)["accountId"] == f.b
	})
}

// A child whose own explicit change put it back in the account its parent
// left, after the parent's record, keeps it; a child the job carried and a
// stale append then re-stamped is carried again (the second is
// TestAccountFollowerReStampedByAStaleAppendIsCarriedAgain).
func TestAccountFollowLeavesAChildsOwnReTag(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	moveOne(t, engine, db, catalogItem, f.item, f.b)
	runJobUntil(t, engine, db, "the followers' passes finished", func() bool { return pendingFor(t, db, f.b) == 0 })
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"])

	// A person puts the entry back in a: a new version, and what a person's
	// re-tag writes, a ledger line and a change record.
	seedRawRow(t, ctx, db, catalogEntry, f.entry1, time.Now(), "follow-test",
		map[string]any{"ownerUserId": f.owner, "itemId": f.item, "accountId": f.a, "status": "re-tagged"})
	_, err := db.ExecContext(ctx, `INSERT INTO account_row_moves (concept, row_id, from_account, to_account, moved_by, followers, note)
		VALUES (?, ?, ?, ?, ?, 0, 're-tag')`, catalogEntry, f.entry1, f.b, f.a, f.owner)
	require.NoError(t, err)
	require.NoError(t, EnqueueAccountFollow(ctx, db, AccountRowRef{Concept: catalogEntry, ID: f.entry1}, f.b, f.a))

	makeDue(t, db, catalogEntry)
	runOnePassOf(t, engine, db, catalogEntry)
	require.Equal(t, f.a, newestPayload(t, db, f.entry1)["accountId"], "the follow rule undid the entry's own change")
}

// A parent's record carries only rows that existed before the job first saw
// it: a row attached to the moved parent afterwards, filed under the account
// the parent left, is not this record's to move.
func TestAccountFollowCarriesOnlyRowsThatExistedBeforeTheChange(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	moveOne(t, engine, db, catalogItem, f.item, f.b)
	foldRequests(t, db)
	require.True(t, recordSeen(t, db, f.item), "fixture: the fold saw the item's record")
	time.Sleep(10 * time.Millisecond)
	late := catalogEntry + ":late-" + uniqueSuffix(t.Name())
	seedRawRow(t, ctx, db, catalogEntry, late, time.Now(), "follow-test",
		map[string]any{"ownerUserId": f.owner, "itemId": f.item, "accountId": f.a})

	runJobUntil(t, engine, db, "the followers' passes finished", func() bool { return pendingFor(t, db, f.b) == 0 })
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"], "an entry that existed before the move was not carried")
	require.Equal(t, f.a, newestPayload(t, db, late)["accountId"], "an entry attached after the record was seen was carried")
}

// A child written while its parent's change was still uncommitted read the
// parent in the account it was leaving, and was filed there. It existed before
// the job could see the record, so the record carries it.
func TestAccountFollowCarriesAChildWrittenWhileTheChangeWasUncommitted(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	tx := changeItemInOpenTx(t, db, f)
	time.Sleep(10 * time.Millisecond)
	// Another connection: the item still reads as in a, so the entry is filed there.
	inWindow := catalogEntry + ":window-" + uniqueSuffix(t.Name())
	seedRawRow(t, ctx, db, catalogEntry, inWindow, time.Now(), "follow-test",
		map[string]any{"ownerUserId": f.owner, "itemId": f.item, "accountId": f.a})
	time.Sleep(10 * time.Millisecond)
	require.NoError(t, tx.Commit())

	runJobUntil(t, engine, db, "the followers' passes finished", func() bool { return pendingFor(t, db, f.b) == 0 })
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"])
	require.Equal(t, f.b, newestPayload(t, db, inWindow)["accountId"], "an entry written while the change was uncommitted was stranded in a")
}

// A person's own re-tag of a child into the account its parent is leaving,
// made while the parent's change was still uncommitted, is newer than the
// parent's leaving and is kept: a child's own change is compared with when the
// parent's record was written, not with when the job saw it.
func TestAccountFollowKeepsAChildsReTagMadeWhileTheChangeWasUncommitted(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	tx := changeItemInOpenTx(t, db, f)
	time.Sleep(10 * time.Millisecond)
	// The entry is in c; a person re-tags it into a, while the item's change is open.
	seedRawRow(t, ctx, db, catalogEntry, f.foreignEntry, time.Now(), "follow-test",
		map[string]any{"ownerUserId": f.owner, "itemId": f.item, "accountId": f.a, "status": "re-tagged"})
	_, err := db.ExecContext(ctx, `INSERT INTO account_row_moves (concept, row_id, from_account, to_account, moved_by, followers, note)
		VALUES (?, ?, ?, ?, ?, 0, 're-tag')`, catalogEntry, f.foreignEntry, f.c, f.a, f.owner)
	require.NoError(t, err)
	require.NoError(t, EnqueueAccountFollow(ctx, db, AccountRowRef{Concept: catalogEntry, ID: f.foreignEntry}, f.c, f.a))
	time.Sleep(10 * time.Millisecond)
	require.NoError(t, tx.Commit())

	runJobUntil(t, engine, db, "the followers' passes finished", func() bool { return pendingFor(t, db, f.b) == 0 && pendingFor(t, db, f.a) == 0 })
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"])
	require.Equal(t, f.a, newestPayload(t, db, f.foreignEntry)["accountId"], "the follow rule undid a person's re-tag made while the change was open")
}

// A record the job has not seen yet carries nothing and settles nothing, even
// once full passes of every follower kind have finished after it committed;
// the export still waits on it. The next call's fold sees it, asks for the
// passes again, and those carry and settle.
func TestAccountChangeRecordNotYetSeenCarriesNothingAndIsNotSettled(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	const entry = catalogEntry
	runJobUntil(t, engine, db, "no pass pending", func() bool { return !fullPassPending(t, engine, db, entry) })

	tx := changeItemInOpenTx(t, db, f)
	// The job runs while the change is uncommitted: its fold cannot see the record.
	foldRequests(t, db)
	require.NoError(t, tx.Commit())
	require.False(t, recordSeen(t, db, f.item), "fixture: the fold saw an uncommitted record")

	// Full passes of every follower kind, with no fold between: none may use
	// or settle the record.
	for _, kind := range followerKindNames(catalogItem) {
		require.NoError(t, RequestAccountFullPass(ctx, db, []string{kind}))
		runOnePassOf(t, engine, db, kind)
	}
	require.Equal(t, f.a, newestPayload(t, db, f.entry1)["accountId"], "a record not yet seen carried an entry")
	require.EqualValues(t, 1, pendingFor(t, db, f.b), "a record not yet seen was settled")
	require.False(t, fullPassPending(t, engine, db, entry), "fixture: the requested pass finished")

	foldRequests(t, db)
	require.True(t, recordSeen(t, db, f.item))
	require.True(t, fullPassPending(t, engine, db, entry), "the fold did not ask for the entries' pass once it saw the record")
	runJobUntil(t, engine, db, "the record settled", func() bool { return pendingFor(t, db, f.b) == 0 })
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"])
	require.Equal(t, f.b, newestPayload(t, db, f.part1)["accountId"])
}

// An in-place change of account holds the list with it, so members of the
// account a row left stop reading it when it leaves: on the moved root, and on
// a carried bookmark. The bookmarks here have parents of two kinds, an item
// and a sheet, both moved.
func TestAccountMovedAndCarriedRowsHoldTheirList(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	s := uniqueSuffix(t.Name())
	f := newFollowFixture(t, db, t.Name())
	at := time.Now().Add(-time.Hour)
	tagged := catalogItem + ":tagged-" + s
	seedRawRow(t, ctx, db, catalogItem, tagged, at, "follow-test",
		map[string]any{"ownerUserId": f.owner, "title": "t", "accountId": f.a, "accountIds": []string{f.a}})
	sheet := catalogSheet + ":parent-" + s
	seedRawRow(t, ctx, db, catalogSheet, sheet, at, "follow-test",
		map[string]any{"ownerUserId": f.owner, "title": "t", "accountId": f.a})
	const index = catalogBookmark
	ofItem, ofSheet := index+":of-item-"+s, index+":of-sheet-"+s
	seedRawRow(t, ctx, db, index, ofItem, at, "follow-test",
		map[string]any{"ownerUserId": f.owner, "sourceRef": tagged, "accountId": f.a, "accountIds": []string{f.a}})
	seedRawRow(t, ctx, db, index, ofSheet, at, "follow-test",
		map[string]any{"ownerUserId": f.owner, "sourceRef": sheet, "accountId": f.a, "accountIds": []string{f.a}})

	moveOne(t, engine, db, catalogItem, tagged, f.b)
	require.Equal(t, []any{f.b}, newestPayload(t, db, tagged)["accountIds"], "the moved root's list still names the account it left")
	moveOne(t, engine, db, catalogSheet, sheet, f.b)

	runJobUntil(t, engine, db, "the bookmarks followed", func() bool {
		return newestPayload(t, db, ofItem)["accountId"] == f.b && newestPayload(t, db, ofSheet)["accountId"] == f.b
	})
	require.Equal(t, []any{f.b}, newestPayload(t, db, ofItem)["accountIds"], "a carried row's list still names the account it left")
	require.Equal(t, []any{f.b}, newestPayload(t, db, ofSheet)["accountIds"])
}

// A change record written in a transaction that commits after a full pass of
// its follower kind began is not settled by that pass, and the kind's pass
// stays pending: the pass could not see the record's followers as they were.
func TestAccountChangeRecordCommittedLateIsNotSettledByAPassAlreadyRunning(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	const entry = catalogEntry
	runJobUntil(t, engine, db, "no pass pending", func() bool { return !fullPassPending(t, engine, db, entry) })

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	require.NoError(t, EnqueueAccountFollow(ctx, tx, AccountRowRef{Concept: catalogItem, ID: f.item}, f.a, f.b))
	time.Sleep(20 * time.Millisecond)

	// A full pass of the entries begins while the record is uncommitted, and
	// finishes after it commits.
	require.NoError(t, RequestAccountFullPass(ctx, db, []string{entry}))
	_, err = db.ExecContext(ctx, `UPDATE account_assignment_progress SET batch_size = 1 WHERE concept = ?`, entry)
	require.NoError(t, err)
	first, err := engine.assignOneBatch(ctx, db, []string{entry}, assignmentBatchIds)
	require.NoError(t, err)
	require.True(t, first.requested && !first.finished, "fixture: the pass takes more than one batch")
	require.NoError(t, tx.Commit())
	runOnePassOf(t, engine, db, entry)
	// Every other follower kind of an item passes in full after the commit, so
	// only the entries' pass stands between the record and settling.
	for _, kind := range followerKindNames(catalogItem) {
		if kind == entry {
			continue
		}
		require.NoError(t, RequestAccountFullPass(ctx, db, []string{kind}))
		runOnePassOf(t, engine, db, kind)
	}

	var settled bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT done_at IS NOT NULL FROM account_follow_tasks WHERE parent_id = ?`, f.item).Scan(&settled))
	require.False(t, settled, "a pass that began before the record committed settled it")
	foldRequests(t, db)
	require.True(t, fullPassPending(t, engine, db, entry), "the entries' pass was not owed again")
}

// A follower whose parent was deleted stays in the account the parent left: a
// tombstone is no parent, so the follow rule has nothing to follow.
func TestAccountFollowerOfADeletedParentStays(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	moveOne(t, engine, db, catalogItem, f.item, f.b)
	seedRawRow(t, ctx, db, catalogItem, f.item, time.Now(), "follow-test", map[string]any{"deleted": true, "accountId": f.b})

	runJobUntil(t, engine, db, "the record settled", func() bool { return pendingFor(t, db, f.b) == 0 })
	require.Equal(t, f.a, newestPayload(t, db, f.entry1)["accountId"])
}

// A follower the job carried in the same instant as a second move of its
// parent is carried again: the job's own carry record is not the child's
// choice, and only a person's explicit change (a ledger line) protects a child.
// The sequence: the item moves a to b; a person moves it b to c; the job's carry
// of the entry (a to b) commits after that second move, so the entry's own
// record is newer than the item's record that it left b.
func TestAccountFollowCarriesAChildPastAParentMovedWhileItWasCarried(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	moveOne(t, engine, db, catalogItem, f.item, f.b)
	moveOne(t, engine, db, catalogItem, f.item, f.c)
	time.Sleep(10 * time.Millisecond)
	// The carry as it lands: the entry in b, and its carry record, after the
	// item's second move.
	_, err := db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', to_jsonb(?::text))
		WHERE id = ? AND "createdAt" = (SELECT max("createdAt") FROM "MemoryNodes" WHERE id = ?)`, f.b, f.entry1, f.entry1)
	require.NoError(t, err)
	require.NoError(t, EnqueueAccountFollow(ctx, db, AccountRowRef{Concept: catalogEntry, ID: f.entry1}, f.a, f.b))

	runJobUntil(t, engine, db, "the followers' passes finished", func() bool {
		return pendingFor(t, db, f.b) == 0 && pendingFor(t, db, f.c) == 0
	})
	require.Equal(t, f.c, newestPayload(t, db, f.entry1)["accountId"], "an entry the job carried was stranded in the account its item left")
	require.Equal(t, f.c, newestPayload(t, db, f.part1)["accountId"])
}

// While a transaction held open keeps the late-commit horizon behind a change
// record, a full pass of its follower kind cannot settle it. One such pass is
// asked for, not one a tick: the next pass is incremental for as long as the
// transaction stays open. Once it ends, one more full pass runs, and the record
// settles.
func TestAccountHeldHorizonAsksForOneFullPassNotOneATick(t *testing.T) {
	mountCatalogKinds(t)
	engine, db := recordingEngine(t)
	ctx := context.Background()
	f := newFollowFixture(t, db, t.Name())
	const entry = catalogEntry
	runJobUntil(t, engine, db, "no pass pending", func() bool {
		makeDue(t, db, entry)
		return !fullPassPending(t, engine, db, entry)
	})

	held, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = held.Rollback() })
	var one int
	require.NoError(t, held.QueryRowContext(ctx, `SELECT 1`).Scan(&one))
	time.Sleep(20 * time.Millisecond)
	moveOne(t, engine, db, catalogItem, f.item, f.b)

	tick := func() bool {
		t.Helper()
		foldRequests(t, db)
		makeDue(t, db, entry)
		runOnePassOf(t, engine, db, entry)
		return assignmentProgressOf(t, db, entry).passFull
	}
	require.True(t, tick(), "the first pass after the record is the full pass it asked for")
	require.False(t, tick(), "a second full pass ran while the transaction still held the horizon")
	require.False(t, tick())
	itemSettled := func() bool {
		t.Helper()
		var settled bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT bool_and(done_at IS NOT NULL) FROM account_follow_tasks WHERE parent_id = ?`, f.item).Scan(&settled))
		return settled
	}
	require.False(t, itemSettled(), "the item's record settled while the horizon was held")
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"], "the one full pass carried the entries")

	require.NoError(t, held.Rollback())
	require.True(t, tick(), "no full pass ran once the transaction had ended")
	require.False(t, fullPassPending(t, engine, db, entry), "the pass after the transaction did not cover the request")
	var startedAt time.Time
	require.NoError(t, db.QueryRowContext(ctx, `SELECT full_pass_started_at FROM account_assignment_progress WHERE concept = ?`, entry).Scan(&startedAt))
	runJobUntil(t, engine, db, "the record settled", itemSettled)
	var startedAfter time.Time
	require.NoError(t, db.QueryRowContext(ctx, `SELECT full_pass_started_at FROM account_assignment_progress WHERE concept = ?`, entry).Scan(&startedAfter))
	require.Equal(t, startedAt, startedAfter, "the entries were walked in full again after the one that settled the record")
	require.Equal(t, f.b, newestPayload(t, db, f.entry1)["accountId"])
}
