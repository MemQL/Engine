package memql

import (
	"context"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// THE GOVERNED MOVE, AGAINST REAL TABLES (account_move.go). Postgres-gated like
// their neighbours.

// THE CATALOG KINDS: one kind of each shape the account tests read, in a domain
// of their own, for the shapes the engine's own domains do not declare. The
// move, the stamp, the assignment of existing rows, the client boundary and the
// rule for rows with no account each decide a row by its kind's declarations
// (@belongsTo, the row tier, the parent a row follows), so each kind here
// declares exactly the shape its tests name:
//
//   - item: a person's root row, carrying the list of accounts;
//   - entry and part: rows that follow an item, one and two links down;
//   - comment: a row that follows an item and declares no tier;
//   - attachment: a root row that declares no tier;
//   - sheet: a person's own root row, private to them, with the mutations
//     createSheet and updateSheet;
//   - bin: a person's own root row the cluster owner reaches as well;
//   - supplier and offer: rows no person owns, the second an operator record
//     that follows the first;
//   - dispatch: a row that follows a group, a kind that states its own account;
//   - category and listing: a shared kind, and a row that follows it;
//   - tag: a row that follows a role, a kind that is shared and states its own
//     account;
//   - preset: a shared kind on the public tier;
//   - bookmark, bookmarkGrant and bookmarkNotice: a chain whose first parent the
//     id decides, row by row.
//   - board: a thing an account's people build and share, recorded under the
//     account it states (an organization kind).
const (
	catalogKindsDomain = "catalog"

	catalogItem           = "v1:catalog:item"
	catalogEntry          = "v1:catalog:entry"
	catalogPart           = "v1:catalog:part"
	catalogComment        = "v1:catalog:comment"
	catalogAttachment     = "v1:catalog:attachment"
	catalogSheet          = "v1:catalog:sheet"
	catalogBin            = "v1:catalog:bin"
	catalogSupplier       = "v1:catalog:supplier"
	catalogOffer          = "v1:catalog:offer"
	catalogDispatch       = "v1:catalog:dispatch"
	catalogCategory       = "v1:catalog:category"
	catalogListing        = "v1:catalog:listing"
	catalogTag            = "v1:catalog:tag"
	catalogPreset         = "v1:catalog:preset"
	catalogBookmark       = "v1:catalog:bookmark"
	catalogBookmarkGrant  = "v1:catalog:bookmarkGrant"
	catalogBookmarkNotice = "v1:catalog:bookmarkNotice"
	catalogBoard          = "v1:catalog:board"
)

const catalogKindsConcepts = `use identity.concepts.{ user, group }

/// A person's row, filed under the account the engine decides and under the one account its list names.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountIds")
@belongsTo(account)
concept item {
  ownerUserId string @serverSet
  title       string!
  status      enum("open", "active", "closed")!
  accountIds  []string
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A row the server writes under an item (itemId): it belongs wherever its item does.
@rowAuthz(owner="ownerUserId", clusterOwner)
@serverWritten
@belongsTo(account, via="itemId")
concept entry {
  ownerUserId string @serverSet
  itemId      string
  status      enum("running", "succeeded", "failed")!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="parent", field="itemId", target=item, direction="outgoing")
}

/// A row under an entry (entryId), two links below its item.
@rowAuthz(owner="ownerUserId", clusterOwner)
@belongsTo(account, via="entryId")
concept part {
  ownerUserId string @serverSet
  entryId     string!
  key         string!
  status      enum("pending", "running", "done")!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="parent", field="entryId", target=entry, direction="outgoing")
}

/// A row under an item (itemId) that declares no tier.
@belongsTo(account, via="itemId")
concept comment {
  itemId    string!
  text      string
  accountId string

  @relationship(type="parent", field="itemId", target=item, direction="outgoing")
}

/// A root row that declares no tier. uploadedBy records who sent the file, and names no owner.
@belongsTo(account)
concept attachment {
  fileName   string!
  fileSize   int
  blobUrl    string!
  mimeType   string!
  status     enum("processing", "ready", "error")!
  uploadedBy string!
  accountId  string
}

/// A person's own row, private to its owner.
@rowAuthz(owner="ownerUserId")
@belongsTo(account)
concept sheet {
  ownerUserId string!
  title       string
  body        string!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A person's own row that the cluster owner reaches as well.
@rowAuthz(owner="ownerUserId", clusterOwner)
@belongsTo(account)
concept bin {
  ownerUserId string @serverSet
  name        string!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A row no person owns: the cluster owner's, read from the developer rank up.
@rowAuthz(clusterOwner, rankFloor="developer")
@belongsTo(account)
concept supplier {
  name      string!
  accountId string
}

/// An operator record: a row no person owns, under its supplier (supplierId).
@rowAuthz(clusterOwner)
@belongsTo(account, via="supplierId", parent="v1:catalog:supplier")
concept offer {
  supplierId  string!
  number    string!
  status    enum("draft", "sent", "accepted")
  accountId string
}

/// A row no person owns, under a group (groupId), a kind that states its own account.
@rowAuthz(clusterOwner)
@belongsTo(account, via="groupId")
concept dispatch {
  groupId   string!
  status    enum("queued", "sent")
  accountId string

  @relationship(type="parent", field="groupId", target=group, direction="outgoing")
}

/// A shared kind: its rows with no account are the cluster's, for every account.
@belongsTo(account, shared)
concept category {
  name      string!
  accountId string
}

/// A row under a category (categoryId), a shared kind.
@belongsTo(account, via="categoryId")
concept listing {
  categoryId string!
  accountId  string

  @relationship(type="references", field="categoryId", target=category, direction="outgoing")
}

/// A row under a role (roleId), a kind that is shared and states its own account.
@belongsTo(account, via="roleId", parent="v1:rbac:role")
concept tag {
  roleId    string!
  accountId string
}

/// A shared kind on the public tier: its rows are everybody's.
@rowAuthz(public, requiresIdentity)
@belongsTo(account, shared)
concept preset {
  ownerUserId string @serverSet
  slug        string!
  name        string!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A row whose parent the id decides, row by row: sourceRef names a row of any kind.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountIds")
@belongsTo(account, via="sourceRef")
concept bookmark {
  ownerUserId string @serverSet
  sourceRef   string
  accountIds  []string
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A row the server writes under a bookmark (bookmarkId).
@serverWritten
@rowAuthz(owner="ownerUserId", clusterOwner)
@belongsTo(account, via="bookmarkId", stays="signin")
concept bookmarkGrant {
  ownerUserId string @serverSet
  bookmarkId  string!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", field="bookmarkId", target=bookmark, direction="outgoing")
}

/// A row the server writes under a bookmark grant (grantId).
@serverWritten
@rowAuthz(owner="ownerUserId", clusterOwner)
@belongsTo(account, via="grantId", stays="signin")
concept bookmarkNotice {
  ownerUserId string @serverSet
  grantId     string!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", field="grantId", target=bookmarkGrant, direction="outgoing")
}

/// A thing an account's people build and share: an owned row whose account is
/// its own accountId field, and so an organization kind.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")
@belongsTo(account, shared, stated)
concept board {
  ownerUserId string
  title       string
  status      string
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}
`

const catalogKindsMutations = `/// Create a sheet for the caller: ownerUserId is stamped from actor.userId.
@actor
mutation sheet createSheet {
  args {
    sheetId string!
    title   string
    body    string!
  }
  insert {
    accept { title, body }
    stamp {
      id: args.sheetId
      ownerUserId: actor.userId
    }
  }
}

/// Write a sheet whole from the payload given: ownerUserId is stamped again from actor.userId.
@actor
mutation sheet updateSheet {
  args {
    sheetId string!
    payload object!
  }
  insert {
    id: args.sheetId
    ownerUserId: actor.userId
    args.payload
  }
}
`

// mountCatalogKinds mounts the catalog kinds for one test, loads them into the
// registry, and takes both away when the test ends. What reads a kind's
// declarations off the registry sees them at once; an engine serves their
// mutations only when it boots after this (readMergeTestEngine). They are
// mounted as a node mounts a bundle it finds in MEMQL_DSL_PATH, because some of
// them say nothing about who reads or writes their rows and tests ask what
// happens to those: a kind like that is loaded from there and from nowhere else
// (rowauthz_stated.go).
func mountCatalogKinds(t *testing.T) {
	t.Helper()
	// The tree is loaded first, so the registry put back at the end holds it
	// whichever test happened to load it first.
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	mountBundle(t, catalogKindsDomain, map[string]string{
		"concepts.memql":  catalogKindsConcepts,
		"mutations.memql": catalogKindsMutations,
	})
	_, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips, "a catalog kind failed to load")
}

// moveAsTheCluster is the cluster acting for itself, which may handle every
// account in bulk (AccountBulkAccess). These tests are about what the move does
// once it may; whose accounts a person may move is
// account_move_boundary_db_test.go's.
func moveAsTheCluster() context.Context {
	return auth.ContextWithSystemActor(context.Background(), "account-move-test")
}

type moveFixture struct {
	s       string
	a, b, c string
	owner   string
}

// newMoveFixture mounts the catalog kinds and writes three accounts. The move
// reads a kind's declarations off the registry when it judges a row, so the
// kinds mounted after the engine booted are judged like any other.
func newMoveFixture(t *testing.T, db *bun.DB, name string) moveFixture {
	t.Helper()
	mountCatalogKinds(t)
	s := uniqueSuffix(name)
	f := moveFixture{s: s, a: "ma-" + s, b: "mb-" + s, c: "mc-" + s, owner: "move-owner-" + s}
	for _, account := range []string{f.a, f.b, f.c} {
		seedRawRow(t, context.Background(), db, conceptAccountsAccount, conceptAccountsAccount+":"+account,
			time.Now().Add(-2*time.Hour), "move-test", map[string]any{"name": account, "status": "active"})
	}
	return f
}

// row writes one row an hour old and returns its id.
func (f moveFixture) row(t *testing.T, db *bun.DB, concept, id string, payload map[string]any) string {
	t.Helper()
	full := concept + ":" + id + "-" + f.s
	seedRawRow(t, context.Background(), db, concept, full, time.Now().Add(-time.Hour), "move-test", payload)
	return full
}

func (f moveFixture) item(t *testing.T, db *bun.DB, id, account string) string {
	t.Helper()
	payload := map[string]any{"ownerUserId": f.owner, "title": id}
	if account != "" {
		payload["accountId"] = account
	}
	return f.row(t, db, catalogItem, id, payload)
}

func (f moveFixture) entry(t *testing.T, db *bun.DB, id, item, account string) string {
	t.Helper()
	return f.row(t, db, catalogEntry, id, map[string]any{"ownerUserId": f.owner, "itemId": item, "accountId": account})
}

// group writes a group of the custom kind, recording account ("" records none).
func (f moveFixture) group(t *testing.T, db *bun.DB, id, account string) string {
	t.Helper()
	payload := map[string]any{"name": id, "ownerUserId": "", "kind": "custom", "status": "active"}
	if account != "" {
		payload["accountId"] = accountCanonicalPrefix + account
	}
	return f.row(t, db, conceptIdentityGroup, id, payload)
}

func moveLedger(t *testing.T, db *bun.DB, ids ...string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT row_id || ' ' || from_account || '>' || to_account || ' ' || followers::text
		FROM account_row_moves WHERE row_id = ANY(?::text[]) ORDER BY row_id`, pq.Array(ids))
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

func pendingFor(t *testing.T, db *bun.DB, account string) int64 {
	t.Helper()
	n, err := AccountFollowPending(context.Background(), db.DB, account)
	require.NoError(t, err)
	return n
}

// conceptWith finds a loaded concept the predicate holds for, so the fixtures
// do not hard-code which kinds the tree happens to declare so.
func conceptWith(t *testing.T, pred func(*memorynodes.Concept) bool) string {
	t.Helper()
	for _, c := range memorynodes.All() {
		if pred(c) {
			return c.Name
		}
	}
	t.Fatal("no loaded concept fits")
	return ""
}

func TestAccountMoveRefusesWhatItMayNotMove(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())

	clusterWide := conceptWith(t, func(c *memorynodes.Concept) bool { return c.ClusterWide() })
	// Every loaded concept declares @belongsTo, so a kind the registry does
	// not know stands in for an undeclared one: nothing says whose its rows are.
	undeclared := "v1:nothing:undeclared"
	stays := conceptWith(t, func(c *memorynodes.Concept) bool { return c.Stays() != "" })
	itemA := f.item(t, db, "item-a", f.a)
	itemB := f.item(t, db, "item-b", f.b)
	entryA := f.entry(t, db, "entry-a", itemA, f.a)
	group := f.group(t, db, "group", f.a)
	refs := []AccountRowRef{
		{Concept: clusterWide, ID: f.row(t, db, clusterWide, "cw", map[string]any{})},
		{Concept: undeclared, ID: f.row(t, db, undeclared, "ud", map[string]any{})},
		{Concept: stays, ID: f.row(t, db, stays, "st", map[string]any{"accountId": f.a})},
		{Concept: catalogEntry, ID: entryA},
		{Concept: conceptIdentityGroup, ID: group},
		{Concept: catalogItem, ID: itemB},
		{Concept: catalogItem, ID: catalogItem + ":missing-" + f.s},
	}
	res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: refs, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Empty(t, res.Moved)
	reasons := map[string]string{}
	for _, r := range res.Refused {
		reasons[r.ID] = r.Reason
	}
	require.Equal(t, map[string]string{
		refs[0].ID: "cluster_wide", refs[1].ID: "undeclared", refs[2].ID: "stays", entryA: "follows_parent",
		group: "states_own_account", itemB: "same_account", refs[6].ID: "not_found",
	}, reasons)

	res, err = engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogItem, ID: itemA}}, To: "nobody-" + f.s, By: f.owner})
	require.NoError(t, err)
	require.Equal(t, []MoveRefusal{{Concept: catalogItem, ID: itemA, Reason: "unknown_account"}}, res.Refused)
	require.Equal(t, f.a, newestPayload(t, db, itemA)["accountId"])
	require.Empty(t, moveLedger(t, db, itemA, itemB, entryA, group))
}

// followerLine finds one kind's line in Followers.
func followerLine(res MoveResult, concept string) (MoveLine, bool) {
	for _, l := range res.Followers {
		if l.Concept == concept {
			return l, true
		}
	}
	return MoveLine{}, false
}

// Followers are named, not counted: each line but a tied kind's has Rows zero.
func requireFollowersNamed(t *testing.T, res MoveResult, kinds ...string) {
	t.Helper()
	for _, kind := range kinds {
		l, ok := followerLine(res, kind)
		require.True(t, ok, "%s is not named among the followers: %v", kind, res.Followers)
		require.Zero(t, l.Rows, "followers of %s were counted", kind)
	}
}

func TestAccountMoveMovesRoots(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	i1, i2 := f.item(t, db, "item1", f.a), f.item(t, db, "item2", f.a)
	f.entry(t, db, "entry1", i1, f.a)

	res, err := engine.MoveAccountRows(ctx, db, MoveRequest{
		Rows: []AccountRowRef{{Concept: catalogItem, ID: i1}, {Concept: catalogItem, ID: i2}},
		To:   f.b, By: f.owner, Note: "client handover",
	})
	require.NoError(t, err)
	require.Equal(t, []MoveLine{{Concept: catalogItem, Rows: 2}}, res.Moved)
	requireFollowersNamed(t, res, catalogEntry)
	require.Equal(t, f.b, newestPayload(t, db, i1)["accountId"])
	require.Equal(t, f.b, newestPayload(t, db, i2)["accountId"])
	require.Equal(t, []string{i1 + " " + f.a + ">" + f.b + " 0", i2 + " " + f.a + ">" + f.b + " 0"}, moveLedger(t, db, i1, i2))
	var note, by string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT note, moved_by FROM account_row_moves WHERE row_id = ?`, i1).Scan(&note, &by))
	require.Equal(t, "client handover", note)
	require.Equal(t, f.owner, by)
	require.EqualValues(t, 2, pendingFor(t, db, f.b), "one change record per root")
}

func TestAccountMovePlacesRowsWithNoAccount(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	sheet1 := f.row(t, db, catalogSheet, "sheet1", map[string]any{"ownerUserId": f.owner, "title": "t"})
	sheet2 := f.row(t, db, catalogSheet, "sheet2", map[string]any{"ownerUserId": f.owner, "title": "t"})

	res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{
		{Concept: catalogSheet, ID: sheet1}, {Concept: catalogSheet, ID: sheet2},
	}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Equal(t, []MoveLine{{Concept: catalogSheet, Rows: 2}}, res.Moved)
	require.Equal(t, f.b, newestPayload(t, db, sheet1)["accountId"])
	require.Equal(t, []string{sheet1 + " >" + f.b + " 0", sheet2 + " >" + f.b + " 0"}, moveLedger(t, db, sheet1, sheet2))
	require.Equal(t, []string{">" + f.b}, changeRecordsFor(t, db, sheet1), "a placement's record names no account it left; it is also the request")
	require.EqualValues(t, 2, pendingFor(t, db, f.b))

	// The organization rules tie a membership to its group (organizationReferences).
	// Both memberships are placed; the first carries its group, which has no
	// account, and the second leaves its group, which has one. Where places decide no membership
	// is placed (TestNobodyIsLetInByMovingARow).
	t.Run("a stated root carries the rows tied to it that have none", func(t *testing.T) {
		t.Cleanup(auth.SetPlacesDecide(false))
		unplaced := f.group(t, db, "unplaced-group", "")
		placed := f.group(t, db, "placed-group", f.c)
		membership := func(id, group string) string {
			return f.row(t, db, conceptIdentityGroupMembership, id, map[string]any{
				"groupId": group, "userId": conceptIdentityUser + ":member-" + f.s, "ownerUserId": "", "origin": "added", "status": "active",
			})
		}
		first, second := membership("membership-a", unplaced), membership("membership-b", placed)
		res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{
			{Concept: conceptIdentityGroupMembership, ID: first}, {Concept: conceptIdentityGroupMembership, ID: second},
		}, To: f.b, By: f.owner})
		require.NoError(t, err)
		require.Equal(t, []MoveLine{{Concept: conceptIdentityGroupMembership, Rows: 2}}, res.Moved)
		l, ok := followerLine(res, conceptIdentityGroup)
		require.True(t, ok)
		require.EqualValues(t, 1, l.Rows, "the tied rows are counted")
		require.Equal(t, accountCanonicalPrefix+f.b, newestPayload(t, db, first)["accountId"], "a stated kind keeps its writers' spelling")
		require.Equal(t, accountCanonicalPrefix+f.b, newestPayload(t, db, unplaced)["accountId"])
		require.Equal(t, accountCanonicalPrefix+f.c, newestPayload(t, db, placed)["accountId"], "a tied row with an account is not moved")
		require.Equal(t, []string{first + " >" + f.b + " 1", second + " >" + f.b + " 0"}, moveLedger(t, db, first, second))
	})

	t.Run("a row whose parent has no account either follows it", func(t *testing.T) {
		item := f.item(t, db, "unplaced-item", "")
		entry := f.row(t, db, catalogEntry, "unplaced-entry", map[string]any{"ownerUserId": f.owner, "itemId": item})
		res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogEntry, ID: entry}}, To: f.b, By: f.owner})
		require.NoError(t, err)
		require.Equal(t, []MoveRefusal{{Concept: catalogEntry, ID: entry, Reason: "follows_parent"}}, res.Refused)
	})
}

// A row whose account changed between the move's read and its write is left
// as the other writer left it, and nothing records a move of it.
func TestAccountMoveGuardSkipsARowChangedMeanwhile(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	g := f.item(t, db, "item", f.a)
	accountMoveBeforeWrite = func() {
		_, err := db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', to_jsonb(?::text)) WHERE id = ?`, f.c, g)
		require.NoError(t, err)
	}
	t.Cleanup(func() { accountMoveBeforeWrite = nil })

	res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: "v1:catalog:item", ID: g}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Empty(t, res.Moved)
	require.Equal(t, f.c, newestPayload(t, db, g)["accountId"])
	require.Empty(t, moveLedger(t, db, g))
	require.Zero(t, pendingFor(t, db, f.b))
}

// An ordinary write that read the row before the move APPENDS a version naming
// the account the row is leaving. The move's own re-check writes that version
// too, and the row ends in the destination.
func TestAccountMoveRewritesAVersionAppendedMeanwhile(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	g := f.item(t, db, "item", f.a)
	accountMoveBeforeWrite = func() {
		seedRawRow(t, context.Background(), db, catalogItem, g, time.Now(), "move-test",
			map[string]any{"ownerUserId": f.owner, "title": "appended", "accountId": f.a})
	}
	t.Cleanup(func() { accountMoveBeforeWrite = nil })

	res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogItem, ID: g}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Equal(t, []MoveLine{{Concept: catalogItem, Rows: 1}}, res.Moved)
	require.Equal(t, "appended", newestPayload(t, db, g)["title"], "fixture: the appended version is the newest")
	require.Equal(t, f.b, newestPayload(t, db, g)["accountId"])
	require.Len(t, moveLedger(t, db, g), 1)
}

// The rule the lists mark rows by is the rule the move refuses them by.
func TestAccountRowsFollowingTheirParentAgreesWithTheMove(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	g := f.item(t, db, "item", f.a)
	unplaced := f.item(t, db, "unplaced", "")
	rows := map[string]string{
		f.entry(t, db, "same", g, f.a):  "follows its item in a",
		f.entry(t, db, "other", g, f.c): "attached from c",
		f.row(t, db, catalogEntry, "none", map[string]any{"ownerUserId": f.owner, "itemId": unplaced}):                                         "both in no account",
		f.row(t, db, catalogEntry, "orphan", map[string]any{"ownerUserId": f.owner, "itemId": catalogItem + ":gone-" + f.s, "accountId": f.a}): "a parent that does not exist",
		f.row(t, db, catalogEntry, "root", map[string]any{"ownerUserId": f.owner, "accountId": f.a}):                                           "no parent",
	}
	var page []RowPayload
	for id := range rows {
		page = append(page, RowPayload{ID: id, Payload: newestPayload(t, db, id)})
	}
	links, err := RowsFollowingTheirParent(ctx, db.DB, catalogEntry, page)
	require.NoError(t, err)
	require.Len(t, links, len(page))
	for i, link := range links {
		require.Equal(t, page[i].ID, link.ID)
		_, reason, err := engine.judgeMoveRoot(ctx, db.DB, AccountRowRef{Concept: catalogEntry, ID: link.ID}, f.b)
		require.NoError(t, err)
		require.Equal(t, reason == "follows_parent", link.FollowsParent, "%s (%s): the list and the move disagree", link.ID, rows[link.ID])
		want := rows[link.ID] == "follows its item in a" || rows[link.ID] == "both in no account"
		require.Equal(t, want, link.FollowsParent, "%s (%s)", link.ID, rows[link.ID])
		if rows[link.ID] != "no parent" {
			require.Equal(t, catalogItem, link.ParentConcept, "%s", rows[link.ID])
		}
	}
}

// The move writes no row of the job's progress: its change records are the
// requests, and the job folds them in itself.
func TestAccountMoveWritesNoProgressRow(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	g := f.item(t, db, "item", f.a)
	before := progressXmins(t, db)
	_, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: "v1:catalog:item", ID: g}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Equal(t, before, progressXmins(t, db))
}

// The move chases at most moveRecheckRounds newer versions; past that it
// reports the row not moved, and writes no ledger line for it.
func TestAccountMoveChasesAtMostThreeVersions(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	g := f.item(t, db, "item", f.a)
	writes := 0
	appendOne := func() {
		seedRawRow(t, context.Background(), db, catalogItem, g, time.Now(), "move-test",
			map[string]any{"ownerUserId": f.owner, "title": "appended", "accountId": f.a})
		time.Sleep(2 * time.Millisecond)
	}
	accountMoveBeforeWrite = appendOne
	accountMoveAfterRound = func() { writes++; appendOne() }
	t.Cleanup(func() { accountMoveBeforeWrite, accountMoveAfterRound = nil, nil })

	res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogItem, ID: g}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Equal(t, 3, writes, "the move chased a number of versions other than three")
	require.Empty(t, res.Moved)
	require.Equal(t, f.a, newestPayload(t, db, g)["accountId"])
	require.Empty(t, moveLedger(t, db, g))
}

func TestAccountMovePreviewWritesNothing(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	g := f.item(t, db, "item", f.a)
	r1 := f.entry(t, db, "entry1", g, f.a)
	f.row(t, db, catalogPart, "part", map[string]any{"ownerUserId": f.owner, "entryId": r1, "accountId": f.a})
	before := snapshotPayloads(t, db, []string{g, r1})
	requested := 0
	accountFullPassRequested = func([]string) { requested++ }
	t.Cleanup(func() { accountFullPassRequested = nil })

	res, err := engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogItem, ID: g}}, To: f.b, By: f.owner, Preview: true})
	require.NoError(t, err)
	require.Equal(t, []MoveLine{{Concept: catalogItem, Rows: 1}}, res.Moved)
	requireFollowersNamed(t, res, catalogEntry, catalogPart)
	require.Empty(t, res.Refused)
	require.Equal(t, before, snapshotPayloads(t, db, []string{g, r1}))
	require.Empty(t, moveLedger(t, db, g))
	require.Zero(t, pendingFor(t, db, f.b))
	require.Zero(t, requested, "a preview asked the job for passes")
}

// Placing a row awaiting a decision resolves its conflict in the move's own
// transaction, so an export of the accounts it named stops waiting on it; a
// preview resolves nothing.
func TestAccountMovePlacingAConflictResolvesIt(t *testing.T) {
	engine, db := recordingEngine(t)
	ctx := moveAsTheCluster()
	f := newMoveFixture(t, db, t.Name())
	sheet := f.row(t, db, catalogSheet, "sheet", map[string]any{"ownerUserId": f.owner, "title": "t"})
	_, err := db.ExecContext(ctx, `INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, candidates)
		VALUES (?, ?, 'planted', 'test', ?::text[])`, catalogSheet, sheet, pq.Array([]string{f.b, f.c}))
	require.NoError(t, err)
	naming := func() int64 {
		n, err := ConflictsNaming(ctx, db.DB, f.c)
		require.NoError(t, err)
		return n
	}
	require.EqualValues(t, 1, naming())

	_, err = engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogSheet, ID: sheet}}, To: f.b, By: f.owner, Preview: true})
	require.NoError(t, err)
	require.EqualValues(t, 1, naming(), "a preview resolved a conflict")

	_, err = engine.MoveAccountRows(ctx, db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogSheet, ID: sheet}}, To: f.b, By: f.owner})
	require.NoError(t, err)
	require.Zero(t, naming(), "a placed row still holds the export of the accounts its conflict named")
}
