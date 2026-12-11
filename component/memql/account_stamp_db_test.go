package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// THE ACCOUNT STAMP, END TO END (the contract is account_stamp.go's header).
//
// Every case writes through Execute and reads the stored row back off the
// table, because the claim under test is what a row RECORDS, and a stamp that
// ran but was discarded by a later step would pass any test that only looked
// at the payload in flight.
//
// The kinds are the catalog kinds (mountCatalogKinds), chosen for the shape
// each one has: v1:catalog:sheet is engine-managed with no parent,
// v1:catalog:item -> entry -> part is a `via` chain, v1:catalog:preset is
// `shared`, and v1:catalog:item carries the list `accountIds`; the tree's own
// v1:identity:group is `stated`. Each test mounts them and boots an engine of
// its own after them (newCatalogStampFixture), so their mutations are served.
// None of these runs in parallel: a parallel test in this package only starts
// once every serial one has finished.

// stampFixture is two accounts with a member each, and the helpers every case
// below writes and reads through.
type stampFixture struct {
	callAccountFixture
	t          *testing.T
	db         *bun.DB
	member     string // in acme only
	betaMember string // in beta only
	n          int
}

// newStampFixture is the stamp fixture on the shared engine, for a test that
// writes only the tree's own kinds.
func newStampFixture(t *testing.T, name string) *stampFixture {
	t.Helper()
	engine, db, _ := sharedReadMergeEngine(t)
	return stampFixtureOn(t, engine, db, name)
}

// newCatalogStampFixture mounts the catalog kinds and builds the stamp fixture
// on an engine booted after them.
func newCatalogStampFixture(t *testing.T, name string) *stampFixture {
	t.Helper()
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	return stampFixtureOn(t, engine, db, name)
}

func stampFixtureOn(t *testing.T, engine *MemQLEngine, db *bun.DB, name string) *stampFixture {
	t.Helper()
	f := &stampFixture{callAccountFixture: callAccountFixtureOn(t, engine, name), t: t, db: db}
	f.member, f.betaMember = "stamp-member-"+f.suffix, "stamp-beta-"+f.suffix
	seedMembership(t, f.engine, f.gAcme, f.member, "active")
	seedMembership(t, f.engine, f.gBeta, f.betaMember, "active")
	return f
}

// id is a fresh bare row id, unique to this fixture.
func (f *stampFixture) id(kind string) string {
	f.n++
	return fmt.Sprintf("stamp-%s-%s-%d", kind, f.suffix, f.n)
}

// person is the request path's caller: an actor and a token, no internal origin.
// Its raw writes are the raw surface the stamp's refusals are for.
func (f *stampFixture) person(user string, role auth.Role) context.Context {
	return rankActorCtx(user, role)
}

// trusted is server-side Go writing for somebody: the server's own owner-role
// actor with internal origin, optionally acting in a stated account. Its id is
// under system:, as the server's own actors' ids are, so the client boundary
// does not judge it: server Go writing in a PERSON's name is that person to the
// boundary, internal origin or not, and these cases are about the stamp.
func (f *stampFixture) trusted(account string) context.Context {
	ctx := auth.ContextWithInternalOrigin(rankActorCtx("system:stamp-operator-"+f.suffix, auth.RoleOwner))
	if account != "" {
		ctx = auth.ContextWithCallAccount(ctx, account)
	}
	return ctx
}

// server is the cluster's own Go writing an organization's row: an owner-role
// actor under a `system:` id, as the server's own actors are, which acts for no
// person, so the client boundary does not judge it. trusted is a PERSON at the
// owner role who is in no account, and a decision about a client account such a
// person is not in is barred, internal origin or not; the test that moves an
// organization row between accounts writes through this instead.
func (f *stampFixture) server() context.Context {
	return auth.ContextWithInternalOrigin(rankActorCtx("system:stamp-server-"+f.suffix, auth.RoleOwner))
}

// insert is the raw `insert(...)` literal. An id that already has a row makes it
// an update: the executor read-merges onto the stored row.
func (f *stampFixture) insert(ctx context.Context, concept, id string, payload map[string]any) (string, error) {
	encoded, err := json.Marshal(payload)
	require.NoError(f.t, err)
	q := fmt.Sprintf(`insert(%s, id=%s, payload=%s)`,
		langparser.QuoteString(concept), langparser.QuoteString(id), string(encoded))
	res, err := f.engine.Execute(ctx, q)
	if err != nil {
		return "", err
	}
	require.NotNil(f.t, res)
	require.NotNil(f.t, res.Bundle)
	require.NotEmpty(f.t, res.Bundle.Nodes, "insert into %s wrote no node", concept)
	return res.Bundle.Nodes[0].Id, nil
}

func (f *stampFixture) mustInsert(ctx context.Context, concept, id string, payload map[string]any) string {
	f.t.Helper()
	stored, err := f.insert(ctx, concept, id, payload)
	require.NoError(f.t, err, "insert into %s", concept)
	return stored
}

// mutation runs a named mutation, the template surface.
func (f *stampFixture) mutation(ctx context.Context, call string) string {
	f.t.Helper()
	res, err := f.engine.Execute(ctx, call)
	require.NoError(f.t, err, "%s", call)
	require.NotEmpty(f.t, res.Bundle.Nodes, "%s wrote no node", call)
	return res.Bundle.Nodes[0].Id
}

// stored is the newest version of a row, read off the table.
func (f *stampFixture) stored(concept, id string) map[string]any {
	f.t.Helper()
	return latestPayload(f.t, context.Background(), f.db, concept, id)
}

// accountOf is the row's recorded account as a bare id, "" for none.
func (f *stampFixture) accountOf(concept, id string) string {
	f.t.Helper()
	return bareAccount(f.stored(concept, id)["accountId"])
}

func (f *stampFixture) createSheet(ctx context.Context) string {
	f.t.Helper()
	return f.mutation(ctx, fmt.Sprintf(`mutation createSheet(sheetId: %s, body: "hello")`, langparser.QuoteString(f.id("sheet"))))
}

func (f *stampFixture) updateSheet(ctx context.Context, id string, payload map[string]any) {
	f.t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(f.t, err)
	f.mutation(ctx, fmt.Sprintf(`mutation updateSheet(sheetId: %s, payload: %s)`, langparser.QuoteString(BareShortId(id)), string(encoded)))
}

func itemPayload() map[string]any {
	return map[string]any{"title": "stamp test item", "status": "open"}
}

func entryPayload(itemId string) map[string]any {
	p := map[string]any{"status": "running"}
	if itemId != "" {
		p["itemId"] = BareShortId(itemId)
	}
	return p
}

func partPayload(entryId string) map[string]any {
	return map[string]any{"entryId": BareShortId(entryId), "key": "first", "status": "running"}
}

// TestAccountStampSources is each source of the stamp, one at a time.
func TestAccountStampSources(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-sources")

	t.Run("a via child takes its parent's account, over the call's", func(t *testing.T) {
		item := f.mustInsert(f.trusted(f.acme), catalogItem, f.id("item"), itemPayload())
		require.Equal(t, f.acme, f.accountOf(catalogItem, item))
		entry := f.mustInsert(f.trusted(f.beta), catalogEntry, f.id("entry"), entryPayload(item))
		require.Equal(t, f.acme, f.accountOf(catalogEntry, entry), "the entry follows its item, not the call")
		part := f.mustInsert(f.trusted(f.beta), catalogPart, f.id("part"), partPayload(entry))
		require.Equal(t, f.acme, f.accountOf(catalogPart, part), "the part follows its entry, two links down")
	})

	t.Run("a child whose parent exists without an account waits for it", func(t *testing.T) {
		item := f.mustInsert(groupSeedCtx(), catalogItem, f.id("item"), itemPayload())
		require.Empty(t, f.accountOf(catalogItem, item), "fixture: a system write states no account")
		entry := f.mustInsert(f.trusted(f.beta), catalogEntry, f.id("entry"), entryPayload(item))
		require.Empty(t, f.accountOf(catalogEntry, entry),
			"the entry took the call's account while its item had none, and would disagree with the item once the item is assigned")
	})

	t.Run("a child naming a parent that does not exist takes the call's account", func(t *testing.T) {
		entry := f.mustInsert(f.trusted(f.beta), catalogEntry, f.id("entry"), entryPayload("no-such-item-"+f.suffix))
		require.Equal(t, f.beta, f.accountOf(catalogEntry, entry))
		// And an entry that names no item at all.
		entry = f.mustInsert(f.trusted(f.beta), catalogEntry, f.id("entry"), entryPayload(""))
		require.Equal(t, f.beta, f.accountOf(catalogEntry, entry))
	})

	t.Run("a person in one account writes in it", func(t *testing.T) {
		sheet := f.createSheet(f.person(f.member, auth.RoleWriter))
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
		// The raw surface agrees with the template.
		raw := f.mustInsert(f.person(f.betaMember, auth.RoleWriter), catalogSheet, f.id("sheet"), map[string]any{"body": "raw"})
		require.Equal(t, f.beta, f.accountOf(catalogSheet, raw))
	})

	t.Run("a cluster operator writes in the primary account", func(t *testing.T) {
		for _, role := range []auth.Role{auth.RoleOwner, auth.RoleDeveloper, auth.RoleAdmin} {
			sheet := f.createSheet(f.person("stamp-op-"+string(role)+"-"+f.suffix, role))
			require.Equal(t, "self", f.accountOf(catalogSheet, sheet), "%s", role)
		}
	})

	t.Run("an account stated for the call is the one written", func(t *testing.T) {
		stated := auth.ContextWithCallAccount(f.person(f.member, auth.RoleWriter), f.beta)
		sheet := f.createSheet(stated)
		require.Equal(t, f.beta, f.accountOf(catalogSheet, sheet), "the stated account wins over the person's own")
	})

	t.Run("the cluster acting for itself writes no account", func(t *testing.T) {
		sheet := f.mustInsert(groupSeedCtx(), catalogSheet, f.id("sheet"), map[string]any{"body": "seed", "ownerUserId": f.member})
		_, has := f.stored(catalogSheet, sheet)["accountId"]
		require.False(t, has, "a system write with nothing to go on records no account")
	})
}

// TestAccountStampEmptyAccountIsNoAccount: `accountId: ""` is exactly no key.
// Some writers write the empty string where others write nothing, so a
// difference here would split one behaviour by spelling.
func TestAccountStampEmptyAccountIsNoAccount(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-empty")
	member := f.person(f.member, auth.RoleWriter)

	t.Run("on a create", func(t *testing.T) {
		withKey := f.mustInsert(member, catalogSheet, f.id("sheet"), map[string]any{"body": "x", "accountId": ""})
		without := f.mustInsert(member, catalogSheet, f.id("sheet"), map[string]any{"body": "x"})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, withKey))
		require.Equal(t, f.stored(catalogSheet, without)["accountId"], f.stored(catalogSheet, withKey)["accountId"])

		// And for a system write that has nothing to go on: both store nothing.
		withKey = f.mustInsert(groupSeedCtx(), catalogSheet, f.id("sheet"), map[string]any{"body": "x", "accountId": "", "ownerUserId": f.member})
		without = f.mustInsert(groupSeedCtx(), catalogSheet, f.id("sheet"), map[string]any{"body": "x", "ownerUserId": f.member})
		a, hasA := f.stored(catalogSheet, withKey)["accountId"]
		b, hasB := f.stored(catalogSheet, without)["accountId"]
		require.Equal(t, hasB, hasA, "one write stored the key and the other did not")
		require.Equal(t, b, a)
	})

	t.Run("on an update it keeps the stored account", func(t *testing.T) {
		sheet := f.createSheet(member)
		f.updateSheet(member, sheet, map[string]any{"body": "template", "accountId": ""})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet), "a template update writing the empty string erased the account")
		_, err := f.insert(member, catalogSheet, BareShortId(sheet), map[string]any{"body": "raw", "accountId": ""})
		require.NoError(t, err, "a raw update writing the empty string was read as a move")
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
		f.mustInsert(f.trusted(f.beta), catalogSheet, BareShortId(sheet), map[string]any{"body": "server", "accountId": ""})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet), "trusted Go writing the empty string erased the account")
	})

	t.Run("on a shared concept", func(t *testing.T) {
		withKey := f.mustInsert(f.trusted(f.acme), catalogPreset, f.id("preset"), map[string]any{"slug": f.id("slug"), "name": "x", "accountId": ""})
		require.Equal(t, f.acme, f.accountOf(catalogPreset, withKey), "the empty string on a shared concept was read as a choice of no account")
	})
}

// TestAccountStampSharedConcept: a shared concept's rows with nothing to go on
// are the cluster's; a person's are their account's.
func TestAccountStampSharedConcept(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-shared")
	preset := func() map[string]any { return map[string]any{"slug": f.id("slug"), "name": "x"} }

	seeded := f.mustInsert(groupSeedCtx(), catalogPreset, f.id("preset"), preset())
	_, has := f.stored(catalogPreset, seeded)["accountId"]
	require.False(t, has, "a seeded preset was placed in an account")

	authored := f.mustInsert(f.person(f.member, auth.RoleWriter), catalogPreset, f.id("preset"), preset())
	require.Equal(t, f.acme, f.accountOf(catalogPreset, authored))
}

// listOf is the row's stored accountIds, as strings.
func (f *stampFixture) listOf(concept, id string) []string {
	f.t.Helper()
	out := []string{}
	if list, ok := f.stored(concept, id)["accountIds"].([]any); ok {
		for _, v := range list {
			s, _ := v.(string)
			out = append(out, s)
		}
	}
	return out
}

// followTasksFor counts the follow tasks recorded for a row.
func (f *stampFixture) followTasksFor(id string) int {
	f.t.Helper()
	var n int
	require.NoError(f.t, f.db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM account_follow_tasks WHERE parent_id = ?`, id).Scan(&n))
	return n
}

// TestAccountStampListHoldsOneAccount: a concept that carries `accountIds`
// holds at most one account in it. One entry files the row there; an empty
// list keeps the row's account and shares it with nobody.
func TestAccountStampListHoldsOneAccount(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-list")
	a, b, c := "a-"+f.suffix, "b-"+f.suffix, "c-"+f.suffix
	tagged := func(accounts ...string) map[string]any {
		p := itemPayload()
		p["accountIds"] = accounts
		return p
	}

	inA := f.mustInsert(f.trusted(c), catalogItem, f.id("item"), tagged(a))
	require.Equal(t, a, f.accountOf(catalogItem, inA), "one entry files the row there")
	require.Equal(t, []string{a}, f.listOf(catalogItem, inA))

	_, err := f.insert(f.trusted(a), catalogItem, f.id("item"), tagged(b, a))
	require.ErrorContains(t, err, "account_list_single", "a list of two accounts was stored")

	f.mustInsert(f.trusted(c), catalogItem, BareShortId(inA), map[string]any{"accountIds": []string{c}})
	require.Equal(t, c, f.accountOf(catalogItem, inA), "a re-tag files the row in the account it names")
	require.Equal(t, []string{c}, f.listOf(catalogItem, inA))
	require.Equal(t, 1, f.followTasksFor(inA), "a re-tag records a follow task, so the row's entries follow it")

	f.mustInsert(f.trusted(a), catalogItem, BareShortId(inA), map[string]any{"status": "active"})
	require.Equal(t, c, f.accountOf(catalogItem, inA), "an update that leaves the list alone keeps the account")
	require.Equal(t, []string{c}, f.listOf(catalogItem, inA))

	f.mustInsert(f.trusted(a), catalogItem, BareShortId(inA), map[string]any{"accountIds": []string{}})
	require.Equal(t, c, f.accountOf(catalogItem, inA), "an emptied list keeps the account: the row is private to its owner")
	require.Equal(t, []string{}, f.listOf(catalogItem, inA))
	require.Equal(t, 1, f.followTasksFor(inA), "nothing changed account, and nothing more was recorded")

	t.Run("a stored list naming another account is trimmed on the next write", func(t *testing.T) {
		listed := catalogItem + ":" + f.id("item")
		seedRawRow(t, context.Background(), f.db, catalogItem, listed, time.Now().Add(-time.Hour), "stamp-test",
			map[string]any{"title": "two accounts", "status": "open", "accountId": a, "accountIds": []string{b, a}})
		f.mustInsert(f.trusted(a), catalogItem, BareShortId(listed), map[string]any{"status": "active"})
		require.Equal(t, a, f.accountOf(catalogItem, listed))
		require.Equal(t, []string{a}, f.listOf(catalogItem, listed))
	})
}

// TestAccountStampListIsHeldToThePersonsAccounts: the list is the caller's own
// input on every surface, so a person may name only an account they may write
// to (account_stamp.go, the list).
func TestAccountStampListIsHeldToThePersonsAccounts(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-list-person")
	member := f.person(f.member, auth.RoleWriter)
	tagged := func(accounts ...string) map[string]any {
		p := itemPayload()
		p["accountIds"] = accounts
		return p
	}

	t.Run("an account the person belongs to files the row there", func(t *testing.T) {
		item := f.mustInsert(member, catalogItem, f.id("item"), tagged(f.acme))
		require.Equal(t, f.acme, f.accountOf(catalogItem, item))
	})

	t.Run("an account the person does not belong to is refused", func(t *testing.T) {
		_, err := f.insert(member, catalogItem, f.id("item"), tagged(f.beta))
		require.ErrorContains(t, err, "organization_forbidden")
	})

	t.Run("retagging cannot move a row to an account the person does not belong to", func(t *testing.T) {
		item := f.mustInsert(member, catalogItem, f.id("item"), tagged(f.acme))
		_, err := f.insert(member, catalogItem, BareShortId(item), map[string]any{"accountIds": []string{f.beta}})
		require.ErrorContains(t, err, "organization_forbidden")
		require.Equal(t, f.acme, f.accountOf(catalogItem, item))
		require.Equal(t, []string{f.acme}, f.listOf(catalogItem, item))
	})

	// A cluster operator names a client account only once the account has added
	// them.
	t.Run("a cluster operator names a client account once it has added them", func(t *testing.T) {
		operatorID := "stamp-list-operator-" + f.suffix
		_, err := f.insert(f.person(operatorID, auth.RoleOwner), catalogItem, f.id("item"), tagged(f.beta))
		require.ErrorContains(t, err, "organization_forbidden")
		seedPrincipal(t, f.engine, operatorID, auth.RoleOwner)
		admitToAccount(t, f.engine, f.beta, operatorID, auth.AccountDeveloper)
		item := f.mustInsert(f.person(operatorID, auth.RoleOwner), catalogItem, f.id("item"), tagged(f.beta))
		require.Equal(t, f.beta, f.accountOf(catalogItem, item))
	})
}

// TestAccountStampListHeldOnWritesThatDoNotNameIt: where the stored list would
// decide a row's account, a person's right to write to that account is asked on
// every write they make, naming the list or not. Not naming it, the list then
// decides nothing and the other sources apply.
func TestAccountStampListHeldOnWritesThatDoNotNameIt(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-list-unnamed")
	member := f.person(f.member, auth.RoleWriter)
	listed := catalogItem + ":" + f.id("item")
	seedRawRow(t, context.Background(), f.db, catalogItem, listed, time.Now().Add(-time.Hour), "stamp-test",
		map[string]any{"title": "listed", "status": "open", "ownerUserId": f.member, "accountIds": []string{f.beta}})
	f.mustInsert(member, catalogItem, BareShortId(listed), map[string]any{"title": "Revised item"})
	require.NotEqual(t, f.beta, f.accountOf(catalogItem, listed), "a person's write filed a row in an account they may not write to, through a stored list")

	t.Run("one the person may write to decides", func(t *testing.T) {
		own := catalogItem + ":" + f.id("item")
		seedRawRow(t, context.Background(), f.db, catalogItem, own, time.Now().Add(-time.Hour), "stamp-test",
			map[string]any{"title": "listed", "status": "open", "ownerUserId": f.member, "accountIds": []string{f.acme}})
		f.mustInsert(member, catalogItem, BareShortId(own), map[string]any{"title": "Revised item"})
		require.Equal(t, f.acme, f.accountOf(catalogItem, own))
	})
}

// TestAccountStampRestatingTheListIsNotARetag: a write that restates the list it
// found (a whole-row re-insert does) changes nothing about who the row is for.
func TestAccountStampRestatingTheListIsNotARetag(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-list-restate")
	a, b := "a-"+f.suffix, "b-"+f.suffix
	row := catalogItem + ":" + f.id("item")
	seedRawRow(t, context.Background(), f.db, catalogItem, row, time.Now().Add(-time.Hour), "stamp-test",
		map[string]any{"title": "listed", "status": "open", "accountId": a, "accountIds": []string{b}})
	restated := itemPayload()
	restated["accountIds"] = []string{b}
	f.mustInsert(f.trusted(b), catalogItem, BareShortId(row), restated)
	require.Equal(t, a, f.accountOf(catalogItem, row), "restating the list it found moved the row")
	require.Zero(t, f.followTasksFor(row))
}

// TestAccountStampFirstStampOfAnUnplacedRowAsksNothing: an engine-managed row
// getting its first account writes no change record and asks for no pass; its
// children were waiting on it, and the job's own passes assign them.
func TestAccountStampFirstStampOfAnUnplacedRowAsksNothing(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-first-stamp")
	item := f.mustInsert(f.trusted(f.acme), catalogItem, f.id("item"), itemPayload())
	entry := catalogEntry + ":" + f.id("entry")
	seedRawRow(t, context.Background(), f.db, catalogEntry, entry, time.Now().Add(-time.Hour), "stamp-test", entryPayload(item))
	before := progressXmins(t, f.db)

	f.mustInsert(f.trusted(f.beta), catalogEntry, BareShortId(entry), map[string]any{"status": "succeeded"})
	require.Equal(t, f.acme, f.accountOf(catalogEntry, entry), "fixture: the update stamped the entry from its item")
	require.Zero(t, f.followTasksFor(entry), "a first stamp wrote a change record")
	require.Equal(t, before, progressXmins(t, f.db), "a write updated the job's progress rows")
}

// TestAccountStampStatedChangeRecordsAFollowTask: a write to a `stated` kind
// that changes the row's account records a follow task, as the move and a
// re-tag do.
func TestAccountStampStatedChangeRecordsAFollowTask(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-stated-follow")
	for _, account := range []string{f.acme, f.beta} {
		seedRawRow(t, context.Background(), f.db, conceptAccountsAccount, conceptAccountsAccount+":"+account,
			time.Now().Add(-2*time.Hour), "stamp-test", map[string]any{"name": account, "status": "active"})
	}
	group := conceptIdentityGroup + ":" + f.id("group")
	seedRawRow(t, context.Background(), f.db, conceptIdentityGroup, group, time.Now().Add(-time.Hour), "stamp-test",
		map[string]any{"name": "a", "ownerUserId": "", "kind": "custom", "status": "active", "accountId": conceptAccountsAccount + ":" + f.acme})
	f.mustInsert(f.server(), conceptIdentityGroup, BareShortId(group), map[string]any{"accountId": conceptAccountsAccount + ":" + f.beta})
	require.Equal(t, f.beta, f.accountOf(conceptIdentityGroup, group), "fixture: the group changed account")
	require.Equal(t, 1, f.followTasksFor(group))
}

// TestAccountStampSpelling: the stamp writes the bare id, and a concept that
// declares a relationship on the field stores it canonically. Read straight off
// the table, because the wire bare-ifies either spelling.
func TestAccountStampSpelling(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-spelling")

	sheet := f.createSheet(f.person(f.member, auth.RoleWriter))
	require.Equal(t, f.acme, f.stored(catalogSheet, sheet)["accountId"], "a concept with no relationship on the field stores the bare id")

	// Every concept in the tree that declares a relationship on accountId is
	// `stated`, so the engine-managed case is a fixture: the sheet concept
	// under another name, with the relationship an author would write. A real
	// one, when it appears, is covered by the canary, which compares bare ids.
	related := registerRelatedAccountSheet(t)
	row := f.mustInsert(f.trusted(f.acme), related, f.id("related"), map[string]any{"body": "x", "ownerUserId": f.member})
	require.Equal(t, conceptAccountsAccount+":"+f.acme, f.stored(related, row)["accountId"],
		"a concept that declares a relationship on accountId stores the canonical id")

	// The two spellings an author can hand in end in the same stored value.
	row = f.mustInsert(f.trusted(""), related, f.id("related"), map[string]any{"body": "x", "ownerUserId": f.member, "accountId": f.acme})
	require.Equal(t, conceptAccountsAccount+":"+f.acme, f.stored(related, row)["accountId"])
	row = f.mustInsert(f.trusted(""), catalogSheet, f.id("sheet"), map[string]any{"body": "x", "ownerUserId": f.member, "accountId": conceptAccountsAccount + ":" + f.acme})
	require.Equal(t, conceptAccountsAccount+":"+f.acme, f.stored(catalogSheet, row)["accountId"],
		"an explicit value is stored as written on a concept with no relationship; only the stamp writes bare")
}

// registerRelatedAccountSheet registers, for one test, an engine-managed
// concept that declares `@relationship(type="references", field="accountId",
// target=account)`, and removes it when the test ends.
func registerRelatedAccountSheet(t *testing.T) string {
	t.Helper()
	sheet, err := memorynodes.Get(catalogSheet)
	require.NoError(t, err)
	name := "v1:stamptest:relatedSheet"
	fixture := &memorynodes.Concept{
		Name: name, SchemaId: name, Schemas: sheet.Schemas, NodeType: sheet.NodeType,
		Relationships: append(append([]memorynodes.RelationshipDefinition{}, sheet.Relationships...),
			memorynodes.RelationshipDefinition{Type: "references", Field: accountField, TargetConcept: conceptAccountsAccount, Direction: relationshipDirectionOutgoing}),
		BelongsTo: sheet.BelongsTo,
	}
	memorynodes.MergeAll(map[string]*memorynodes.Concept{name: fixture})
	t.Cleanup(func() { memorynodes.DefaultRegistry().(*memorynodes.MemoryRegistry).Remove(name) })
	return name
}

// admitToAccount places user in account as the account would (placeStaff),
// first writing the account's own group when the fixture made none. A place is
// an approved membership of acct-<account>, and an account seeded without that
// group admits nobody (accountOwnGroup), which is how many fixtures seed a
// client account. For tests that need a primary person to BE in an account,
// not for tests of the rule that admits them.
func admitToAccount(t *testing.T, e *MemQLEngine, account, user string, role auth.AccountRole) {
	t.Helper()
	group := "acct-" + BareShortId(account)
	if _, found, err := authorityRow(context.Background(), e.database(), conceptIdentityGroup, group); err != nil {
		t.Fatal(err)
	} else if !found {
		seedGroup(t, e, group, BareShortId(account), "account", BareShortId(account))
	}
	placeStaff(t, e, account, user, role)
}

// latestLedger is a row's latest ledger line, as moveLedger prints them.
func latestLedger(t *testing.T, db *bun.DB, id string) []string {
	t.Helper()
	var line string
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT row_id || ' ' || from_account || '>' || to_account || ' ' || followers::text
		FROM account_row_moves WHERE row_id = ? ORDER BY moved_at DESC, id DESC LIMIT 1`, id).Scan(&line))
	return []string{line}
}

// unplacedSheet is a sheet of the member's that records no account, written
// straight to the table so that no stamp runs on it.
func (f *stampFixture) unplacedSheet() string {
	f.t.Helper()
	id := catalogSheet + ":" + f.id("sheet")
	seedRawRow(f.t, context.Background(), f.db, catalogSheet, id, time.Now().Add(-time.Hour), "stamp-test",
		map[string]any{"body": "hello", "ownerUserId": f.member})
	return id
}

// TestAccountStampUpdates: an update carries the stored account forward, and the
// call's account never fills a row that has none (only its parent may).
func TestAccountStampUpdates(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-updates")
	member := f.person(f.member, auth.RoleWriter)

	t.Run("an update that does not name the account keeps it", func(t *testing.T) {
		sheet := f.createSheet(member)
		f.updateSheet(member, sheet, map[string]any{"body": "edited"})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
		f.mustInsert(f.trusted(f.beta), catalogSheet, BareShortId(sheet), map[string]any{"body": "edited by the server for beta"})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet), "an update in another account's call moved the row")
		require.Equal(t, "edited by the server for beta", f.stored(catalogSheet, sheet)["body"], "fixture: the update landed")
	})

	t.Run("an unassigned row is not given the editor's account", func(t *testing.T) {
		sheet := f.unplacedSheet()
		require.Empty(t, f.accountOf(catalogSheet, sheet), "fixture: written with no account")
		f.updateSheet(member, sheet, map[string]any{"body": "edited"})
		require.Empty(t, f.accountOf(catalogSheet, sheet), "the template update handed an unplaced row to its editor")
		f.mustInsert(member, catalogSheet, BareShortId(sheet), map[string]any{"body": "raw edit"})
		require.Empty(t, f.accountOf(catalogSheet, sheet), "the raw update handed an unplaced row to its editor")
		f.mustInsert(f.trusted(f.beta), catalogSheet, BareShortId(sheet), map[string]any{"body": "server edit"})
		require.Empty(t, f.accountOf(catalogSheet, sheet), "a stated call account filled an unplaced row on update")
	})

	t.Run("a parent fills an unassigned child on update", func(t *testing.T) {
		item := f.mustInsert(f.trusted(f.acme), catalogItem, f.id("item"), itemPayload())
		entry := catalogEntry + ":" + f.id("entry")
		seedRawRow(t, context.Background(), f.db, catalogEntry, entry, time.Now().Add(-time.Hour), "stamp-test", entryPayload(item))
		require.Empty(t, f.accountOf(catalogEntry, entry), "fixture: written with no account")
		f.mustInsert(f.trusted(f.beta), catalogEntry, BareShortId(entry), map[string]any{"status": "succeeded"})
		require.Equal(t, f.acme, f.accountOf(catalogEntry, entry), "the entry's item decides, on update as on create")
	})
}

// TestAccountStampRawSurface: the refusals, which only the raw surface meets.
func TestAccountStampRawSurface(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-raw")
	member := f.person(f.member, auth.RoleWriter)

	t.Run("a stored account cannot be changed", func(t *testing.T) {
		sheet := f.createSheet(member)
		_, err := f.insert(member, catalogSheet, BareShortId(sheet), map[string]any{"body": "moved", "accountId": f.beta})
		require.ErrorContains(t, err, codeAccountChangeRefused)
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
		// Restating the stored account, in either spelling, is not a change.
		f.mustInsert(member, catalogSheet, BareShortId(sheet), map[string]any{"body": "same", "accountId": conceptAccountsAccount + ":" + f.acme})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
	})

	t.Run("an explicit account the caller is not in is refused", func(t *testing.T) {
		_, err := f.insert(member, catalogSheet, f.id("sheet"), map[string]any{"body": "x", "accountId": f.beta})
		require.ErrorContains(t, err, "organization_forbidden")
	})

	// Entries are server-written. A part is a person-writable child of an entry.
	newParentEntry := func(account string) string {
		server := f.trusted(account)
		item := f.mustInsert(server, catalogItem, f.id("item"), itemPayload())
		return f.mustInsert(server, catalogEntry, f.id("entry"), entryPayload(item))
	}
	t.Run("an explicit account that differs from the parent's is refused", func(t *testing.T) {
		entry := newParentEntry(f.beta)
		p := partPayload(entry)
		p["accountId"] = f.acme
		_, err := f.insert(member, catalogPart, f.id("part"), p)
		require.ErrorContains(t, err, codeAccountMismatch)
		// Naming the parent's own account does not get round the membership
		// check: the member is not in beta.
		p["accountId"] = f.beta
		_, err = f.insert(member, catalogPart, f.id("part"), p)
		require.ErrorContains(t, err, "organization_forbidden")
	})

	// A raw write names its parent with nothing but an id, and the stamp reads
	// that parent asking nobody's permission. So a person's raw child takes the
	// parent's account only when they may write to that account; otherwise it
	// is recorded under their own, and is not refused.
	t.Run("a person's raw child does not take a parent's account they may not write to", func(t *testing.T) {
		theirs := newParentEntry(f.beta)
		part := f.mustInsert(member, catalogPart, f.id("part"), partPayload(theirs))
		require.Equal(t, f.acme, f.accountOf(catalogPart, part), "a parent id filed the row under an account its writer is not in")

		own := newParentEntry(f.acme)
		part = f.mustInsert(member, catalogPart, f.id("part"), partPayload(own))
		require.Equal(t, f.acme, f.accountOf(catalogPart, part), "a parent in the writer's own account is followed")

		// A cluster operator is asked the same: one the parent's client account
		// has not added files the raw child under their own account, the
		// primary one, and one it has added follows the parent.
		operatorID := "stamp-raw-operator-" + f.suffix
		part = f.mustInsert(f.person(operatorID, auth.RoleOwner), catalogPart, f.id("part"), partPayload(theirs))
		require.Equal(t, "self", f.accountOf(catalogPart, part), "a parent id filed an operator's row under a client account that has not added them")
		seedPrincipal(t, f.engine, operatorID, auth.RoleOwner)
		admitToAccount(t, f.engine, f.beta, operatorID, auth.AccountDeveloper)
		part = f.mustInsert(f.person(operatorID, auth.RoleOwner), catalogPart, f.id("part"), partPayload(theirs))
		require.Equal(t, f.beta, f.accountOf(catalogPart, part), "a cluster operator's raw child follows a parent in an account they are in")
	})

	// A template that accepts a payload passes its caller's `accountId` through,
	// so a person's write through one is held exactly as the raw literal is.
	t.Run("a person naming an account through a template is held to their own accounts", func(t *testing.T) {
		sheet := f.createSheet(member)
		_, err := f.engine.Execute(member, fmt.Sprintf(`mutation updateSheet(sheetId: %s, payload: {"accountId": %s})`,
			langparser.QuoteString(BareShortId(sheet)), langparser.QuoteString(f.beta)))
		require.ErrorContains(t, err, codeAccountChangeRefused)
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))

		unassigned := f.unplacedSheet()
		_, err = f.engine.Execute(member, fmt.Sprintf(`mutation updateSheet(sheetId: %s, payload: {"accountId": %s})`,
			langparser.QuoteString(BareShortId(unassigned)), langparser.QuoteString(f.beta)))
		require.ErrorContains(t, err, "organization_forbidden")
		require.Empty(t, f.accountOf(catalogSheet, unassigned))

		f.updateSheet(member, unassigned, map[string]any{"accountId": f.acme})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, unassigned), "their own account, named through the template")
	})

	t.Run("an explicit account the caller is in is accepted", func(t *testing.T) {
		sheet := f.mustInsert(member, catalogSheet, f.id("sheet"), map[string]any{"body": "x", "accountId": f.acme})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
		// A template that names an account is the author's decision, and so is
		// trusted Go: neither meets the refusals.
		sheet = f.mustInsert(f.trusted(""), catalogSheet, f.id("sheet"), map[string]any{"body": "x", "accountId": f.beta, "ownerUserId": f.member})
		require.Equal(t, f.beta, f.accountOf(catalogSheet, sheet))
	})
}

// TestAccountStampLeavesStatedConceptsAlone: a `stated` concept's writers state
// the account, so a write that states none records none, whatever account the
// call is in.
func TestAccountStampLeavesStatedConceptsAlone(t *testing.T) {
	f := newStampFixture(t, "stamp-stated")

	t.Run("a custom role created with no account stays cluster-wide", func(t *testing.T) {
		// The seed materializer's kind of actor: the only one the custom-role
		// rank bound lets write a rank without a resolved catalog.
		seeder := auth.ContextWithToken(auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "stamp-test")),
			&auth.TokenInfo{Subject: "system:stamp-test"})
		seeder = auth.ContextWithCallAccount(seeder, f.acme)
		id := f.id("role")
		role := f.mustInsert(seeder, conceptRbacRole, id, map[string]any{"slug": id, "name": "Custom", "rank": 150, "active": true})
		_, has := f.stored(conceptRbacRole, role)["accountId"]
		require.False(t, has, "a custom role written with no account was given one")
	})
}

// TestAccountStampStatedFirstAccountAsksForItsFollowersPasses: a row of a kind
// that states its own account, given its first account through its own
// mutation, asks for full passes of the kinds below it, and its children then
// take its account. The job had left them alone while it had none.
func TestAccountStampStatedFirstAccountAsksForItsFollowersPasses(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-stated-first")
	ctx := context.Background()
	seedRawRow(t, ctx, f.db, conceptAccountsAccount, conceptAccountsAccount+":"+f.acme,
		time.Now().Add(-2*time.Hour), "stamp-test", map[string]any{"name": f.acme, "status": "active"})
	at := time.Now().Add(-time.Hour)
	canonical := conceptAccountsAccount + ":" + f.acme
	group := conceptIdentityGroup + ":" + f.id("group")
	seedRawRow(t, ctx, f.db, conceptIdentityGroup, group, at, "stamp-test",
		map[string]any{"name": "g", "ownerUserId": "", "kind": "custom", "status": "active"})
	dispatch := catalogDispatch + ":" + f.id("dispatch")
	seedRawRow(t, ctx, f.db, catalogDispatch, dispatch, at, "stamp-test", map[string]any{"groupId": group, "status": "queued"})
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, f.db, order))
	before := progressXmins(t, f.db)

	f.mustInsert(f.server(), conceptIdentityGroup, BareShortId(group), map[string]any{"accountId": canonical})
	require.Equal(t, f.acme, f.accountOf(conceptIdentityGroup, group), "fixture: the group took its account")
	require.Equal(t, 1, f.followTasksFor(group), "a stated first account writes a record, which is the request")
	require.Equal(t, before, progressXmins(t, f.db), "a write updated the job's progress rows")

	runJobUntil(t, f.engine, f.db, "the dispatch took its group's account", func() bool {
		return f.accountOf(catalogDispatch, dispatch) == f.acme
	})
}

// TestAccountStampReinsertKeepsTheAccount: a write that re-inserts a whole row
// under an id that already has one never loses or changes the account the row
// records. The read-merge carries it on this path; the stamp carries it as well,
// for writers that replace the row (account_stamp.go, source 3), and the pure
// half of that is TestAccountStampCarriesTheStoredAccountForward.
func TestAccountStampReinsertKeepsTheAccount(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-reinsert")
	member := f.person(f.member, auth.RoleWriter)

	t.Run("a template re-insert in another account's call", func(t *testing.T) {
		sheet := f.createSheet(member)
		f.mutation(auth.ContextWithCallAccount(member, f.beta),
			fmt.Sprintf(`mutation createSheet(sheetId: %s, body: "again")`, langparser.QuoteString(BareShortId(sheet))))
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
		require.Equal(t, "again", f.stored(catalogSheet, sheet)["body"], "fixture: the re-insert landed")
	})

	t.Run("a raw re-insert with no account in the payload", func(t *testing.T) {
		sheet := f.createSheet(member)
		f.mustInsert(f.trusted(f.beta), catalogSheet, BareShortId(sheet), map[string]any{"body": "whole row", "ownerUserId": f.member})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
		f.mustInsert(member, catalogSheet, BareShortId(sheet), map[string]any{"body": "whole row, raw"})
		require.Equal(t, f.acme, f.accountOf(catalogSheet, sheet))
	})

	t.Run("a via child keeps the account it took from its parent", func(t *testing.T) {
		item := f.mustInsert(f.trusted(f.acme), catalogItem, f.id("item"), itemPayload())
		entry := f.mustInsert(f.trusted(f.acme), catalogEntry, f.id("entry"), entryPayload(item))
		require.Equal(t, f.acme, f.accountOf(catalogEntry, entry))
		// Re-inserted in beta's call, once restating the item and once naming
		// another item that has an account of its own.
		f.mustInsert(f.trusted(f.beta), catalogEntry, BareShortId(entry), entryPayload(item))
		require.Equal(t, f.acme, f.accountOf(catalogEntry, entry))
		other := f.mustInsert(f.trusted(f.beta), catalogItem, f.id("item"), itemPayload())
		f.mustInsert(f.trusted(f.beta), catalogEntry, BareShortId(entry), entryPayload(other))
		require.Equal(t, f.acme, f.accountOf(catalogEntry, entry), "a recorded account changed because a later write named another parent")
	})

	t.Run("a re-insert of an unassigned row is not given the editor's account", func(t *testing.T) {
		sheet := f.unplacedSheet()
		f.mutation(member, fmt.Sprintf(`mutation createSheet(sheetId: %s, body: "again")`, langparser.QuoteString(BareShortId(sheet))))
		require.Empty(t, f.accountOf(catalogSheet, sheet))
		f.mustInsert(f.trusted(f.beta), catalogSheet, BareShortId(sheet), map[string]any{"body": "whole row", "ownerUserId": f.member})
		require.Empty(t, f.accountOf(catalogSheet, sheet))
	})
}

// TestAccountReapplyDoesNotUndoAPersonsReTag: a root moved from a to b and then
// re-tagged back to a by a person is not sent to b by a later ordinary write.
// The re-tag writes a ledger line of its own, which is what the re-apply rule
// reads, and change records are never deleted, so nothing is forgotten with
// age either.
func TestAccountReapplyDoesNotUndoAPersonsReTag(t *testing.T) {
	f := newCatalogStampFixture(t, "stamp-retag-ledger")
	ctx := context.Background()
	for _, account := range []string{f.acme, f.beta} {
		seedRawRow(t, ctx, f.db, conceptAccountsAccount, conceptAccountsAccount+":"+account,
			time.Now().Add(-2*time.Hour), "stamp-test", map[string]any{"name": account, "status": "active"})
	}
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, f.db, order))
	// The person re-tagging is a cluster operator both accounts have added: the
	// client boundary refuses anybody else a write to a row of either.
	operatorID := "stamp-retag-operator-" + f.suffix
	seedPrincipal(t, f.engine, operatorID, auth.RoleOwner)
	for _, account := range []string{f.acme, f.beta} {
		admitToAccount(t, f.engine, account, operatorID, auth.AccountDeveloper)
	}
	operator := f.person(operatorID, auth.RoleOwner)
	p := itemPayload()
	p["accountIds"] = []string{f.acme}
	item := f.mustInsert(f.trusted(""), catalogItem, f.id("item"), p)
	require.Equal(t, f.acme, f.accountOf(catalogItem, item))

	res, err := f.engine.MoveAccountRows(moveAsTheCluster(), f.db, MoveRequest{Rows: []AccountRowRef{{Concept: catalogItem, ID: item}}, To: f.beta, By: "a-person"})
	require.NoError(t, err)
	require.Len(t, res.Moved, 1)
	before := progressXmins(t, f.db)
	f.mustInsert(operator, catalogItem, BareShortId(item), map[string]any{"accountIds": []string{f.acme}})
	require.Equal(t, f.acme, f.accountOf(catalogItem, item), "fixture: the re-tag put it back in acme")
	require.Equal(t, before, progressXmins(t, f.db), "a re-tag updated the job's progress rows")
	require.Equal(t, []string{item + " " + f.beta + ">" + f.acme + " 0"}, latestLedger(t, f.db, item), "a re-tag writes a ledger line")

	check := func(t *testing.T) {
		t.Helper()
		f.mustInsert(f.trusted(""), catalogItem, BareShortId(item), map[string]any{"status": "active"})
		makeDue(t, f.db, catalogItem)
		runOnePassOf(t, f.engine, f.db, catalogItem)
		require.Equal(t, f.acme, f.accountOf(catalogItem, item), "the job undid a person's re-tag")
	}
	check(t)

	t.Run("with every change record older than a year", func(t *testing.T) {
		_, err := f.db.ExecContext(ctx, `UPDATE account_follow_tasks SET created_at = created_at - interval '400 days',
			done_at = COALESCE(done_at, clock_timestamp()) - interval '400 days' WHERE parent_id = ?`, item)
		require.NoError(t, err)
		require.NoError(t, RequestAccountFullPass(ctx, f.db, []string{catalogItem}))
		runOnePassOf(t, f.engine, f.db, catalogItem)
		check(t)
	})
}
