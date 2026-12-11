package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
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
