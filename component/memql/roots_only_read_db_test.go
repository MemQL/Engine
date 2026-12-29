package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/id"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// rootsOnlyCounter counts the statements a read made.
type rootsOnlyCounter struct {
	mu sync.Mutex
	n  int
	on bool
}

func (c *rootsOnlyCounter) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	return ctx
}

func (c *rootsOnlyCounter) AfterQuery(context.Context, *bun.QueryEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.on {
		c.n++
	}
}

func (c *rootsOnlyCounter) count(act func()) int {
	c.mu.Lock()
	c.n, c.on = 0, true
	c.mu.Unlock()
	act()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.on = false
	return c.n
}

// rootsOnlyDomain mounts the rows the read walks, for this test alone.
const rootsOnlyDomain = "rootsprobe"

// rootsOnlyConcepts declares a row read by its id that references two others: an entry
// of the same domain and the account it is tied to. It is owned, with the cluster-owner
// escape and an account scope, and recorded under the account it states.
const rootsOnlyConcepts = `use identity.concepts.{ user }
use accounts.concepts.{ account }

/// A row with outgoing references, owned and tied to an account.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")
@belongsTo(account, shared, stated)
concept item {
  ownerUserId  string!
  name         string!
  status       enum("draft", "active")
  entryId      string
  accountId    string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", as="listedIn", field="entryId", target=entry, direction="outgoing")
  @relationship(type="references", as="forAccount", field="accountId", target=account, direction="outgoing")
}

/// The row an item references, owned and tied to an account the same way.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")
@belongsTo(account, shared, stated)
concept entry {
  ownerUserId  string!
  name         string!
  accountId    string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", as="forAccount", field="accountId", target=account, direction="outgoing")
}
`

const rootsOnlyShapes = `/// The fields of an item a caller reads.
@row
shape item rootsProbeItemFull {
  row.id
  ownerUserId
  name
  status
  entryId
  accountId
}
`

const rootsOnlyQueries = `/// One item by its own id.
@unbounded("item by id -- bounded to a single row (id is the row's own primary key)")
@actor
query item rootsProbeItemById {
  args {
    itemId  string!
  }
  filter  row => row.id == args.itemId
  shape   rootsProbeItemFull
}
`

// A READ THAT ONLY WANTS ITS OWN ROWS PAYS ONLY FOR THOSE. Every read expands each row's
// outgoing relationships to depth 1, which is the right default for a bundle a client
// walks and two more statements per relationship for a caller that compares three fields
// and throws the rest away, and it is what would keep a point read from being a point
// read.
func TestARootsOnlyReadSkipsTheRelationships(t *testing.T) {
	authtest.RolesDecide(t)
	before := memorynodes.All()
	memqldsl.RegisterTree(rootsOnlyDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql": {Data: []byte(rootsOnlyConcepts)},
		"shapes.memql":   {Data: []byte(rootsOnlyShapes)},
		"queries.memql":  {Data: []byte(rootsOnlyQueries)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(rootsOnlyDomain)
		memorynodes.ReplaceAll(before)
	})
	// Private pool: the counter must count this test's statements alone.
	eng, db, _ := readMergeTestEngine(t)
	counter := &rootsOnlyCounter{}
	db.AddQueryHook(counter)

	suffix := id.NewShortId()
	account, entry, item := "rootsonly-acct-"+suffix, "rootsonly-entry-"+suffix, "rootsonly-item-"+suffix
	seed := auth.ContextWithInternalOrigin(auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "rootsonly-seeder", Role: auth.RoleOwner, Unranked: true, Synthetic: true,
	}), &auth.TokenInfo{Subject: "rootsonly-seeder"}))
	owner := "v1:identity:user:rootsonly-owner-" + suffix
	seedPrincipal(t, eng, owner, auth.RoleWriter)
	insert := func(concept, rowID string, payload map[string]any) {
		t.Helper()
		encoded, err := json.Marshal(payload)
		require.NoError(t, err)
		_, err = eng.Execute(seed, fmt.Sprintf(`insert(%s, id=%s, payload=%s)`,
			langparser.QuoteString(concept), langparser.QuoteString(rowID), encoded))
		require.NoError(t, err)
	}
	itemConcept, entryConcept := "v1:"+rootsOnlyDomain+":item", "v1:"+rootsOnlyDomain+":entry"
	insert("v1:accounts:account", account, map[string]any{"name": "Acme", "ownerUserId": owner, "status": "active", "domainStatus": "unverified"})
	insert(entryConcept, entry, map[string]any{"name": "listing", "ownerUserId": owner, "accountId": account})
	insert(itemConcept, item, map[string]any{
		"name": "first", "status": "draft", "ownerUserId": owner, "entryId": entryConcept + ":" + entry, "accountId": account,
	})
	t.Cleanup(func() {
		for _, row := range []string{"v1:accounts:account:" + account, entryConcept + ":" + entry, itemConcept + ":" + item} {
			_, _ = db.NewDelete().TableExpr(`"MemoryNodes"`).Where("id = ?", row).Exec(context.Background())
		}
	})

	query := `query rootsProbeItemById(itemId: ` + langparser.QuoteString(item) + `)`
	reader := auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "rootsonly"))
	full := ContextWithFreshRead(reader)
	roots := ContextWithRootsOnlyRead(full)

	var fullResult, rootsResult *ExecuteResult
	fullCost := counter.count(func() {
		var err error
		fullResult, err = eng.Execute(full, query)
		require.NoError(t, err)
	})
	rootsCost := counter.count(func() {
		var err error
		rootsResult, err = eng.Execute(roots, query)
		require.NoError(t, err)
	})

	require.Less(t, rootsCost, fullCost, "the read expanded the relationships anyway")
	// The engine stores every row's schema once and keeps a reference on the
	// row, so a read puts the schema back with one statement of its own.
	require.LessOrEqual(t, rootsCost, 3, "a point read is the row, its latest-version check and its stored schema")

	// THE SAME ROWS: only what nobody asked for is missing.
	require.Equal(t, MaterializeRows(fullResult), MaterializeRows(rootsResult))
	fullBundle, rootsBundle := fullResult.Bundle, rootsResult.Bundle
	require.Greater(t, len(fullBundle.GetNodes()), 1, "the premise failed: the row has no relationship to expand, so this proves nothing")
	require.Len(t, rootsBundle.GetNodes(), 1)
	require.Equal(t, fullBundle.GetRootIds(), rootsBundle.GetRootIds())

	// NOT ONE ANSWER FOR THE OTHER. A cached read of the shallow bundle must not stand in
	// for a read that wants the relationships, and the depth in the key is what stops it.
	cached := ContextWithRootsOnlyRead(reader)
	_, err := eng.Execute(cached, query)
	require.NoError(t, err)
	walked, err := eng.Execute(reader, query)
	require.NoError(t, err)
	require.Greater(t, len(walked.Bundle.GetNodes()), 1, "a roots-only read answered a read that wants the relationships from the cache")
}
