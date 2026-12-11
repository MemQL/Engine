package accounts

// move_db_test.go -- the five move calls through a real engine over the
// embedded tree and a real Postgres (move_builtins.go). Each call is made as a
// client makes it, `builtin <name>(...)` through MemQLEngine.Execute, so the
// capability, the builtin's declared arguments and the handler are all on the
// path.
//
// The row table is shared with the other tests of this package and with the
// engine's own writes, so every fixture row carries a suffix unique to its
// test, every account is the test's own, and a read of the rows in no account
// starts past an id below the test's own.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// The kinds the move tests move, in a domain of their own: a voyage is a
// person's root row, filed under the account the engine decides, and a leg is
// a row the server writes under a voyage (voyageId), which belongs wherever its
// voyage does. The tree is mounted for the whole package, so every engine its
// tests boot loads them.
const (
	harborDomain = "harbor"
	harborVoyage = "v1:harbor:voyage"
	harborLeg    = "v1:harbor:leg"
)

const harborConcepts = `use identity.concepts.{ user }

/// A person's row, filed under the account the engine decides.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountIds")
@displayCard(primary="title", status="status")
@belongsTo(account)
concept voyage {
  ownerUserId string @serverSet
  title       string!
  status      enum("open", "active", "closed")!
  accountIds  []string
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A row the server writes under a voyage (voyageId): it belongs wherever its voyage does.
@rowAuthz(owner="ownerUserId", clusterOwner)
@serverWritten
@displayCard(primary="name", secondary="status", status="status")
@belongsTo(account, via="voyageId")
concept leg {
  ownerUserId string @serverSet
  voyageId    string
  name        string!
  status      enum("running", "done", "failed")!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="parent", field="voyageId", target=voyage, direction="outgoing")
}
`

func init() {
	memqldsl.RegisterTree(harborDomain, fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: parser.LanguageVersion, Edition: parser.Edition}.Render())},
		"concepts.memql":   {Data: []byte(harborConcepts)},
	})
}

// mvSecretKind is a kind whose @displayCard names a field it declares @secret.
// The shipped tree has none (TestNoKindThatTravelsDeclaresASecretField), so
// the kind is the test's own, added to the lister the plug-in reads.
var mvSecretKind = &memorynodes.Concept{
	Name:        "v1:testmv:secretCard",
	BelongsTo:   &parser.BelongsToDecl{Scope: parser.BelongsToAccount},
	DisplayCard: &memorynodes.DisplayCard{Primary: "title", Secondary: "token", Status: "state"},
	RowAuthz:    &parser.RowAuthzDecl{Tier: parser.RowAuthzOwned, Owner: "ownerUserId"},
	Schemas: map[string]json.RawMessage{"definition": json.RawMessage(
		`{"properties":{"title":{"type":"string"},"token":{"type":"string","x-secret":true},"state":{"type":"string"},"ownerUserId":{"type":"string"},"accountId":{"type":"string"}}}`)},
}

var (
	mvOnce    sync.Once
	mvEngine  *memql.MemQLEngine
	mvDB      *bun.DB
	mvCatalog *seedCatalog
	mvErr     error
)

// seedCatalog is the role catalog the seeds describe, read from the seeds file
// itself, so a call meets the grants a node installs from the rows those seeds
// write. The engine's compiled mirror of the seeds carries no app part, so with
// no catalog installed every `app:` part is refused to everybody.
type seedCatalog struct {
	ranks  map[string]int    // slug -> rank
	slugOf map[string]string // slug or alias -> slug
	names  map[string]string
	grants map[string]map[auth.VerbResource]bool
}

var (
	seedRoleBlock       = regexp.MustCompile(`(?s)seed role \S+ \{(.*?)\n\}`)
	seedRoleField       = regexp.MustCompile(`(?m)^\s*(slug|name|rank|aliases):\s*(.+?)\s*$`)
	seedCapabilityRow   = regexp.MustCompile(`seed capability \S+ \{\s*roleSlug:\s*"([^"]+)"\s+verb:\s*"([^"]+)"\s+resourceType:\s*"([^"]+)"`)
	seedCapabilityCount = regexp.MustCompile(`(?m)^seed capability `)
	quoted              = regexp.MustCompile(`"([^"]*)"`)
)

func readSeedCatalog() (*seedCatalog, error) {
	src, err := os.ReadFile("../../dsl/rbac/seeds.memql")
	if err != nil {
		return nil, err
	}
	c := &seedCatalog{ranks: map[string]int{}, slugOf: map[string]string{}, names: map[string]string{}, grants: map[string]map[auth.VerbResource]bool{}}
	for _, block := range seedRoleBlock.FindAllStringSubmatch(string(src), -1) {
		var slug, name string
		var rank int
		var aliases []string
		for _, f := range seedRoleField.FindAllStringSubmatch(block[1], -1) {
			switch f[1] {
			case "slug":
				slug = strings.Trim(f[2], `"`)
			case "name":
				name = strings.Trim(f[2], `"`)
			case "rank":
				if rank, err = strconv.Atoi(f[2]); err != nil {
					return nil, fmt.Errorf("the rank of a seeded role: %w", err)
				}
			case "aliases":
				for _, a := range quoted.FindAllStringSubmatch(f[2], -1) {
					aliases = append(aliases, a[1])
				}
			}
		}
		c.ranks[slug], c.names[slug], c.slugOf[slug] = rank, name, slug
		for _, a := range aliases {
			c.slugOf[a] = slug
		}
	}
	rows := seedCapabilityRow.FindAllStringSubmatch(string(src), -1)
	if declared := len(seedCapabilityCount.FindAllString(string(src), -1)); len(rows) != declared {
		return nil, fmt.Errorf("read %d capability rows of the %d the seeds declare; the pattern no longer matches them", len(rows), declared)
	}
	for _, m := range rows {
		if c.grants[m[1]] == nil {
			c.grants[m[1]] = map[auth.VerbResource]bool{}
		}
		c.grants[m[1]][auth.VerbResource{Verb: m[2], Resource: m[3]}] = true
	}
	if len(c.ranks) == 0 || len(c.grants) == 0 {
		return nil, fmt.Errorf("the seeds read as %d roles and %d roles with grants", len(c.ranks), len(c.grants))
	}
	return c, nil
}

func (c *seedCatalog) Rank(slug string) (int, bool) {
	rank, ok := c.ranks[c.slugOf[slug]]
	return rank, ok
}
func (c *seedCatalog) Name(slug string) string { return c.names[c.slugOf[slug]] }
func (c *seedCatalog) Holds(slug, verb, resource string) bool {
	return c.grants[c.slugOf[slug]][auth.VerbResource{Verb: verb, Resource: resource}]
}
func (c *seedCatalog) Grants(slug string) []auth.VerbResource {
	var out []auth.VerbResource
	for pair := range c.grants[c.slugOf[slug]] {
		out = append(out, pair)
	}
	return out
}
func (c *seedCatalog) Scope(string) string { return "" }
func (c *seedCatalog) Active(slug string) bool {
	_, ok := c.Rank(slug)
	return ok
}

// moveEngine is one engine for the package's move tests, booted once: Init
// loads the whole tree. The seeds' catalog is installed for the test that
// asks, and the one before it put back when the test ends.
func moveEngine(t *testing.T) (*memql.MemQLEngine, *bun.DB) {
	t.Helper()
	reachable, err := dbtest.EnsureSchema(context.Background())
	require.NoError(t, err)
	if !reachable {
		dbtest.Unreachable(t, "account move", dbtest.DSN(), sql.ErrConnDone)
	}
	mvOnce.Do(func() {
		mvDB = bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
		if _, mvErr = memql.LoadUnifiedConcepts(nil); mvErr != nil {
			return
		}
		if mvEngine, mvErr = memql.New(mvDB); mvErr != nil {
			return
		}
		mvEngine.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
		if mvErr = mvEngine.Init(memorynodes.DefaultRegistry()); mvErr != nil {
			return
		}
		if mvCatalog, mvErr = readSeedCatalog(); mvErr != nil {
			return
		}
		lister := func() []*memorynodes.Concept { return append(memorynodes.List(), mvSecretKind) }
		inv := New(func() *bun.DB { return mvDB }, lister, nil)
		// As the plug-in wires it (plugin.go): whose account a tool may open,
		// and which accounts a conflict row may name, are the engine's rules.
		inv.accountAccess = mvEngine.AccountBulkAccess
		inv.conflictAccounts = mvEngine.ConflictAccountsShown
		mvErr = mvEngine.RegisterIntegration(&Provider{Integration: inv, Moves: NewMoves(inv, mvEngine, mvEngine, nil)})
	})
	require.NoError(t, mvErr)
	withCatalog(t, mvCatalog)
	return mvEngine, mvDB
}

// mvFixture is one test's accounts and rows. Both accounts are client accounts
// the mover owns: who may move an account's rows is the engine's rule
// (AccountBulkAccess, boundary_db_test.go), and its Owner may. The mover is a
// primary developer with an active user row, because who is in an account is
// read from rows.
type mvFixture struct {
	s, a, b string
	owner   string
	clock   time.Time
}

func newMvFixture(t *testing.T, db *bun.DB) mvFixture {
	t.Helper()
	s := strings.ToLower(fmt.Sprintf("%x", time.Now().UnixNano()))
	f := mvFixture{s: s, a: "mva-" + s, b: "mvb-" + s, owner: "v1:identity:user:mvt" + s + "-owner", clock: time.Now().Add(-2 * time.Hour)}
	f.raw(t, db, "v1:identity:user", f.owner, 0, map[string]any{"primaryEmail": "mover-" + s + "@example.test", "role": "developer", "active": true})
	for _, acct := range []string{f.a, f.b} {
		dbtest.SeedClientAccount(t, db.DB, acct, acct, strings.TrimPrefix(f.owner, "v1:identity:user:"))
	}
	// The row table is shared with the package's other tests, some of which
	// count rows of the shipped kinds, so the test's rows leave with it.
	t.Cleanup(func() {
		ctx := context.Background()
		like := "%mvt" + s + "%"
		for _, stmt := range []string{
			`DELETE FROM "MemoryNodes" WHERE id LIKE $1 OR id IN ($2, $3)`,
			`DELETE FROM account_row_moves WHERE row_id LIKE $1 OR to_account IN ($2, $3) OR from_account IN ($2, $3)`,
			`DELETE FROM account_follow_tasks WHERE parent_id LIKE $1 OR to_account IN ($2, $3) OR from_account IN ($2, $3)`,
			`DELETE FROM account_assignment_conflict WHERE row_id LIKE $1 OR $2 = ANY(candidates) OR $3 = ANY(candidates)`,
		} {
			args := []any{like, canonicalPrefix + f.a, canonicalPrefix + f.b}
			if !strings.HasPrefix(stmt, `DELETE FROM "MemoryNodes"`) {
				args = []any{like, f.a, f.b}
			}
			_, _ = db.DB.ExecContext(ctx, stmt, args...)
		}
	})
	return f
}

// raw writes one version of a row; minutes orders versions of one id.
func (f mvFixture) raw(t *testing.T, db *bun.DB, concept, id string, minutes int, payload map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	_, err = db.DB.ExecContext(context.Background(),
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept) VALUES ($1, $2, 'move-test', '{}', $3, $4)`,
		id, f.clock.Add(time.Duration(minutes)*time.Minute), string(encoded), concept)
	require.NoError(t, err)
}

func (f mvFixture) voyage(t *testing.T, db *bun.DB, name, account, title string) string {
	t.Helper()
	id := harborVoyage + ":mvt" + f.s + "-" + name
	p := map[string]any{"ownerUserId": f.owner, "title": title, "status": "open"}
	if account != "" {
		p["accountId"] = account
	}
	f.raw(t, db, harborVoyage, id, 1, p)
	return id
}

func (f mvFixture) leg(t *testing.T, db *bun.DB, name, voyage, account string) string {
	t.Helper()
	id := harborLeg + ":mvt" + f.s + "-" + name
	f.raw(t, db, harborLeg, id, 2, map[string]any{"ownerUserId": f.owner, "voyageId": voyage, "accountId": account, "name": name, "status": "done"})
	return id
}

// mvPerson is the mover's own signed-in session, a developer.
func mvPerson(id string) context.Context {
	ctx := auth.ContextWithClaims(context.Background(), map[string]any{"sub": id, "role": "developer"})
	return auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: id, Role: auth.RoleDeveloper, PrimaryEmail: "mover@example.test"})
}

// mvRole is a signed-in person of the given role.
func mvRole(id, role string) context.Context {
	ctx := auth.ContextWithClaims(context.Background(), map[string]any{"sub": id, "role": role})
	return auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: id, Role: auth.Role(role)})
}

// mvPAT is the mover's personal access token.
func mvPAT(id string) context.Context {
	ctx := auth.ContextWithClaims(context.Background(), map[string]any{"sub": id, "role": "developer", "pat_id": "pat-1"})
	return auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: id, Role: auth.RoleDeveloper})
}

// mvCall runs one builtin as a client does and answers its rows' payloads.
func mvCall(ctx context.Context, eng *memql.MemQLEngine, name string, args map[string]any) ([]map[string]any, error) {
	call, err := parser.RenderCall(name, args)
	if err != nil {
		return nil, err
	}
	res, err := eng.Execute(ctx, "builtin "+call)
	if err != nil {
		return nil, err
	}
	// A builtin's answer is its rows keyed by id. PreserveOrder stamps each
	// row's createdAt, newest first in the order the handler answered.
	byID, ok := res.OutputPayload().(map[string]memorynodes.MemoryNode)
	if !ok {
		return nil, fmt.Errorf("%s answered %T, not rows", name, res.OutputPayload())
	}
	nodes := make([]memorynodes.MemoryNode, 0, len(byID))
	for _, n := range byID {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].CreatedAt.After(nodes[j].CreatedAt) })
	out := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		var p map[string]any
		if err := json.Unmarshal(n.Payload, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func mvMust(t *testing.T, ctx context.Context, eng *memql.MemQLEngine, name string, args map[string]any) []map[string]any {
	t.Helper()
	rows, err := mvCall(ctx, eng, name, args)
	require.NoError(t, err, name)
	return rows
}

func mvOfKind(rows []map[string]any, kind string) []map[string]any {
	var out []map[string]any
	for _, r := range rows {
		if r["kind"] == kind {
			out = append(out, r)
		}
	}
	return out
}

func mvCursor(t *testing.T, rows []map[string]any) string {
	t.Helper()
	pages := mvOfKind(rows, "page")
	require.Len(t, pages, 1)
	s, _ := pages[0]["nextCursor"].(string)
	return s
}

func mvIDs(rows []map[string]any) []string {
	out := []string{}
	for _, r := range mvOfKind(rows, "row") {
		out = append(out, r["id"].(string))
	}
	return out
}

func mvNewestAccount(t *testing.T, db *bun.DB, id string) string {
	t.Helper()
	var account sql.NullString
	require.NoError(t, db.DB.QueryRowContext(context.Background(),
		`SELECT payload->>'accountId' FROM "MemoryNodes" WHERE id = $1 ORDER BY "createdAt" DESC LIMIT 1`, id).Scan(&account))
	return account.String
}

func mvLedger(t *testing.T, db *bun.DB, rowIDs ...string) []string {
	t.Helper()
	rows, err := db.DB.QueryContext(context.Background(),
		`SELECT row_id || ' ' || from_account || '>' || to_account || ' ' || moved_by || ' ' || note
		   FROM account_row_moves WHERE row_id = ANY($1::text[]) ORDER BY row_id`, pq.Array(rowIDs))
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

// auditEvents are the payloads of the audit events of an action naming the
// target (or, for an empty target, whose detail names the row).
func mvAudits(t *testing.T, db *bun.DB, action, target, rowID string) []map[string]any {
	t.Helper()
	q := `SELECT payload FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = $1 AND COALESCE(payload->>'targetId', '') = $2`
	args := []any{action, target}
	if rowID != "" {
		q += ` AND payload->'detail'->>'rowId' = $3`
		args = append(args, rowID)
	}
	rows, err := db.DB.QueryContext(context.Background(), q, args...)
	require.NoError(t, err)
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		require.NoError(t, rows.Scan(&raw))
		var p map[string]any
		require.NoError(t, json.Unmarshal(raw, &p))
		out = append(out, p)
	}
	return out
}

var mvBuiltins = map[string]map[string]any{
	"accountRows":             {"accountId": "self", "concept": harborVoyage},
	"accountUnplaced":         {},
	"accountRowsMove":         {"rows": []any{map[string]any{"concept": harborVoyage, "id": harborVoyage + ":none"}}, "toAccountId": "self", "preview": true},
	"accountConflictLeaveOut": {"concept": harborVoyage, "rowId": "none", "conflict": "several_accounts"},
	"accountMoves":            {},
}

func TestMoveCallsRequireTheMovePart(t *testing.T) {
	eng, _ := moveEngine(t)
	for name, args := range mvBuiltins {
		for _, role := range []string{"admin", "user", "viewer"} {
			_, err := mvCall(mvRole("v1:identity:user:caller", role), eng, name, args)
			require.Error(t, err, "%s answered a %s", name, role)
			require.Contains(t, err.Error(), memql.CodeCapabilityNotHeld, "%s refused a %s for another reason", name, role)
			require.Contains(t, err.Error(), "app:accounts/move")
		}
	}
	// The reads answer an owner and a developer.
	for _, role := range []string{"owner", "developer"} {
		mvMust(t, mvRole("v1:identity:user:caller", role), eng, "accountUnplaced", nil)
		mvMust(t, mvRole("v1:identity:user:caller", role), eng, "accountMoves", nil)
	}
}

func TestMoveActsRefuseAPersonalAccessToken(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	g := f.voyage(t, db, "g", f.a, "token")
	rows := []any{map[string]any{"concept": harborVoyage, "id": g}}

	_, err := mvCall(mvPAT(f.owner), eng, "accountRowsMove", map[string]any{"rows": rows, "toAccountId": f.b})
	require.Error(t, err)
	require.Contains(t, err.Error(), auth.PersonSessionRequired)
	_, err = mvCall(mvPAT(f.owner), eng, "accountConflictLeaveOut", map[string]any{"concept": harborVoyage, "rowId": g, "conflict": "several_accounts"})
	require.Error(t, err)
	require.Contains(t, err.Error(), auth.PersonSessionRequired)
	require.Equal(t, f.a, mvNewestAccount(t, db, g))
	require.Empty(t, mvLedger(t, db, g))

	// A preview changes nothing and is not a person's decision.
	answer := mvMust(t, mvPAT(f.owner), eng, "accountRowsMove", map[string]any{"rows": rows, "toAccountId": f.b, "preview": true})
	require.Len(t, mvOfKind(answer, "wouldMove"), 1)
}

func TestAccountRowsPageAndSearch(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	g1 := f.voyage(t, db, "1", f.a, "Alpha one")
	g2 := f.voyage(t, db, "2", f.a, "beta two")
	g3 := f.voyage(t, db, "3", f.a, "alpha three")
	f.voyage(t, db, "other", f.b, "alpha elsewhere")
	ctx := mvPerson(f.owner)

	page := mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "limit": 2})
	require.Equal(t, []string{g1, g2}, mvIDs(page))
	require.Equal(t, g2, mvCursor(t, page))
	first := mvOfKind(page, "row")[0]
	require.Equal(t, "Alpha one", first["primary"])
	require.Equal(t, "open", first["status"])
	require.Equal(t, f.owner, first["ownerUserId"])
	require.Equal(t, false, first["followsParent"])
	require.NotEmpty(t, first["createdAt"])
	require.NotEmpty(t, first["updatedAt"])
	_, hasPayload := first["payload"]
	require.False(t, hasPayload)
	page = mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "limit": 2, "after": g2})
	require.Equal(t, []string{g3}, mvIDs(page))
	require.Equal(t, "", mvCursor(t, page))

	// Search filters the page it read, and the cursor moves past what it
	// dropped, so paging still ends.
	page = mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "limit": 2, "search": "ALPHA"})
	require.Equal(t, []string{g1}, mvIDs(page))
	require.Equal(t, g2, mvCursor(t, page))
	page = mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "limit": 2, "search": "ALPHA", "after": g2})
	require.Equal(t, []string{g3}, mvIDs(page))
	require.Equal(t, "", mvCursor(t, page))

	// An empty account reads the rows in no account.
	loose := f.voyage(t, db, "loose", "", "no account")
	page = mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": "", "concept": harborVoyage, "limit": 1, "after": harborVoyage + ":mvt" + f.s + "-"})
	require.Equal(t, []string{loose}, mvIDs(page))

	// An account that does not exist reads as one the mover may not open.
	_, err := mvCall(ctx, eng, "accountRows", map[string]any{"accountId": "nobody-" + f.s, "concept": harborVoyage})
	require.EqualError(t, err, errAccountAccess.Error())
	_, err = mvCall(ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": "v1:nothing:undeclared"})
	require.ErrorContains(t, err, "is not a kind whose rows belong to accounts")
}

func TestAccountRowsMarkTheRowsThatFollowTheirParent(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	gA := f.voyage(t, db, "ga", f.a, "in a")
	gB := f.voyage(t, db, "gb", f.b, "in b")
	follows := f.leg(t, db, "r1", gA, f.a)
	// A leg attached to a voyage of another account stays where it is, and
	// moves by itself.
	apart := f.leg(t, db, "r2", gB, f.a)

	page := mvMust(t, mvPerson(f.owner), eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborLeg})
	byID := map[string]map[string]any{}
	for _, r := range mvOfKind(page, "row") {
		byID[r["id"].(string)] = r
	}
	require.Equal(t, true, byID[follows]["followsParent"])
	require.Equal(t, harborVoyage, byID[follows]["parentConcept"])
	require.Equal(t, "r1", byID[follows]["primary"])
	require.Equal(t, false, byID[apart]["followsParent"])
	_, has := byID[apart]["parentConcept"]
	require.False(t, has)

	// The act refuses exactly what the list marks.
	answer := mvMust(t, mvPerson(f.owner), eng, "accountRowsMove", map[string]any{
		"rows":        []any{map[string]any{"concept": harborLeg, "id": follows}, map[string]any{"concept": harborLeg, "id": apart}},
		"toAccountId": f.b, "preview": true,
	})
	refused := mvOfKind(answer, "refused")
	require.Len(t, refused, 1)
	require.Equal(t, follows, refused[0]["id"])
	require.Equal(t, "follows_parent", refused[0]["reason"])
}

func TestAccountRowsNeverShowASecretField(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	id := mvSecretKind.Name + ":mvt" + f.s
	f.raw(t, db, mvSecretKind.Name, id, 1, map[string]any{"title": "Visible", "token": "sk-hidden-value", "state": "on", "ownerUserId": "sk-hidden-owner", "accountId": f.a})

	page := mvMust(t, mvPerson(f.owner), eng, "accountRows", map[string]any{"accountId": f.a, "concept": mvSecretKind.Name})
	rows := mvOfKind(page, "row")
	require.Len(t, rows, 1)
	require.Equal(t, "Visible", rows[0]["primary"])
	require.Equal(t, "", rows[0]["secondary"])
	require.Equal(t, "on", rows[0]["status"])
	encoded, err := json.Marshal(page)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "sk-hidden-value")

	// The search does not reach the secret either.
	page = mvMust(t, mvPerson(f.owner), eng, "accountRows", map[string]any{"accountId": f.a, "concept": mvSecretKind.Name, "search": "sk-hidden"})
	require.Empty(t, mvOfKind(page, "row"))
}

func TestMovePreviewWritesNothingAndAMoveIsRecorded(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	g := f.voyage(t, db, "g", f.a, "moving")
	r := f.leg(t, db, "r", g, f.a)
	ctx := mvPerson(f.owner)
	rows := []any{map[string]any{"concept": harborVoyage, "id": g}}

	answer := mvMust(t, ctx, eng, "accountRowsMove", map[string]any{"rows": rows, "toAccountId": f.b, "preview": true, "note": "preview"})
	require.Equal(t, []map[string]any{{"kind": "wouldMove", "concept": harborVoyage, "rows": float64(1)}}, mvOfKind(answer, "wouldMove"))
	// A follows line names the kind and no count: followers are found by a
	// background pass, not counted while the person waits.
	// The engine names every kind that may follow a voyage, rows or not.
	follows := mvOfKind(answer, "follows")
	require.Contains(t, follows, map[string]any{"kind": "follows", "concept": harborLeg})
	for _, l := range follows {
		_, hasRows := l["rows"]
		require.False(t, hasRows, "a follows line carries no count: %v", l)
	}
	require.Equal(t, []map[string]any{{"kind": "summary", "moved": float64(1), "followerKinds": float64(len(follows)), "refused": float64(0)}}, mvOfKind(answer, "summary"))
	require.Empty(t, mvOfKind(answer, "moved"))
	require.Equal(t, f.a, mvNewestAccount(t, db, g))
	require.Empty(t, mvLedger(t, db, g))
	require.Empty(t, mvAudits(t, db, auditRowsMoved, f.b, ""))

	answer = mvMust(t, ctx, eng, "accountRowsMove", map[string]any{"rows": rows, "toAccountId": canonicalPrefix + f.b, "note": "client asked"})
	require.Equal(t, []map[string]any{{"kind": "moved", "concept": harborVoyage, "rows": float64(1)}}, mvOfKind(answer, "moved"))
	require.Equal(t, f.b, mvNewestAccount(t, db, g))
	require.Equal(t, f.a, mvNewestAccount(t, db, r), "a follower is carried by its follow task, not by the act")
	require.Equal(t, []string{g + " " + f.a + ">" + f.b + " " + f.owner + " client asked"}, mvLedger(t, db, g))

	events := mvAudits(t, db, auditRowsMoved, f.b, "")
	require.Len(t, events, 1)
	e := events[0]
	require.Equal(t, "data", e["category"])
	require.Equal(t, "account", e["targetType"])
	require.Equal(t, f.owner, e["actorUserId"])
	require.Equal(t, "success", e["outcome"])
	detail := e["detail"].(map[string]any)
	require.Equal(t, map[string]any{harborVoyage: float64(1)}, detail["roots"])
	require.Contains(t, detail["followerKinds"], harborLeg)
	require.Equal(t, "client asked", detail["note"])

	// The ledger reads back, for either account and for all.
	for _, account := range []string{f.a, f.b, ""} {
		page := mvMust(t, ctx, eng, "accountMoves", map[string]any{"accountId": account, "limit": 200})
		var mine []map[string]any
		for _, m := range mvOfKind(page, "move") {
			if m["rowId"] == g {
				mine = append(mine, m)
			}
		}
		require.Len(t, mine, 1, "account %q", account)
		require.Equal(t, f.a, mine[0]["fromAccount"])
		require.Equal(t, f.b, mine[0]["toAccount"])
		require.Equal(t, f.owner, mine[0]["movedBy"])
		_, hasFollowers := mine[0]["followers"]
		require.False(t, hasFollowers, "a ledger line is one root; what followed it is not counted there")
		require.Equal(t, "client asked", mine[0]["note"])
		require.NotEmpty(t, mine[0]["movedAt"])
	}
}

func TestAccountMovesPagesNewestFirst(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	ctx := mvPerson(f.owner)
	var voyages []string
	for i := range 3 {
		g := f.voyage(t, db, fmt.Sprintf("g%d", i), f.a, "x")
		voyages = append(voyages, g)
		mvMust(t, ctx, eng, "accountRowsMove", map[string]any{"rows": []any{map[string]any{"concept": harborVoyage, "id": g}}, "toAccountId": f.b})
	}
	page := mvMust(t, ctx, eng, "accountMoves", map[string]any{"accountId": f.b, "limit": 2})
	moves := mvOfKind(page, "move")
	require.Len(t, moves, 2)
	require.Equal(t, voyages[2], moves[0]["rowId"])
	require.Equal(t, voyages[1], moves[1]["rowId"])
	next := mvCursor(t, page)
	require.NotEmpty(t, next)
	page = mvMust(t, ctx, eng, "accountMoves", map[string]any{"accountId": f.b, "limit": 2, "after": next})
	moves = mvOfKind(page, "move")
	require.Len(t, moves, 1)
	require.Equal(t, voyages[0], moves[0]["rowId"])
	require.Equal(t, "", mvCursor(t, page))
}

func TestMoveRefusesInWords(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	ctx := mvPerson(f.owner)
	many := make([]any, 501)
	for i := range many {
		many[i] = map[string]any{"concept": harborVoyage, "id": fmt.Sprintf(harborVoyage+":many-%d", i)}
	}
	_, err := mvCall(ctx, eng, "accountRowsMove", map[string]any{"rows": many, "toAccountId": f.b, "preview": true})
	require.ErrorContains(t, err, "One move takes at most 500 rows, and 501 were chosen.")

	_, err = mvCall(ctx, eng, "accountRowsMove", map[string]any{"rows": []any{harborVoyage + ":loose"}, "toAccountId": f.b, "preview": true})
	require.ErrorContains(t, err, "Row 1 is not a row: each row is {concept, id}.")

	// A destination that does not exist reads as one the mover may not open.
	g := f.voyage(t, db, "g", f.a, "x")
	_, err = mvCall(ctx, eng, "accountRowsMove", map[string]any{"rows": []any{map[string]any{"concept": harborVoyage, "id": g}}, "toAccountId": "nobody-" + f.s})
	require.EqualError(t, err, errAccountAccess.Error())
	require.Equal(t, f.a, mvNewestAccount(t, db, g))
	require.Empty(t, mvLedger(t, db, g))
}

func TestLeavingAConflictOutResolvesIt(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	ctx := mvPerson(f.owner)
	g := f.voyage(t, db, "conflicted", "", "two accounts")
	_, err := db.DB.ExecContext(context.Background(), `INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, candidates)
		VALUES ($1, $2, 'several_accounts', 'named by two accounts', $3::text[])`, harborVoyage, g, "{"+f.a+","+f.b+"}")
	require.NoError(t, err)

	listed := func() []map[string]any {
		var out []map[string]any
		for _, c := range mvOfKind(mvMust(t, ctx, eng, "accountUnplaced", nil), "conflict") {
			if c["rowId"] == g {
				out = append(out, c)
			}
		}
		return out
	}
	open := listed()
	require.Len(t, open, 1)
	require.Equal(t, []any{f.a, f.b}, open[0]["candidates"])
	require.Equal(t, "several_accounts", open[0]["conflict"])
	require.Equal(t, "named by two accounts", open[0]["detail"])
	n, err := memql.ConflictsNaming(context.Background(), db.DB, f.a)
	require.NoError(t, err)
	require.Equal(t, int64(1), n)

	answer := mvMust(t, ctx, eng, "accountConflictLeaveOut", map[string]any{"concept": harborVoyage, "rowId": g, "conflict": "several_accounts"})
	rows := mvOfKind(answer, "conflict")
	require.Len(t, rows, 1)
	require.NotEmpty(t, rows[0]["leftOutAt"])
	require.Empty(t, listed())
	n, err = memql.ConflictsNaming(context.Background(), db.DB, f.a)
	require.NoError(t, err)
	require.Equal(t, int64(0), n)
	var by string
	require.NoError(t, db.DB.QueryRowContext(context.Background(), `SELECT left_out_by FROM account_assignment_conflict WHERE row_id = $1`, g).Scan(&by))
	require.Equal(t, f.owner, by)
	events := mvAudits(t, db, auditConflictLeftOut, "", g)
	require.Len(t, events, 1)
	require.Equal(t, "data", events[0]["category"])
	require.Equal(t, "account", events[0]["targetType"])

	_, err = mvCall(ctx, eng, "accountConflictLeaveOut", map[string]any{"concept": harborVoyage, "rowId": g, "conflict": "several_accounts"})
	require.ErrorContains(t, err, "This row was already left out of every account")
	require.Len(t, mvAudits(t, db, auditConflictLeftOut, "", g), 1)
}

func TestPlacingAConflictedRowResolvesItsConflict(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	ctx := mvPerson(f.owner)
	g := f.voyage(t, db, "placed", "", "two accounts")
	_, err := db.DB.ExecContext(context.Background(), `INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, candidates)
		VALUES ($1, $2, 'several_accounts', '', $3::text[])`, harborVoyage, g, "{"+f.a+"}")
	require.NoError(t, err)
	listed := func() bool {
		for _, c := range mvOfKind(mvMust(t, ctx, eng, "accountUnplaced", nil), "conflict") {
			if c["rowId"] == g {
				return true
			}
		}
		return false
	}
	rows := []any{map[string]any{"concept": harborVoyage, "id": g}}

	// A preview closes nothing.
	answer := mvMust(t, ctx, eng, "accountRowsMove", map[string]any{"rows": rows, "toAccountId": f.a, "preview": true})
	require.Len(t, mvOfKind(answer, "wouldMove"), 1)
	require.True(t, listed())

	answer = mvMust(t, ctx, eng, "accountRowsMove", map[string]any{"rows": rows, "toAccountId": f.a})
	require.Len(t, mvOfKind(answer, "moved"), 1)
	require.Equal(t, f.a, mvNewestAccount(t, db, g))
	require.False(t, listed(), "a placed row no longer awaits a decision")
	_, err = mvCall(ctx, eng, "accountConflictLeaveOut", map[string]any{"concept": harborVoyage, "rowId": g, "conflict": "several_accounts"})
	require.ErrorContains(t, err, "no longer awaiting a decision")
}

func TestAMoveThatMovesNothingWritesNoAuditEvent(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	g := f.voyage(t, db, "g", f.b, "already there")
	answer := mvMust(t, mvPerson(f.owner), eng, "accountRowsMove", map[string]any{
		"rows": []any{map[string]any{"concept": harborVoyage, "id": g}}, "toAccountId": f.b})
	require.Empty(t, mvOfKind(answer, "moved"))
	refused := mvOfKind(answer, "refused")
	require.Len(t, refused, 1)
	require.Equal(t, "same_account", refused[0]["reason"])
	require.Empty(t, mvAudits(t, db, auditRowsMoved, f.b, ""))
	require.Empty(t, mvLedger(t, db, g))
}

func TestAccountUnplacedCountsFromTheJobsCounters(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	_, err := db.DB.ExecContext(context.Background(), `INSERT INTO account_assignment_progress (concept, shared, conflicts, waiting) VALUES ($1, 2, 1, 4)
		ON CONFLICT (concept) DO UPDATE SET shared = 2, conflicts = 1, waiting = 4`, harborVoyage)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.DB.ExecContext(context.Background(), `DELETE FROM account_assignment_progress WHERE concept = $1`, harborVoyage)
	})
	var line map[string]any
	for _, u := range mvOfKind(mvMust(t, mvPerson(f.owner), eng, "accountUnplaced", nil), "unplaced") {
		if u["concept"] == harborVoyage {
			line = u
		}
	}
	require.Equal(t, map[string]any{"kind": "unplaced", "concept": harborVoyage, "namespace": "harbor", "name": "voyage", "rows": float64(6)}, line,
		"shared and waiting; an open conflict is listed on its own and not counted twice")
}
