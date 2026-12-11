package accounts

// accounts_db_test.go -- both builtins' handlers against a real Postgres.
//
// Every table the handlers read is a TEMP copy of the real one on a single
// connection, so the fixture is exactly what each test writes and nothing in
// the shared test database is touched.

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/parser"
)

// The fixture's concepts. Four declare an account form, one is cluster-wide
// with an unrelated field called accountId (a mirrored outside system's own
// account number), and one declares nothing.
var fixtureConcepts = []*memorynodes.Concept{
	{Name: "v1:testa:note", BelongsTo: &parser.BelongsToDecl{Scope: parser.BelongsToAccount}},
	{Name: "v1:testb:task", BelongsTo: &parser.BelongsToDecl{Scope: parser.BelongsToAccount, Via: "noteId"}},
	{Name: sheetConcept, BelongsTo: &parser.BelongsToDecl{Scope: parser.BelongsToAccount}},
	{Name: entryConcept, BelongsTo: &parser.BelongsToDecl{Scope: parser.BelongsToAccount}},
	{Name: "v1:testc:mirrorChannel", BelongsTo: &parser.BelongsToDecl{Scope: parser.BelongsToCluster}},
	{Name: "v1:testc:undeclared"},
}

const (
	sheetConcept = "v1:testd:sheet"
	entryConcept = "v1:teste:entry"
)

func fixtureLister() []*memorynodes.Concept { return fixtureConcepts }

// openInventory is the inventory over the temp tables, with every account open
// to whoever asks. These tests measure what the inventory and the status count.
// They have no person, and their tables are temp copies on one connection that
// the engine cannot see, so whose account a caller may open
// (memql.MemQLEngine.AccountBulkAccess) is measured against the real rule in
// boundary_db_test.go, and here a stand-in admits every account. For the same
// reason a conflict names every account here, as it does to anybody the client
// boundary does not judge, which a test with no person is
// (conflict_view_db_test.go measures the rule).
func openInventory(db *bun.DB) *Integration {
	i := New(func() *bun.DB { return db }, fixtureLister, nil)
	i.accountAccess = func(context.Context, string) bool { return true }
	i.conflictAccounts = func(context.Context) (map[string]bool, bool) { return nil, false }
	return i
}

func openTempDB(t *testing.T) *bun.DB {
	t.Helper()
	ctx := context.Background()
	reachable, err := dbtest.EnsureSchema(ctx)
	require.NoError(t, err)
	if !reachable {
		dbtest.Unreachable(t, "accounts inventory", dbtest.DSN(), sql.ErrConnDone)
	}
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	// One connection, so every statement sees the temp tables below, which
	// shadow the public ones on this session's search path.
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	for _, table := range []string{`"MemoryNodes"`, "account_assignment_progress", "account_assignment_conflict"} {
		_, err := db.ExecContext(ctx, `CREATE TEMP TABLE `+table+` (LIKE public.`+table+` INCLUDING ALL)`)
		require.NoError(t, err, table)
	}
	return db
}

var fixtureClock = time.Date(2026, 11, 12, 9, 0, 0, 0, time.UTC)

// version writes one version of a row; minutes orders the versions of one id.
func version(t *testing.T, db *bun.DB, concept, id string, minutes int, payload map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	_, err = db.DB.ExecContext(context.Background(),
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept) VALUES ($1, $2, 'test', '{}', $3, $4)`,
		id, fixtureClock.Add(time.Duration(minutes)*time.Minute), string(encoded), concept)
	require.NoError(t, err)
}

const (
	webshopCanonical = "v1:accounts:account:webshop"
	ledgerCanonical  = "v1:accounts:account:generalLedger"
)

// seedTwoAccounts writes the fixture both builtins read. The expected counts
// are worked out beside each row.
func seedTwoAccounts(t *testing.T, db *bun.DB) {
	t.Helper()
	version(t, db, accountConcept, webshopCanonical, 0, map[string]any{"name": "Webshop"})
	version(t, db, accountConcept, ledgerCanonical, 0, map[string]any{"name": "General Ledger"})

	// webshop notes: 3 rows, 5 versions. n3's versions spell the id both ways
	// and still count as one row.
	version(t, db, "v1:testa:note", "v1:testa:note:n1", 1, map[string]any{"accountId": "webshop"})
	version(t, db, "v1:testa:note", "v1:testa:note:n1", 2, map[string]any{"accountId": "webshop"})
	version(t, db, "v1:testa:note", "v1:testa:note:n2", 1, map[string]any{"accountId": webshopCanonical})
	version(t, db, "v1:testa:note", "v1:testa:note:n3", 1, map[string]any{"accountId": "webshop"})
	version(t, db, "v1:testa:note", "v1:testa:note:n3", 2, map[string]any{"accountId": webshopCanonical})
	// No account: empty and absent are both "none".
	version(t, db, "v1:testa:note", "v1:testa:note:n8", 1, map[string]any{"accountId": ""})
	version(t, db, "v1:testa:note", "v1:testa:note:n9", 1, map[string]any{"title": "unassigned"})
	// webshop task: 1 row, 1 version.
	version(t, db, "v1:testb:task", "v1:testb:task:t1", 1, map[string]any{"accountId": "webshop"})

	// webshop sheets: s1, s2, s3 (3 rows, 4 versions); s4 named webshop once
	// and its newest version names generalLedger, so it is generalLedger's.
	version(t, db, sheetConcept, sheetConcept+":s1", 1, map[string]any{"accountId": "webshop"})
	version(t, db, sheetConcept, sheetConcept+":s2", 1, map[string]any{"accountId": webshopCanonical})
	version(t, db, sheetConcept, sheetConcept+":s2", 2, map[string]any{"accountId": webshopCanonical})
	version(t, db, sheetConcept, sheetConcept+":s3", 1, map[string]any{"accountId": "webshop", "archived": true})
	version(t, db, sheetConcept, sheetConcept+":s4", 1, map[string]any{"accountId": "webshop"})
	version(t, db, sheetConcept, sheetConcept+":s4", 2, map[string]any{"accountId": "generalLedger"})

	// Fields called accountId on concepts that do not declare an account
	// form: never the account's.
	version(t, db, "v1:testc:mirrorChannel", "v1:testc:mirrorChannel:c1", 1, map[string]any{"accountId": "webshop"})
	version(t, db, "v1:testc:undeclared", "v1:testc:undeclared:u1", 1, map[string]any{"accountId": "webshop"})

	// generalLedger: 1 note; sheets s4 (above, both versions) and s5 -- 2
	// rows, 3 versions.
	version(t, db, "v1:testa:note", "v1:testa:note:g1", 1, map[string]any{"accountId": ledgerCanonical})
	version(t, db, sheetConcept, sheetConcept+":s5", 1, map[string]any{"accountId": "generalLedger"})
}

func payloads(t *testing.T, nodes []memorynodes.MemoryNode) []map[string]any {
	t.Helper()
	out := make([]map[string]any, 0, len(nodes))
	seen := map[string]bool{}
	for _, n := range nodes {
		require.Equal(t, resultConcept, n.Concept)
		require.False(t, seen[n.ID], "duplicate answer id %s: the engine folds rows by id", n.ID)
		seen[n.ID] = true
		var p map[string]any
		require.NoError(t, json.Unmarshal(n.Payload, &p))
		out = append(out, p)
	}
	return out
}

func conceptLine(concept, namespace, name string, rows, versions float64) map[string]any {
	return map[string]any{"kind": "concept", "concept": concept, "namespace": namespace, "name": name, "rows": rows, "versions": versions}
}

func TestAccountInventoryCountsOnlyTheAccountsDeclaredConcepts(t *testing.T) {
	db := openTempDB(t)
	seedTwoAccounts(t, db)
	i := openInventory(db)
	ctx := context.Background()

	// One line per kind, and nothing else: the engine names no app, so no
	// kind's rows are summed into bytes here.
	webshop := []map[string]any{
		conceptLine("v1:testa:note", "testa", "note", 3, 5),
		conceptLine("v1:testb:task", "testb", "task", 1, 1),
		conceptLine(sheetConcept, "testd", "sheet", 3, 4),
	}
	for _, spelling := range []string{"webshop", webshopCanonical, "  webshop  "} {
		nodes, err := i.handleInventory(ctx, map[string]any{"accountId": spelling}, 0)
		require.NoError(t, err, spelling)
		require.Equal(t, webshop, payloads(t, nodes), "inventory of %q", spelling)
	}

	nodes, err := i.handleInventory(ctx, map[string]any{"accountId": "generalLedger"}, 0)
	require.NoError(t, err)
	require.Equal(t, []map[string]any{
		conceptLine("v1:testa:note", "testa", "note", 1, 1),
		conceptLine(sheetConcept, "testd", "sheet", 2, 3),
	}, payloads(t, nodes), "generalLedger's inventory must hold none of webshop's rows")

	// Never cached: a row written after the first read is in the next one.
	version(t, db, "v1:testb:task", "v1:testb:task:t2", 1, map[string]any{"accountId": "generalLedger"})
	nodes, err = i.handleInventory(ctx, map[string]any{"accountId": "generalLedger"}, 0)
	require.NoError(t, err)
	require.Contains(t, payloads(t, nodes), conceptLine("v1:testb:task", "testb", "task", 1, 1))

	// The primary account is an account before its row is written.
	nodes, err = i.handleInventory(ctx, map[string]any{"accountId": "self"}, 0)
	require.NoError(t, err)
	require.Empty(t, payloads(t, nodes))
}

func TestAccountInventoryCountsARowUnderTheAccountItsNewestVersionNames(t *testing.T) {
	db := openTempDB(t)
	seedTwoAccounts(t, db)
	i := openInventory(db)
	ctx := context.Background()

	// t5 moved from webshop to generalLedger: generalLedger's, with both
	// versions.
	version(t, db, "v1:testb:task", "v1:testb:task:t5", 1, map[string]any{"accountId": "webshop"})
	version(t, db, "v1:testb:task", "v1:testb:task:t5", 2, map[string]any{"accountId": ledgerCanonical})
	// e1's first version names no account; its newest names generalLedger.
	version(t, db, entryConcept, entryConcept+":e1", 1, map[string]any{"state": "running"})
	version(t, db, entryConcept, entryConcept+":e1", 2, map[string]any{"state": "running", "accountId": "generalLedger"})
	// n10's newest version names no account after one that named webshop: it
	// is in no account, so it is counted nowhere.
	version(t, db, "v1:testa:note", "v1:testa:note:n10", 1, map[string]any{"accountId": "webshop"})
	version(t, db, "v1:testa:note", "v1:testa:note:n10", 2, map[string]any{"title": "cleared"})

	nodes, err := i.handleInventory(ctx, map[string]any{"accountId": "webshop"}, 0)
	require.NoError(t, err)
	got := payloads(t, nodes)
	require.Contains(t, got, conceptLine("v1:testb:task", "testb", "task", 1, 1), "only t1 is webshop's")
	require.Contains(t, got, conceptLine("v1:testa:note", "testa", "note", 3, 5), "n1-n3, not n10")
	for _, p := range got {
		require.NotEqual(t, entryConcept, p["concept"], "the entry is generalLedger's: %v", p)
	}

	nodes, err = i.handleInventory(ctx, map[string]any{"accountId": "generalLedger"}, 0)
	require.NoError(t, err)
	require.Equal(t, []map[string]any{
		conceptLine("v1:testa:note", "testa", "note", 1, 1),
		conceptLine("v1:testb:task", "testb", "task", 1, 2),
		conceptLine(sheetConcept, "testd", "sheet", 2, 3),
		// Both of e1's versions, the one that named no account included.
		conceptLine(entryConcept, "teste", "entry", 1, 2),
	}, payloads(t, nodes))
}

func TestAccountInventoryRefusesAnEmptyOrUnknownAccount(t *testing.T) {
	db := openTempDB(t)
	seedTwoAccounts(t, db)
	i := openInventory(db)
	for raw, want := range map[string]string{
		"":                     "accountId is empty",
		"   ":                  "accountId is empty",
		"unknown":              `there is no account "unknown"`,
		"v1:accounts:account:": "not an account id",
		sheetConcept + ":s1":   "not an account id",
	} {
		_, err := i.handleInventory(context.Background(), map[string]any{"accountId": raw}, 0)
		require.Error(t, err, "%q", raw)
		require.True(t, strings.Contains(err.Error(), want), "%q refused with %q, want %q", raw, err, want)
	}
	_, err := i.handleInventory(context.Background(), map[string]any{}, 0)
	require.ErrorContains(t, err, "accountId is empty")
}

func TestAccountAssignmentStatusOnEmptyTablesAnswersNoRow(t *testing.T) {
	db := openTempDB(t)
	// No progress, no account and no conflict: the status answers, with no
	// row at all. There is no switch to report: every node records accounts.
	nodes, err := openInventory(db).handleAssignmentStatus(context.Background(), nil, 0)
	require.NoError(t, err)
	require.Empty(t, payloads(t, nodes))
}

func TestAccountAssignmentStatusReportsProgressTotalsAndOpenConflicts(t *testing.T) {
	db := openTempDB(t)
	seedTwoAccounts(t, db)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := db.DB.ExecContext(ctx, q, args...)
		require.NoError(t, err)
	}
	started := fixtureClock.Add(time.Hour)
	finished := started.Add(time.Minute)
	exec(`INSERT INTO account_assignment_progress (concept, assigned, kept, shared, conflicts, pass_started_at, pass_finished_at, verified_through)
	      VALUES ('v1:testb:task', 5, 1, 0, 2, $1, $2, $2)`, started, finished)
	exec(`INSERT INTO account_assignment_progress (concept, assigned, pass_started_at) VALUES ('v1:testa:note', 3, $1)`, started)
	exec(`INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, found_at) VALUES ('v1:testb:task', 'v1:testb:task:t9', 'parent_disagrees', 'parent names generalLedger', $1)`, started)
	exec(`INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, found_at) VALUES ('v1:testa:note', 'v1:testa:note:n7', 'several_accounts', 'webshop and generalLedger', $1)`, finished)
	exec(`INSERT INTO account_assignment_conflict (concept, row_id, kind, found_at, resolved_at) VALUES ('v1:testa:note', 'v1:testa:note:n6', 'several_accounts', $1, $1)`, finished)

	nodes, err := openInventory(db).handleAssignmentStatus(ctx, nil, 0)
	require.NoError(t, err)
	at := func(ts time.Time) string { return ts.UTC().Format(time.RFC3339Nano) }
	require.Equal(t, []map[string]any{
		// An unfinished pass carries no finish and no verified point.
		{"kind": "progress", "concept": "v1:testa:note", "assigned": float64(3), "kept": float64(0), "shared": float64(0), "conflicts": float64(0),
			"passStartedAt": at(started)},
		{"kind": "progress", "concept": "v1:testb:task", "assigned": float64(5), "kept": float64(1), "shared": float64(0), "conflicts": float64(2),
			"passStartedAt": at(started), "passFinishedAt": at(finished), "verifiedThrough": at(finished)},
		// generalLedger: note 1 + sheets 2; webshop: notes 3 + task 1 +
		// sheets 3 (s4, moved to generalLedger, counts once, under
		// generalLedger). The cluster-wide and undeclared concepts add
		// nothing.
		{"kind": "account", "accountId": "generalLedger", "rows": float64(3)},
		{"kind": "account", "accountId": "webshop", "rows": float64(7)},
		// Unresolved only, newest first.
		{"kind": "conflict", "concept": "v1:testa:note", "rowId": "v1:testa:note:n7", "conflict": "several_accounts", "detail": "webshop and generalLedger", "foundAt": at(finished)},
		{"kind": "conflict", "concept": "v1:testb:task", "rowId": "v1:testb:task:t9", "conflict": "parent_disagrees", "detail": "parent names generalLedger", "foundAt": at(started)},
	}, payloads(t, nodes))

	// Totals that do not arrive in time are left out; the rest of the status
	// still answers.
	slow := openInventory(db)
	slow.totalsDeadline = time.Nanosecond
	nodes, err = slow.handleAssignmentStatus(ctx, nil, 0)
	require.NoError(t, err)
	got := payloads(t, nodes)
	require.Len(t, got, 4, "two progress rows and two conflicts, no account rows: %v", got)
	for _, p := range got {
		require.NotEqual(t, "account", p["kind"], "a timed-out total reached the answer: %v", p)
	}
}

func TestAccountAssignmentStatusTotalsCountARowUnderItsNewestAccount(t *testing.T) {
	db := openTempDB(t)
	seedTwoAccounts(t, db)
	ctx := context.Background()
	// t5's older version names webshop and its newest generalLedger
	// (canonically): it counts once, under generalLedger. So does s4 in the
	// seed.
	version(t, db, "v1:testb:task", "v1:testb:task:t5", 1, map[string]any{"accountId": "webshop"})
	version(t, db, "v1:testb:task", "v1:testb:task:t5", 2, map[string]any{"accountId": ledgerCanonical})
	// e1's first version names webshop; its newer one names generalLedger.
	version(t, db, entryConcept, entryConcept+":e1", 1, map[string]any{"accountId": "webshop"})
	version(t, db, entryConcept, entryConcept+":e1", 2, map[string]any{"accountId": "generalLedger"})
	// e2's first version names no account; its newer one names webshop.
	version(t, db, entryConcept, entryConcept+":e2", 1, map[string]any{"state": "running"})
	version(t, db, entryConcept, entryConcept+":e2", 2, map[string]any{"accountId": "webshop"})

	nodes, err := openInventory(db).handleAssignmentStatus(ctx, nil, 0)
	require.NoError(t, err)
	var accounts []map[string]any
	for _, p := range payloads(t, nodes) {
		if p["kind"] == "account" {
			accounts = append(accounts, p)
		}
	}
	// generalLedger: note g1, sheets s4 and s5, task t5, entry e1 -- 5.
	// webshop: notes n1-n3, task t1, sheets s1-s3, entry e2 -- 8.
	require.Equal(t, []map[string]any{
		{"kind": "account", "accountId": "generalLedger", "rows": float64(5)},
		{"kind": "account", "accountId": "webshop", "rows": float64(8)},
	}, accounts)
}

func TestAccountInventoryPastItsDeadlineRefusesInWords(t *testing.T) {
	db := openTempDB(t)
	seedTwoAccounts(t, db)
	i := openInventory(db)
	i.inventoryDeadline = time.Nanosecond
	_, err := i.handleInventory(context.Background(), map[string]any{"accountId": "webshop"}, 0)
	require.EqualError(t, err, "account_inventory_too_large: This account holds too many rows to count here.")
}
