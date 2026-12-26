package accounts

// boundary_db_test.go -- whose account a bulk tool may open (boundary.go).
// Every handler handed an account asks the engine's rule
// (memql.MemQLEngine.AccountBulkAccess) before it reads anything, the totals
// leave out what the caller cannot open, and the move judges each row's own
// account. component/memql/account_move_boundary_db_test.go holds the rule
// itself and the move's second ask under the authority lock.
//
// THE CAST, on the package's real tables, every row the test's own:
//   - owner: an owner-role person in no account;
//   - dev: a developer the account placed as its Developer;
//   - viewerStaff: an owner-role person the account placed as a Viewer;
//   - clientAdmin: the client's own person at Admin;
//   - clientOwner: the client's own person who owns the account.
//
// The account is made with dbtest.SeedClientAccount. Every person has an active
// user row, because who is in an account is read from rows and a person with
// no row is in nothing. The client's own people hold no part of the accounts
// tools (`app:accounts/...`) by their cluster role, so the engine would refuse
// them before a handler ran; the handlers are called directly here, which is
// what a grant of the part would let them reach.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

const (
	userConcept = "v1:identity:user"
	userPrefix  = userConcept + ":"
)

type bulkCast struct {
	s, client                                         string
	owner, dev, viewerStaff, clientAdmin, clientOwner string
}

func bareUser(id string) string { return strings.TrimPrefix(id, userPrefix) }

func newBulkCast(t *testing.T, db *bun.DB) bulkCast {
	t.Helper()
	s := strings.ToLower(fmt.Sprintf("%x", time.Now().UnixNano()))
	user := func(name string) string { return userPrefix + "b5" + name + "-" + s }
	c := bulkCast{s: s, client: "b5client-" + s,
		owner: user("owner"), dev: user("dev"), viewerStaff: user("vstaff"), clientAdmin: user("cadmin"), clientOwner: user("cowner")}
	for id, role := range map[string]string{c.owner: "owner", c.dev: "developer", c.viewerStaff: "owner", c.clientAdmin: "viewer", c.clientOwner: "viewer"} {
		seedPerson(t, db, id, role)
	}
	dbtest.SeedClientAccount(t, db.DB, c.client, "Client "+s, bareUser(c.clientOwner))
	approver := bareUser(c.clientOwner)
	seedPlace(t, db, c.client, c.dev, "developer", approver)
	seedPlace(t, db, c.client, c.viewerStaff, "viewer", approver)
	seedPlace(t, db, c.client, c.clientAdmin, "admin", approver)
	return c
}

// seedPerson writes an active user row and removes it when the test ends.
func seedPerson(t *testing.T, db *bun.DB, id, role string) {
	t.Helper()
	seedFixtureRow(t, db, userConcept, id, map[string]any{
		"displayName": bareUser(id), "primaryEmail": bareUser(id) + "@example.test", "role": role, "active": true,
	})
}

// seedPlace writes user's active membership of account's own group at role,
// approved by approvedBy, the way placeStaff does in component/memql.
func seedPlace(t *testing.T, db *bun.DB, account, user, role, approvedBy string) {
	t.Helper()
	seedFixtureRow(t, db, "v1:identity:groupMembership", "v1:identity:groupMembership:acct-"+account+"-"+bareUser(user), map[string]any{
		"ownerUserId": "", "accountId": canonicalPrefix + account, "groupId": "v1:identity:group:acct-" + account,
		"userId": userPrefix + bareUser(user), "status": "active", "origin": "added", "organizationRole": role,
		"addedBy": approvedBy, "clientApprovedBy": approvedBy,
	})
}

// ownSessionOf is a person's own signed-in session: the actor
// IdentityResolver.LoadFromClaims resolves at role, the one whose role the
// boundary takes as the person's own (auth.RoleIsOwnSession) and judges by.
func ownSessionOf(t *testing.T, user, role string) context.Context {
	t.Helper()
	claims := map[string]any{"sub": user}
	resolver := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
		return map[string]any{"role": role}, nil
	}), nil)
	ac, err := resolver.LoadFromClaims(context.Background(), claims)
	require.NoError(t, err)
	ctx := auth.ContextWithClaims(context.Background(), claims)
	ctx = auth.ContextWithToken(ctx, auth.BuildTokenInfo(claims))
	return auth.ContextWithAccess(ctx, ac)
}

// operatorCredential is a stream the operator credential's interceptor
// admitted: the boundary does not judge it, and keeps it outside.
func operatorCredential() context.Context {
	claims := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
	return auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), claims), auth.FallbackFromClaims(claims))
}

// seedFixtureRow inserts one version directly, so no engine rule runs, and
// removes it when the test ends.
func seedFixtureRow(t *testing.T, db *bun.DB, concept, id string, payload map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	at := time.Now().UTC().Truncate(time.Microsecond)
	_, err = db.DB.ExecContext(context.Background(),
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload) VALUES ($1, $2, 'b5-test', $3, 'object', '{}', $4)`,
		id, at, concept, string(encoded))
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.DB.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = $1 AND "createdAt" = $2`, id, at)
	})
}

// recordingExecutor stands in for the engine: it records every statement the
// integration sends (the audit events among them) and answers nothing.
type recordingExecutor struct {
	mu      sync.Mutex
	queries []string
}

func (r *recordingExecutor) Execute(_ context.Context, query string) (*memql.ExecuteResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, query)
	return nil, nil
}

// audits returns the createAuditEvent statements whose action is `action`.
func (r *recordingExecutor) audits(action string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, q := range r.queries {
		if strings.Contains(q, "createAuditEvent(") && strings.Contains(q, `"`+action+`"`) {
			out = append(out, q)
		}
	}
	return out
}

// bulkConcepts is the one kind the tools are asked about.
var bulkConcepts = []*memorynodes.Concept{
	{Name: "v1:testa:note", BelongsTo: &parser.BelongsToDecl{Scope: parser.BelongsToAccount}},
}

// bulkTools is the integration over the package's real tables, whose hooks are
// the engine's rules as the plug-in wires them, the move half over the same
// integration with an executor that records its audit events, and a count of
// every time a handler took the integration's database.
type bulkTools struct {
	db    *bun.DB
	inv   *Integration
	exec  *recordingExecutor
	eng   *memql.MemQLEngine
	m     *Moves
	reads *atomic.Int64
}

func newBulkTools(t *testing.T) bulkTools {
	t.Helper()
	eng, db := moveEngine(t)
	reads := &atomic.Int64{}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	inv := New(func() *bun.DB { reads.Add(1); return db }, func() []*memorynodes.Concept { return bulkConcepts }, quiet)
	inv.accountAccess = eng.AccountBulkAccess
	inv.conflictAccounts = eng.ConflictAccountsShown
	exec := &recordingExecutor{}
	return bulkTools{db: db, inv: inv, exec: exec, eng: eng, m: NewMoves(inv, exec, eng, quiet), reads: reads}
}

// tools are the three bulk tools a caller names an account to, each as its
// handler, by builtin name.
func (h bulkTools) tools(account string) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"accountInventory": func(ctx context.Context) error {
			_, err := h.inv.handleInventory(ctx, map[string]any{"accountId": account}, 0)
			return err
		},
		"accountRows": func(ctx context.Context) error {
			_, err := h.m.handleRows(ctx, map[string]any{"accountId": account, "concept": "v1:testa:note"}, 0)
			return err
		},
		"accountMoves": func(ctx context.Context) error {
			_, err := h.m.handleMoves(ctx, map[string]any{"accountId": account}, 0)
			return err
		},
	}
}

func TestABulkToolRefusesAClientAccountTheCallerIsNotIn(t *testing.T) {
	h := newBulkTools(t)
	c := newBulkCast(t, h.db)
	owner := mvRole(c.owner, "owner")
	// A primary developer in their own session holds an operator's role, and
	// the boundary judges them: the operator credential's opening is not theirs.
	outsideDev := userPrefix + "b5devout-" + c.s
	seedPerson(t, h.db, outsideDev, "developer")
	for who, ctx := range map[string]context.Context{
		"an owner-role person the account never admitted":         owner,
		"a primary developer, in their own session, not admitted": ownSessionOf(t, outsideDev, "developer"),
	} {
		for name, call := range h.tools(c.client) {
			before := h.reads.Load()
			require.EqualError(t, call(ctx), errAccountAccess.Error(), "%s for %s", name, who)
			require.Equal(t, before, h.reads.Load(), "%s read the database before it refused %s", name, who)
		}
	}
	// Canonical spelling, and an account that does not exist, read the same.
	for _, account := range []string{canonicalPrefix + c.client, "b5nobody-" + c.s} {
		for name, call := range h.tools(account) {
			require.EqualError(t, call(owner), errAccountAccess.Error(), "%s on %s", name, account)
		}
	}
	// A move into the account, a preview included, is refused the same, before
	// the handler takes the database or asks the engine to move anything.
	for _, preview := range []bool{true, false} {
		before := h.reads.Load()
		_, err := h.m.handleRowsMove(owner, map[string]any{
			"rows": []any{map[string]any{"concept": harborVoyage, "id": harborVoyage + ":b5x-" + c.s}}, "toAccountId": c.client, "preview": preview,
		}, 0)
		require.EqualError(t, err, errAccountAccess.Error(), "accountRowsMove, preview=%v", preview)
		require.Equal(t, before, h.reads.Load(), "accountRowsMove read the database before it refused, preview=%v", preview)
	}
	require.Empty(t, h.exec.audits(auditRowsMoved))
}

// refusingMover stands in for the engine's act when it refuses the whole move
// under the authority lock: the caller was removed from the destination after
// the handler asked (component/memql, TestAMoveSeesARemovalMadeWhileItWaited).
type refusingMover struct{}

func (refusingMover) MoveAccountRows(context.Context, *bun.DB, memql.MoveRequest) (memql.MoveResult, error) {
	return memql.MoveResult{}, memql.ErrOrganizationRowForbidden
}

// The handler answers the engine's refusal as it answers anybody outside the
// account, and records nothing.
func TestAMoveRefusedUnderTheLockReadsAsAnyRefusal(t *testing.T) {
	h := newBulkTools(t)
	c := newBulkCast(t, h.db)
	m := NewMoves(h.inv, h.exec, refusingMover{}, nil)
	for _, preview := range []bool{true, false} {
		_, err := m.handleRowsMove(mvRole(c.dev, "developer"), map[string]any{
			"rows": []any{map[string]any{"concept": harborVoyage, "id": harborVoyage + ":b5x-" + c.s}}, "toAccountId": c.client, "preview": preview,
		}, 0)
		require.EqualError(t, err, errAccountAccess.Error(), "preview=%v", preview)
	}
	require.Empty(t, h.exec.audits(auditRowsMoved))
}

func TestAnOwnerOrDeveloperOfTheAccountUsesThem(t *testing.T) {
	h := newBulkTools(t)
	c := newBulkCast(t, h.db)
	for who, ctx := range map[string]context.Context{
		"the account's Developer, a primary developer": mvRole(c.dev, "developer"),
		"the account's own owner":                      mvRole(c.clientOwner, "viewer"),
	} {
		for name, call := range h.tools(c.client) {
			require.NoError(t, call(ctx), "%s: %s", who, name)
		}
	}
}

func TestAViewerOrAdminOfTheAccountDoesNot(t *testing.T) {
	h := newBulkTools(t)
	c := newBulkCast(t, h.db)
	for who, ctx := range map[string]context.Context{
		"an owner-role person the account placed as a Viewer": mvRole(c.viewerStaff, "owner"),
		"the client's own Admin":                              mvRole(c.clientAdmin, "viewer"),
	} {
		for name, call := range h.tools(c.client) {
			before := h.reads.Load()
			require.EqualError(t, call(ctx), errAccountAccess.Error(), "%s: %s", who, name)
			require.Equal(t, before, h.reads.Load(), "%s: %s read the database before it refused", who, name)
		}
	}
}

// The primary account is the part's question, as it was: each read answers
// exactly what it answered with no account rule at all. The one change on its
// lines is a move that crossed into a client account the caller is not in: the
// ledger lists a move only when both of its accounts are ones the caller may
// open.
func TestThePrimaryAccountKeepsTodaysRule(t *testing.T) {
	h := newBulkTools(t)
	c := newBulkCast(t, h.db)
	owner := mvRole(c.owner, "owner")
	for _, line := range []struct{ row, from, to string }{
		{"v1:testa:note:b5placed-" + c.s, "", primaryAccount},
		{"v1:testa:note:b5crossed-" + c.s, primaryAccount, c.client},
	} {
		_, err := h.db.DB.ExecContext(context.Background(), `INSERT INTO account_row_moves (concept, row_id, from_account, to_account, moved_by) VALUES ('v1:testa:note', $1, $2, $3, $4)`,
			line.row, line.from, line.to, c.dev)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = h.db.DB.ExecContext(context.Background(), `DELETE FROM account_row_moves WHERE row_id = $1`, line.row)
		})
	}

	type read func(context.Context) ([]memorynodes.MemoryNode, error)
	reads := map[string]read{
		"accountInventory": func(ctx context.Context) ([]memorynodes.MemoryNode, error) {
			return h.inv.handleInventory(ctx, map[string]any{"accountId": primaryAccount}, 0)
		},
		"accountRows": func(ctx context.Context) ([]memorynodes.MemoryNode, error) {
			return h.m.handleRows(ctx, map[string]any{"accountId": primaryAccount, "concept": "v1:testa:note"}, 0)
		},
	}
	answers := func() map[string][]map[string]any {
		out := map[string][]map[string]any{}
		for name, r := range reads {
			nodes, err := r(owner)
			require.NoError(t, err, name)
			out[name] = payloads(t, nodes)
		}
		return out
	}
	ourLines := func() []string {
		nodes, err := h.m.handleMoves(owner, map[string]any{"accountId": primaryAccount, "limit": 200}, 0)
		require.NoError(t, err)
		var rows []string
		for _, p := range payloads(t, nodes) {
			if row, _ := p["rowId"].(string); strings.Contains(row, c.s) {
				rows = append(rows, row)
			}
		}
		return rows
	}

	hook := h.inv.accountAccess
	h.inv.accountAccess = func(context.Context, string) bool { return true } // what the tools answered before the rule
	before, linesBefore := answers(), ourLines()
	h.inv.accountAccess = hook
	require.Equal(t, before, answers())
	require.ElementsMatch(t, []string{"v1:testa:note:b5placed-" + c.s, "v1:testa:note:b5crossed-" + c.s}, linesBefore, "fixture: both lines are the primary account's to an unruled reader")
	require.Equal(t, []string{"v1:testa:note:b5placed-" + c.s}, ourLines(), "a move into a client account the caller is not in is not listed")
}

// The status's per-account totals list the accounts the caller may open.
func TestTheAccountListLeavesOutWhatTheCallerCannotOpen(t *testing.T) {
	h := newBulkTools(t)
	h.inv.totalsDeadline = time.Minute // the cluster counts every account of the shared table
	c := newBulkCast(t, h.db)
	seedFixtureRow(t, h.db, "v1:testa:note", "v1:testa:note:b5self-"+c.s, map[string]any{"accountId": primaryAccount})
	seedFixtureRow(t, h.db, "v1:testa:note", "v1:testa:note:b5client-"+c.s, map[string]any{"accountId": c.client})
	totals := func(ctx context.Context) map[string]bool {
		nodes, err := h.inv.handleAssignmentStatus(ctx, nil, 0)
		require.NoError(t, err)
		out := map[string]bool{}
		for _, p := range payloads(t, nodes) {
			if p["kind"] == "account" {
				out[p["accountId"].(string)] = true
			}
		}
		return out
	}
	require.Equal(t, map[string]bool{primaryAccount: true}, totals(mvRole(c.owner, "owner")), "an owner-role person in no account")
	require.Equal(t, map[string]bool{primaryAccount: true}, totals(mvRole(c.viewerStaff, "owner")), "a Viewer of the account")
	require.Equal(t, map[string]bool{primaryAccount: true, c.client: true}, totals(mvRole(c.dev, "developer")), "the account's Developer")
	cluster := totals(auth.ContextWithSystemActor(context.Background(), "accounts"))
	require.True(t, cluster[primaryAccount] && cluster[c.client], "the cluster acting for itself counts every account: %v", cluster)
	operator := totals(operatorCredential())
	require.True(t, operator[primaryAccount] && operator[c.client], "the operator credential, outside the boundary, counts every account: %v", operator)
}

// voyageIn writes one voyage of the cast's developer recording account (""
// records none), and removes it and what a move recorded of it when the test
// ends.
func (c bulkCast) voyageIn(t *testing.T, db *bun.DB, name, account string) string {
	t.Helper()
	id := harborVoyage + ":b5" + name + "-" + c.s
	p := map[string]any{"ownerUserId": c.dev, "title": name, "status": "open"}
	if account != "" {
		p["accountId"] = account
	}
	encoded, err := json.Marshal(p)
	require.NoError(t, err)
	_, err = db.DB.ExecContext(context.Background(),
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept) VALUES ($1, $2, 'b5-test', '{}', $3, $4)`,
		id, time.Now().Add(-time.Hour), string(encoded), harborVoyage)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = db.DB.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE id = $1`, id)
		_, _ = db.DB.ExecContext(ctx, `DELETE FROM account_row_moves WHERE row_id = $1`, id)
		_, _ = db.DB.ExecContext(ctx, `DELETE FROM account_follow_tasks WHERE parent_id = $1`, id)
	})
	return id
}

func TestRowsMoveOnlyBetweenAccountsTheCallerIsIn(t *testing.T) {
	eng, db := moveEngine(t)
	c := newBulkCast(t, db)
	dev, owner := mvRole(c.dev, "developer"), mvRole(c.owner, "owner")
	rows := func(id string) []any { return []any{map[string]any{"concept": harborVoyage, "id": id}} }

	crossing := c.voyageIn(t, db, "crossing", primaryAccount)
	answer := mvMust(t, dev, eng, "accountRowsMove", map[string]any{"rows": rows(crossing), "toAccountId": c.client})
	require.Equal(t, []map[string]any{{"kind": "moved", "concept": harborVoyage, "rows": float64(1)}}, mvOfKind(answer, "moved"))
	require.Equal(t, c.client, mvNewestAccount(t, db, crossing))

	// Out of the account: the row reads as one that does not exist.
	for _, preview := range []bool{true, false} {
		answer = mvMust(t, owner, eng, "accountRowsMove", map[string]any{"rows": rows(crossing), "toAccountId": primaryAccount, "preview": preview})
		require.Empty(t, mvOfKind(answer, "moved"), "preview=%v", preview)
		require.Empty(t, mvOfKind(answer, "wouldMove"), "preview=%v", preview)
		refused := mvOfKind(answer, "refused")
		require.Len(t, refused, 1, "preview=%v", preview)
		require.Equal(t, "not_found", refused[0]["reason"], "preview=%v", preview)
	}
	require.Equal(t, c.client, mvNewestAccount(t, db, crossing))

	// Into the account: refused before anything is read.
	staying := c.voyageIn(t, db, "staying", primaryAccount)
	for _, preview := range []bool{true, false} {
		_, err := mvCall(owner, eng, "accountRowsMove", map[string]any{"rows": rows(staying), "toAccountId": c.client, "preview": preview})
		require.ErrorContains(t, err, errAccountAccess.Error(), "preview=%v", preview)
	}
	require.Equal(t, primaryAccount, mvNewestAccount(t, db, staying))
	require.Empty(t, mvLedger(t, db, staying))

	// The ledger lists the developer's move to the developer, not to a person
	// outside the account, and refuses that person the account's own list.
	listed := func(ctx context.Context, account string) bool {
		for _, m := range mvOfKind(mvMust(t, ctx, eng, "accountMoves", map[string]any{"accountId": account, "limit": 200}), "move") {
			if m["rowId"] == crossing {
				return true
			}
		}
		return false
	}
	require.True(t, listed(dev, ""))
	require.True(t, listed(dev, c.client))
	require.True(t, listed(dev, primaryAccount))
	require.False(t, listed(owner, ""))
	require.False(t, listed(owner, primaryAccount))
	_, err := mvCall(owner, eng, "accountMoves", map[string]any{"accountId": c.client})
	require.ErrorContains(t, err, errAccountAccess.Error())
}

func TestRowsInNoAccountAreListedAndPlacedAsBefore(t *testing.T) {
	eng, db := moveEngine(t)
	c := newBulkCast(t, db)
	owner := mvRole(c.owner, "owner")
	loose := c.voyageIn(t, db, "loose", "")
	page := mvMust(t, owner, eng, "accountRows", map[string]any{"accountId": "", "concept": harborVoyage, "search": loose})
	require.Equal(t, []string{loose}, mvIDs(page))
	mvMust(t, owner, eng, "accountUnplaced", nil)

	answer := mvMust(t, owner, eng, "accountRowsMove", map[string]any{"rows": []any{map[string]any{"concept": harborVoyage, "id": loose}}, "toAccountId": primaryAccount})
	require.Equal(t, []map[string]any{{"kind": "moved", "concept": harborVoyage, "rows": float64(1)}}, mvOfKind(answer, "moved"))
	require.Equal(t, primaryAccount, mvNewestAccount(t, db, loose))
	require.Len(t, mvLedger(t, db, loose), 1)
}

// With an owner of its own the primary account is handled at once by whoever it gave more than a
// Viewer's place, and by whoever owns the instance, with any place or none. So are the rows in no
// account, which count as its. Only how many there are, and which of them wait for a decision, is
// said to whoever holds the part.
func TestAnOrganizationWithAnOwnerOfItsOwnIsHandledByItsMembers(t *testing.T) {
	h := newBulkTools(t)
	c := newBulkCast(t, h.db)
	member, looker, approver := userPrefix+"b5member-"+c.s, userPrefix+"b5looker-"+c.s, bareUser(c.clientOwner)
	seedPerson(t, h.db, member, "developer")
	seedPerson(t, h.db, looker, "developer")
	loose := c.voyageIn(t, h.db, "loose", "")
	insertConflict(t, h.db, loose, "several_accounts", ruleDetail, "{}")
	t.Cleanup(func() {
		_, _ = h.db.DB.ExecContext(context.Background(), `DELETE FROM account_assignment_conflict WHERE row_id = $1`, loose)
	})
	tools := h.tools(primaryAccount)
	tools["accountRows, of the rows in no account"] = func(ctx context.Context) error {
		_, err := h.m.handleRows(ctx, map[string]any{"concept": "v1:testa:note"}, 0)
		return err
	}
	leavesOut := func(ctx context.Context) error {
		_, err := h.m.handleConflictLeaveOut(ctx, map[string]any{"concept": harborVoyage, "rowId": loose, "conflict": "several_accounts"}, 0)
		return err
	}
	everybody := map[string]string{member: "developer", looker: "developer", c.dev: "developer", c.viewerStaff: "owner", c.owner: "owner"}
	for person, role := range everybody {
		for name, call := range tools {
			require.NoError(t, call(ownSessionOf(t, person, role)), "one person owns both: %s for %s", name, person)
		}
	}

	seedFixtureRow(t, h.db, accountConcept, canonicalPrefix+primaryAccount, map[string]any{
		"name": "Primary", "status": "active", "separateOwnership": true, "ownerUserId": c.clientOwner,
	})
	seedFixtureRow(t, h.db, "v1:identity:group", "v1:identity:group:acct-"+primaryAccount, map[string]any{
		"name": "Primary", "kind": "account", "status": "active", "accountId": canonicalPrefix + primaryAccount,
	})
	seedPlace(t, h.db, primaryAccount, member, "member", approver)
	seedPlace(t, h.db, primaryAccount, looker, "viewer", approver)
	seedPlace(t, h.db, primaryAccount, c.viewerStaff, "viewer", approver)
	for _, person := range []string{c.dev, looker} {
		ctx := ownSessionOf(t, person, "developer")
		for name, call := range tools {
			before := h.reads.Load()
			require.EqualError(t, call(ctx), errPrimaryAccess.Error(), "%s for %s", name, person)
			require.Equal(t, before, h.reads.Load(), "%s read the database before it refused %s", name, person)
		}
		require.EqualError(t, leavesOut(ctx), errPrimaryAccess.Error(), person)
	}
	require.Empty(t, h.exec.audits(auditConflictLeftOut))
	for person, role := range everybody {
		_, err := h.m.handleUnplaced(ownSessionOf(t, person, role), nil, 0)
		require.NoError(t, err, person)
	}
	for who, ctx := range map[string]context.Context{
		"a Member":                               ownSessionOf(t, member, "developer"),
		"whoever owns the instance":              ownSessionOf(t, c.owner, "owner"),
		"whoever owns the instance, as a Viewer": ownSessionOf(t, c.viewerStaff, "owner"),
	} {
		for name, call := range tools {
			require.NoError(t, call(ctx), "%s for %s", name, who)
		}
	}
	require.NoError(t, leavesOut(ownSessionOf(t, member, "developer")))
	require.Len(t, h.exec.audits(auditConflictLeftOut), 1)
}

// The plug-in hands its halves the engine's rule where the engine is the
// concrete one, and a plug-in built without it refuses every account.
func TestThePlugInAsksTheEngineForTheAccount(t *testing.T) {
	var factory memql.PluginFactory
	for _, p := range memql.RegisteredPlugins() {
		if p.Name == IntegrationName {
			factory = p.Factory
		}
	}
	require.NotNil(t, factory, "the accounts plug-in is not registered")
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cluster := auth.ContextWithSystemActor(context.Background(), "accounts")

	built, err := factory(memql.PluginContext{Logger: quiet})
	require.NoError(t, err)
	alone := built.(*Provider)
	require.False(t, alone.Integration.allowed(cluster, primaryAccount), "a plug-in with no engine answered as if it had asked one")
	require.False(t, alone.Integration.allowed(cluster, "webshop"))

	eng, db := moveEngine(t)
	c := newBulkCast(t, db)
	built, err = factory(memql.PluginContext{Logger: quiet, Engine: eng, BunDB: func() *bun.DB { return db }})
	require.NoError(t, err)
	p := built.(*Provider)
	require.Same(t, p.Integration, p.Moves.rowsInv, "the move half asks another integration")
	require.True(t, p.Integration.allowed(cluster, c.client))
	require.True(t, p.Integration.allowed(operatorCredential(), c.client))
	require.True(t, p.Integration.allowed(mvRole(c.dev, "developer"), c.client))
	require.False(t, p.Integration.allowed(mvRole(c.owner, "owner"), c.client))
	require.True(t, p.Integration.allowed(mvRole(c.owner, "owner"), primaryAccount))
}
