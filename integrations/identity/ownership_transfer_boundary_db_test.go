package identity

// ownership_transfer_boundary_db_test.go -- a leaver's rows handed to an heir,
// against a real engine over the test database (ownership_transfer.go, "WHAT A
// TRANSFER LEAVES WHERE IT WAS").
//
// THE CAST, every id the test's own:
//   - owner: a cluster owner in no client account;
//   - owner2: a cluster owner who owns the client account harbor, where a
//     test says so (otherwise harbor's owner is harborOwner, a client's own
//     person);
//   - heir: an active person the rows are handed to;
//   - leaver: a person who has left (inactive), who owns the rows.
//
// THE ROWS. The engine declares no kind a person owns that is recorded under
// an account, so the test declares three in a domain of its own
// (handoverKinds): a sheet, a person's own row; a bin, a person's own row the
// cluster owner reaches as well; and a badge, a person's own row that one test
// registers as keeping the owner it was created with
// (memql.RegisterOwnerStampedAtBirth). An organization's row is the engine's
// own group, the one kind whose owner the engine puts back on every write. A
// group names no owner in use, so the group here is planted naming the leaver:
// it is the row a transfer meets when an organization's row names one.
//
// The rows are inserted directly, so no engine rule runs and each records
// exactly the account the fixture names. The transfer itself runs through the
// real engine: the boundary's question, the write and its restore of an
// organization row's owner are the engine's own.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	componentAuth "github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

const (
	handoverDomain = "handover"
	sheetConcept   = "v1:handover:sheet"
	binConcept     = "v1:handover:bin"
	badgeConcept   = "v1:handover:badge"
	groupConcept   = "v1:identity:group"
	auditConcept   = "v1:identity:auditEvent"
)

// handoverKinds are the three kinds of a person's own rows the tests' transfers
// meet, each recorded under an account.
const handoverKinds = `use identity.concepts.{ user }

/// A person's own row, private to its owner.
@rowAuthz(owner="ownerUserId")
@belongsTo(account)
concept sheet {
  ownerUserId string!
  body        string!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A person's own row that the cluster owner reaches as well.
@rowAuthz(owner="ownerUserId", clusterOwner)
@belongsTo(account)
concept bin {
  ownerUserId string!  @serverSet
  name        string!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A person's own row, issued to them.
@rowAuthz(owner="ownerUserId")
@belongsTo(account)
concept badge {
  ownerUserId string!
  label       string!
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}
`

var transferBoot struct {
	once sync.Once
	eng  *memql.MemQLEngine
	db   *bun.DB
	err  error
}

// transferEngine boots one engine over the test database for the package, with
// the handover kinds mounted for the whole run.
func transferEngine(t *testing.T) (*memql.MemQLEngine, *bun.DB) {
	t.Helper()
	reachable, err := dbtest.EnsureSchema(context.Background())
	require.NoError(t, err)
	if !reachable {
		dbtest.Unreachable(t, "ownership transfer", dbtest.DSN(), sql.ErrConnDone)
	}
	b := &transferBoot
	b.once.Do(func() {
		b.db = bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
		memqldsl.RegisterTree(handoverDomain, fstest.MapFS{
			dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
			"concepts.memql":   {Data: []byte(handoverKinds)},
		})
		var skips []memql.ConceptSkip
		if _, skips, b.err = memql.LoadUnifiedConceptsWithSkips(nil); b.err != nil {
			return
		}
		if len(skips) != 0 {
			b.err = fmt.Errorf("a handover kind failed to load: %v", skips)
			return
		}
		if b.eng, b.err = memql.New(b.db); b.err != nil {
			return
		}
		b.eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
		b.err = b.eng.Init(memorynodes.DefaultRegistry())
	})
	require.NoError(t, b.err)
	return b.eng, b.db
}

type transferCast struct {
	eng                                      *memql.MemQLEngine
	db                                       *bun.DB
	s                                        string
	owner, owner2, heir, leaver, harborOwner string
	harbor                                   string
}

func newTransferCast(t *testing.T) transferCast {
	t.Helper()
	eng, db := transferEngine(t)
	s := strings.ToLower(fmt.Sprintf("%x", time.Now().UnixNano()))
	c := transferCast{eng: eng, db: db, s: s,
		owner: "transferowner-" + s, owner2: "transferownertwo-" + s, heir: "transferheir-" + s, leaver: "transferleaver-" + s,
		harborOwner: "transferharborowner-" + s, harbor: "transferharbor-" + s}
	c.person(t, c.owner, "owner", true)
	c.person(t, c.owner2, "owner", true)
	c.person(t, c.heir, "writer", true)
	c.person(t, c.leaver, "writer", false)
	c.person(t, c.harborOwner, "viewer", true)
	// The transfer's audit entries name the heir, who is this test's own.
	t.Cleanup(func() {
		_, _ = db.DB.ExecContext(context.Background(),
			`DELETE FROM "MemoryNodes" WHERE concept = $1 AND payload->>'targetId' = $2`, auditConcept, c.heir)
	})
	return c
}

// person writes a user row directly and removes it when the test ends.
func (c transferCast) person(t *testing.T, id, role string, active bool) {
	t.Helper()
	c.row(t, "v1:identity:user", id, map[string]any{
		"displayName": id, "primaryEmail": id + "@example.test", "role": role, "active": active,
	})
}

// row writes one version of a row straight into the table, so no engine rule
// runs, and removes every version of it when the test ends: the transfer
// appends versions of its own. It answers the row's id.
func (c transferCast) row(t *testing.T, concept, bare string, payload map[string]any) string {
	t.Helper()
	id := concept + ":" + bare
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	_, err = c.db.DB.ExecContext(context.Background(),
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload) VALUES ($1, $2, 'transfer-test', $3, 'object', '{}', $4)`,
		id, time.Now().UTC().Truncate(time.Microsecond), concept, string(encoded))
	require.NoError(t, err)
	c.eng.InvalidateCacheForConcept(concept)
	t.Cleanup(func() {
		_, _ = c.db.DB.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = $1`, id)
		c.eng.InvalidateCacheForConcept(concept)
	})
	return id
}

// The leaver's rows, each recorded under the account named.
func (c transferCast) sheet(t *testing.T, name, account string) string {
	return c.row(t, sheetConcept, name+"-"+c.s, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "body": "a sheet of " + name, "accountId": account,
	})
}

func (c transferCast) bin(t *testing.T, name, account string) string {
	return c.row(t, binConcept, name+"-"+c.s, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "name": name, "accountId": account,
	})
}

// group is an organization's row naming the leaver as its owner (the file
// header says why it names one).
func (c transferCast) group(t *testing.T, name, account string) string {
	return c.row(t, groupConcept, name+"-"+c.s, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "name": name, "kind": "custom",
		"status": "active", "accountId": account,
	})
}

// storedOwner is the bare owner the newest version of a row names.
func (c transferCast) storedOwner(t *testing.T, id string) string {
	t.Helper()
	var node memorynodes.MemoryNode
	require.NoError(t, c.db.NewSelect().Model(&node).Where("id = ?", id).OrderExpr(`"createdAt" DESC`).Limit(1).Scan(context.Background()))
	var payload map[string]any
	require.NoError(t, json.Unmarshal(node.Payload, &payload))
	return bareTail(fmt.Sprint(payload["ownerUserId"]))
}

// auditEntries are the transfer's audit events naming this test's heir.
func (c transferCast) auditEntries(t *testing.T) []map[string]any {
	t.Helper()
	var nodes []memorynodes.MemoryNode
	require.NoError(t, c.db.NewSelect().Model(&nodes).
		Where("concept = ?", auditConcept).
		Where("payload->>'targetId' = ?", c.heir).
		Where("payload->>'action' = ?", "row_ownership_transferred").
		Scan(context.Background()))
	out := make([]map[string]any, 0, len(nodes))
	for _, node := range nodes {
		var payload map[string]any
		require.NoError(t, json.Unmarshal(node.Payload, &payload))
		out = append(out, payload)
	}
	return out
}

// A person's context as a stream gives it: the access envelope with their role,
// and the token the mutations take their actor from. The engine judges them by
// the role their user row stores, as it judges every context that is not
// their own signed-in session.
func personCall(id string, role componentAuth.Role) context.Context {
	ctx := componentAuth.ContextWithClaims(context.Background(), map[string]any{"sub": id, "role": string(role)})
	ctx = componentAuth.ContextWithToken(ctx, &componentAuth.TokenInfo{Subject: id})
	return componentAuth.ContextWithAccess(ctx, &componentAuth.AccessContext{UserId: id, Role: role, PrimaryEmail: id + "@example.test"})
}

// operatorCredentialCall is the operator credential's stream, built as its
// interceptor builds it (component/grpc operator_stream_interceptor.go).
func operatorCredentialCall() context.Context {
	claims := map[string]any{
		"sub": componentAuth.OperatorSubject, "role": string(componentAuth.RoleOwner), "roles": []string{"owner"},
		componentAuth.OperatorClaimKey: map[string]any{"source": "operator_key"},
	}
	ctx := componentAuth.ContextWithClaims(context.Background(), claims)
	ctx = componentAuth.ContextWithToken(ctx, componentAuth.BuildTokenInfo(claims))
	return componentAuth.ContextWithAccess(ctx, componentAuth.FallbackFromClaims(claims))
}

// transferRow is one row of the answer as the wire carries it.
type transferRow struct {
	Concept string `json:"concept"`
	RowId   string `json:"rowId"`
	Reason  string `json:"reason,omitempty"`
}

type transferAnswer struct {
	Moved   int           `json:"moved"`
	Rows    []transferRow `json:"rows"`
	Skipped []transferRow `json:"skipped"`
}

// transfer runs the capability's handler over engine, as the caller given,
// handing every row of the leaver to the heir.
func (c transferCast) transfer(t *testing.T, engine memql.IntegrationEngineAccess, caller context.Context) (transferAnswer, error) {
	t.Helper()
	i := NewIdentityIntegrationWithEngine(engine, func() *bun.DB { return c.db }, nil)
	nodes, err := i.handleTransferRowOwnership(caller, map[string]any{"fromUserId": c.leaver, "toUserId": c.heir}, 0)
	if err != nil {
		return transferAnswer{}, err
	}
	require.Len(t, nodes, 1)
	var answer transferAnswer
	require.NoError(t, json.Unmarshal(nodes[0].Payload, &answer))
	return answer, nil
}

func moved(concept, id string) transferRow { return transferRow{Concept: concept, RowId: id} }
func left(concept, id, reason string) transferRow {
	return transferRow{Concept: concept, RowId: id, Reason: reason}
}

// A CLUSTER OWNER OUTSIDE A CLIENT ACCOUNT HANDS OVER WHAT THEY MAY AND SAYS
// WHAT THEY LEFT. Without the boundary's question the transfer stopped at the
// first of harbor's rows, refused by the client boundary, with the rows before
// it moved and no audit entry. The sheet in harbor is the leaver's own row,
// not the caller's, so the boundary refuses it too.
func TestATransferMovesWhatItMayAndListsWhatItSkipped(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.harborOwner)
	selfSheet, selfBin := c.sheet(t, "self-sheet", "self"), c.bin(t, "self-bin", "self")
	harborGroup, harborSheet := c.group(t, "harbor-group", c.harbor), c.sheet(t, "harbor-sheet", c.harbor)

	answer, err := c.transfer(t, c.eng, personCall(c.owner, componentAuth.RoleOwner))
	require.NoError(t, err, "the transfer stopped at a row the boundary refuses")

	require.Equal(t, c.heir, c.storedOwner(t, selfSheet))
	require.Equal(t, c.heir, c.storedOwner(t, selfBin))
	require.Equal(t, c.leaver, c.storedOwner(t, harborGroup), "a row the boundary refuses was written")
	require.Equal(t, c.leaver, c.storedOwner(t, harborSheet), "a row the boundary refuses was written")

	require.Equal(t, 2, answer.Moved)
	require.ElementsMatch(t, []transferRow{moved(binConcept, selfBin), moved(sheetConcept, selfSheet)}, answer.Rows)
	require.ElementsMatch(t, []transferRow{
		left(sheetConcept, harborSheet, "client_account"), left(groupConcept, harborGroup, "client_account"),
	}, answer.Skipped)
}

// THE AUDIT ENTRY SAYS WHAT WAS LEFT AND WHY, once for the whole transfer, and
// its outcome stays success: what could be moved was.
func TestTheAuditEntrySaysWhatWasLeftAndWhy(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.harborOwner)
	c.sheet(t, "self-sheet", "self")
	c.bin(t, "self-bin", "self")
	harborGroup, harborSheet := c.group(t, "harbor-group", c.harbor), c.sheet(t, "harbor-sheet", c.harbor)

	_, err := c.transfer(t, c.eng, personCall(c.owner, componentAuth.RoleOwner))
	require.NoError(t, err)

	entries := c.auditEntries(t)
	require.Len(t, entries, 1, "one audit entry for the whole transfer")
	require.Equal(t, "success", entries[0]["outcome"])
	detail, _ := entries[0]["detail"].(map[string]any)
	require.NotNil(t, detail, "the audit entry carries no detail")
	require.EqualValues(t, 2, detail["rowCount"])
	require.EqualValues(t, 2, detail["skippedCount"])
	require.EqualValues(t, 0, detail["keptCount"])
	require.Equal(t, "recorded under a client account the person who ran the transfer is not in, or is only a Viewer of", detail["skippedReason"])
	encoded, err := json.Marshal(detail["skipped"])
	require.NoError(t, err)
	var skipped []transferRow
	require.NoError(t, json.Unmarshal(encoded, &skipped))
	require.ElementsMatch(t, []transferRow{
		left(sheetConcept, harborSheet, "client_account"), left(groupConcept, harborGroup, "client_account"),
	}, skipped, "the audit entry's list is not the answer's")
}

// A VIEWER OF THE ACCOUNT LEAVES ITS ROWS TOO. A cluster owner the account
// admitted as a Viewer reads its rows and changes none of them, so the
// boundary refuses the write for that reason (ErrClientAccountViewer) rather
// than for not being in the account, and the transfer goes past it the same
// way. The audit sentence covers both.
func TestAViewerOfTheAccountLeavesItsRowsToo(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.harborOwner)
	// A place in harbor's own group at Viewer, approved by its owner, as the
	// account access management writes one (placeStaff in component/memql).
	c.row(t, "v1:identity:groupMembership", "acct-"+c.harbor+"-"+c.owner, map[string]any{
		"ownerUserId": "", "accountId": "v1:accounts:account:" + c.harbor, "groupId": "v1:identity:group:acct-" + c.harbor,
		"userId": "v1:identity:user:" + c.owner, "status": "active", "origin": "added", "organizationRole": "viewer",
		"addedBy": c.harborOwner, "clientApprovedBy": c.harborOwner,
	})
	selfSheet, harborSheet := c.sheet(t, "self-sheet", "self"), c.sheet(t, "harbor-sheet", c.harbor)

	ctx := personCall(c.owner, componentAuth.RoleOwner)
	require.ErrorIs(t, c.eng.ClientBoundaryWriteRefusal(ctx, sheetConcept, harborSheet, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "body": "a sheet of harbor-sheet", "accountId": c.harbor,
	}), memql.ErrClientAccountViewer, "the premise: the account admitted the caller as a Viewer")

	answer, err := c.transfer(t, c.eng, ctx)
	require.NoError(t, err)
	require.Equal(t, c.heir, c.storedOwner(t, selfSheet))
	require.Equal(t, c.leaver, c.storedOwner(t, harborSheet), "a Viewer changed a row of the account")
	require.ElementsMatch(t, []transferRow{moved(sheetConcept, selfSheet)}, answer.Rows)
	require.ElementsMatch(t, []transferRow{left(sheetConcept, harborSheet, "client_account")}, answer.Skipped)

	entries := c.auditEntries(t)
	require.Len(t, entries, 1)
	detail, _ := entries[0]["detail"].(map[string]any)
	require.NotNil(t, detail)
	require.Contains(t, detail["skippedReason"], "Viewer", "the audit sentence says the caller is not in an account that admitted them")
}

// AN OWNER IN THE ACCOUNT MOVES ITS ROWS TOO: the boundary refuses them
// nothing there. The group still names the leaver, because the engine keeps
// the owner of an organization's row (the next test).
func TestAnOwnerInTheAccountMovesItsRowsToo(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.owner2)
	selfSheet, selfBin := c.sheet(t, "self-sheet", "self"), c.bin(t, "self-bin", "self")
	harborGroup, harborSheet := c.group(t, "harbor-group", c.harbor), c.sheet(t, "harbor-sheet", c.harbor)

	answer, err := c.transfer(t, c.eng, personCall(c.owner2, componentAuth.RoleOwner))
	require.NoError(t, err)

	for _, row := range answer.Skipped {
		require.NotEqual(t, "client_account", row.Reason, "%s %s was left for the boundary, in an account its caller owns", row.Concept, row.RowId)
	}
	require.Equal(t, c.heir, c.storedOwner(t, harborSheet))
	require.Equal(t, c.heir, c.storedOwner(t, selfSheet))
	require.Equal(t, c.heir, c.storedOwner(t, selfBin))
	require.Equal(t, c.leaver, c.storedOwner(t, harborGroup))
	require.ElementsMatch(t, []transferRow{
		moved(binConcept, selfBin), moved(sheetConcept, harborSheet), moved(sheetConcept, selfSheet),
	}, answer.Rows)
	require.Equal(t, 3, answer.Moved)
	require.ElementsMatch(t, []transferRow{left(groupConcept, harborGroup, "owner_kept")}, answer.Skipped)
}

// A ROW THE ENGINE KEPT IS REPORTED AS NOT MOVED. The engine puts the stored
// owner back on every write to an organization's row that records an account,
// and a row under "self" records one too. Counted by the write attempted, both
// groups would be moved, and the audit entry would list them. A row is counted
// by what the store holds after the write, never by what was attempted.
func TestARowTheEngineKeptIsReportedAsNotMoved(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.owner2)
	selfSheet, selfBin := c.sheet(t, "self-sheet", "self"), c.bin(t, "self-bin", "self")
	harborGroup, harborSheet := c.group(t, "harbor-group", c.harbor), c.sheet(t, "harbor-sheet", c.harbor)
	selfGroup := c.group(t, "self-group", "self")

	answer, err := c.transfer(t, c.eng, personCall(c.owner2, componentAuth.RoleOwner))
	require.NoError(t, err)

	require.Equal(t, c.leaver, c.storedOwner(t, harborGroup), "the premise: the engine keeps an organization row's owner")
	require.Equal(t, c.leaver, c.storedOwner(t, selfGroup), "the premise: the engine keeps an organization row's owner")
	require.Equal(t, 3, answer.Moved, "a row the engine kept was counted as moved")
	require.ElementsMatch(t, []transferRow{
		moved(binConcept, selfBin), moved(sheetConcept, harborSheet), moved(sheetConcept, selfSheet),
	}, answer.Rows, "a row the engine kept was listed as moved")
	require.ElementsMatch(t, []transferRow{
		left(groupConcept, harborGroup, "owner_kept"), left(groupConcept, selfGroup, "owner_kept"),
	}, answer.Skipped)

	entries := c.auditEntries(t)
	require.Len(t, entries, 1)
	detail, _ := entries[0]["detail"].(map[string]any)
	require.NotNil(t, detail)
	require.EqualValues(t, 3, detail["rowCount"])
	require.EqualValues(t, 2, detail["skippedCount"])
	require.EqualValues(t, 2, detail["keptCount"])
	require.NotContains(t, fmt.Sprint(detail["rows"]), harborGroup, "the audit entry lists a kept row as moved")
	require.NotContains(t, fmt.Sprint(detail["rows"]), selfGroup, "the audit entry lists a kept row as moved")
}

// BOTH REASONS IN ONE TRANSFER: the audit entry's sentence names each.
func TestTheAuditEntryNamesBothReasonsWhenBothHappened(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.owner2)
	generalLedger := "transfergeneralledger-" + c.s
	dbtest.SeedClientAccount(t, c.db.DB, generalLedger, "General Ledger "+c.s, c.harborOwner)
	harborGroup := c.group(t, "harbor-group", c.harbor)
	generalLedgerSheet := c.sheet(t, "generalledger-sheet", generalLedger)

	answer, err := c.transfer(t, c.eng, personCall(c.owner2, componentAuth.RoleOwner))
	require.NoError(t, err)
	require.ElementsMatch(t, []transferRow{
		left(groupConcept, harborGroup, "owner_kept"), left(sheetConcept, generalLedgerSheet, "client_account"),
	}, answer.Skipped)

	entries := c.auditEntries(t)
	require.Len(t, entries, 1)
	detail, _ := entries[0]["detail"].(map[string]any)
	require.NotNil(t, detail)
	require.EqualValues(t, 0, detail["rowCount"])
	require.EqualValues(t, 2, detail["skippedCount"])
	require.EqualValues(t, 1, detail["keptCount"])
	reason, _ := detail["skippedReason"].(string)
	require.Contains(t, reason, "recorded under a client account the person who ran the transfer is not in")
	require.Contains(t, reason, "the engine does to every organization's row recorded under an account")
}

// A ROW AN AUTOMATION KEPT IS REPORTED AS NOT MOVED TOO, although it records no
// account. The engine's restore of an organization row's owner is one rule
// that keeps an owner; a before-write automation runs on every row, ahead of
// that restore (component/memql before_write.go), and may keep or change one
// too. The transfer counts what the store holds, so it reads back every row it
// writes, not only the ones that record an account.
func TestARowAnAutomationKeptIsReportedAsNotMoved(t *testing.T) {
	c := newTransferCast(t)
	untied := c.row(t, sheetConcept, "untied-sheet-"+c.s, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "body": "a sheet with no account",
	})
	selfSheet := c.sheet(t, "self-sheet", "self")
	c.eng.SetBeforeWriteHookSource("transfer-test", map[string][]memql.BeforeWriteHook{sheetConcept: {{
		Name: "keepsTheUntiedSheetsOwner", On: "update",
		Apply: func(ctx context.Context, payload map[string]any) error {
			if memql.BeforeWriteRowID(ctx) == untied {
				payload["ownerUserId"] = "v1:identity:user:" + c.leaver
			}
			return nil
		},
	}}})
	t.Cleanup(func() { c.eng.SetBeforeWriteHookSource("transfer-test", nil) })

	answer, err := c.transfer(t, c.eng, personCall(c.owner, componentAuth.RoleOwner))
	require.NoError(t, err)
	require.Equal(t, c.leaver, c.storedOwner(t, untied), "the premise: the automation kept the owner")
	require.Equal(t, c.heir, c.storedOwner(t, selfSheet))
	require.ElementsMatch(t, []transferRow{moved(sheetConcept, selfSheet)}, answer.Rows, "a row the automation kept was counted as moved")
	require.ElementsMatch(t, []transferRow{left(sheetConcept, untied, "owner_kept")}, answer.Skipped)
}

// A ROW OF A CONCEPT STAMPED AT BIRTH KEEPS ITS OWNER, AND THE OTHER ROWS MOVE.
// A badge is a kind a transfer moves until an app registers it
// (memql.RegisterOwnerStampedAtBirth). Registered, a whole-user transfer
// neither writes the leaver's badge nor lists it, as it lists no row of a kind
// it does not hand over, and goes on to move the leaver's other rows.
func TestARowStampedAtBirthKeepsItsOwnerWhileTheOtherRowsMove(t *testing.T) {
	c := newTransferCast(t)
	require.Contains(t, transferableConcepts(""), badgeConcept, "the premise: a badge is a kind a transfer moves")
	memql.RegisterOwnerStampedAtBirth(badgeConcept, "a badge is issued to one person, and stays theirs")
	t.Cleanup(func() { memql.UnregisterOwnerStampedAtBirth(badgeConcept) })
	selfSheet, selfBin := c.sheet(t, "self-sheet", "self"), c.bin(t, "self-bin", "self")
	selfBadge := c.row(t, badgeConcept, "self-badge-"+c.s, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "label": "the leaver's badge", "accountId": "self",
	})

	answer, err := c.transfer(t, c.eng, personCall(c.owner, componentAuth.RoleOwner))
	require.NoError(t, err)

	require.Equal(t, c.leaver, c.storedOwner(t, selfBadge), "a row stamped at birth was handed over")
	require.Equal(t, c.heir, c.storedOwner(t, selfSheet))
	require.Equal(t, c.heir, c.storedOwner(t, selfBin))
	require.Equal(t, 2, answer.Moved)
	require.ElementsMatch(t, []transferRow{moved(binConcept, selfBin), moved(sheetConcept, selfSheet)}, answer.Rows)
	require.Empty(t, answer.Skipped, "a row stamped at birth was listed as left")
}

// A SIGN-IN SESSION STAYS WITH THE PERSON IT SIGNS IN, and the other rows move.
// Its owner is not somebody who has it, but who its tokens answer for, so it is
// no more the heir's for the leaver having gone. Naming the kind hands it over
// no more than a whole-user transfer does.
func TestASessionStaysWithThePersonItSignsIn(t *testing.T) {
	c := newTransferCast(t)
	const sessionConcept = "v1:identity:authSession"
	leaver := "v1:identity:user:" + c.leaver
	selfSheet := c.sheet(t, "self-sheet", "self")
	session := c.row(t, sessionConcept, "self-session-"+c.s, map[string]any{
		"userId": leaver, "subject": leaver, "tokenHash": "hash-" + c.s, "source": "bff_exchange",
		"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})

	answer, err := c.transfer(t, c.eng, personCall(c.owner, componentAuth.RoleOwner))
	require.NoError(t, err)

	versions, err := c.db.NewSelect().Table("MemoryNodes").Where("id = ?", session).Count(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, versions, "the leaver's session was written by the transfer")
	require.Equal(t, c.heir, c.storedOwner(t, selfSheet))
	require.ElementsMatch(t, []transferRow{moved(sheetConcept, selfSheet)}, answer.Rows)
	require.Empty(t, answer.Skipped, "a session was listed as left")
	require.Empty(t, transferableConcepts(sessionConcept), "naming the kind hands sessions over")
}

// unplacedRuleEngine is the real engine with the rule for rows with no account
// in force for one row, leftover, as it is once the assignment job has judged a
// row that records no account (component/memql unplaced_rows_write.go). Asked
// about leftover, the rule's question answers memql.ErrUnplacedRowRefused, and
// a write onto it is refused with that error, as the engine refuses it to an
// owner-role person who is not the primary owner. Every other row, and the
// boundary's question, are the engine's own.
//
// THE RULE IS STOOD IN FOR, not put in force. It is in force on a node once
// that node's copy of the job's progress says so, and only the node's runner
// refreshes that copy, from a table every package's tests share in the
// database lane: planting progress there would put the rule in force for
// another package's engine, mid-run. component/memql's
// TestUnplacedRowWriteRefusalIsWhatTheWriteReturns runs the real rule on a
// schema of its own and holds the question to the write's own answer.
type unplacedRuleEngine struct {
	memql.IntegrationEngineAccess
	real     *memql.MemQLEngine
	leftover string
	asked    []string
}

func (u *unplacedRuleEngine) ClientBoundaryWriteRefusal(ctx context.Context, concept, id string, stored map[string]any) error {
	return u.real.ClientBoundaryWriteRefusal(ctx, concept, id, stored)
}

func (u *unplacedRuleEngine) UnplacedRowWriteRefusal(_ context.Context, _, id string) error {
	u.asked = append(u.asked, id)
	if id == u.leftover {
		return memql.ErrUnplacedRowRefused
	}
	return nil
}

func (u *unplacedRuleEngine) Execute(ctx context.Context, query string) (*memql.ExecuteResult, error) {
	if strings.HasPrefix(query, "insert(") && strings.Contains(query, u.leftover) {
		return nil, fmt.Errorf("engine: %w", memql.ErrUnplacedRowRefused)
	}
	return u.IntegrationEngineAccess.Execute(ctx, query)
}

// A ROW WITH NO ACCOUNT THE RULE REFUSES THE CALLER IS LEFT AND LISTED, with a
// reason of its own. Run by an owner-role person who is not the primary owner,
// a transfer meets the rule for rows with no account at every leftover of the
// leaver's, and without the rule's question it stopped at the first one: the
// rows before it moved and no audit entry was written. A row with no account
// the rule does not refuse moves as before.
func TestALeftoverTheRuleRefusesIsLeftAndListed(t *testing.T) {
	c := newTransferCast(t)
	selfSheet := c.sheet(t, "self-sheet", "self")
	leftover := c.row(t, binConcept, "leftover-"+c.s, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "name": "a bin no account holds",
	})
	untied := c.row(t, sheetConcept, "untied-sheet-"+c.s, map[string]any{
		"ownerUserId": "v1:identity:user:" + c.leaver, "body": "a sheet no account holds, written since the job looked",
	})
	engine := &unplacedRuleEngine{IntegrationEngineAccess: c.eng, real: c.eng, leftover: leftover}

	answer, err := c.transfer(t, engine, personCall(c.owner, componentAuth.RoleOwner))
	require.NoError(t, err, "the transfer stopped at a row with no account the rule refuses its caller")
	require.Contains(t, engine.asked, leftover, "the transfer never asked the rule about the leftover")

	require.Equal(t, c.leaver, c.storedOwner(t, leftover), "a row the rule refuses was written")
	require.Equal(t, c.heir, c.storedOwner(t, selfSheet))
	require.Equal(t, c.heir, c.storedOwner(t, untied))
	require.ElementsMatch(t, []transferRow{moved(sheetConcept, selfSheet), moved(sheetConcept, untied)}, answer.Rows)
	require.ElementsMatch(t, []transferRow{left(binConcept, leftover, "unplaced_row")}, answer.Skipped)

	entries := c.auditEntries(t)
	require.Len(t, entries, 1)
	require.Equal(t, "success", entries[0]["outcome"])
	detail, _ := entries[0]["detail"].(map[string]any)
	require.NotNil(t, detail)
	require.EqualValues(t, 2, detail["rowCount"])
	require.EqualValues(t, 1, detail["skippedCount"])
	require.EqualValues(t, 1, detail["unplacedCount"])
	require.EqualValues(t, 0, detail["keptCount"])
	require.Equal(t, "recorded under no account yet, so until it is placed in one only its owner and the primary owner may change it, "+
		"and the person who ran the transfer is neither", detail["skippedReason"])
}

// failingEngine is the real engine, but each statement starting with prefix
// fails with failWith instead of running. It answers the boundary's question
// as the engine does.
type failingEngine struct {
	memql.IntegrationEngineAccess
	real     *memql.MemQLEngine
	prefix   string
	failWith error
}

func (f *failingEngine) Execute(ctx context.Context, query string) (*memql.ExecuteResult, error) {
	if strings.HasPrefix(query, f.prefix) {
		return nil, f.failWith
	}
	return f.IntegrationEngineAccess.Execute(ctx, query)
}

func (f *failingEngine) ClientBoundaryWriteRefusal(ctx context.Context, concept, id string, stored map[string]any) error {
	return f.real.ClientBoundaryWriteRefusal(ctx, concept, id, stored)
}

// A FAILURE THAT IS NOT THE BOUNDARY'S STILL FAILS THE CALL, as it did before:
// only the boundary's answer, asked before the write, leaves a row behind. A
// write that fails after the question was answered is never taken for its
// refusal, even when it fails with the boundary's own error.
func TestAFailureThatIsNotTheBoundaryStillFails(t *testing.T) {
	for name, failure := range map[string]error{
		"another error":                        errors.New("the row store is not answering"),
		"the boundary's error, from the write": fmt.Errorf("guard: %w", memql.ErrOrganizationRowForbidden),
	} {
		t.Run(name, func(t *testing.T) {
			c := newTransferCast(t)
			dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.harborOwner)
			selfBin := c.bin(t, "self-bin", "self")
			c.sheet(t, "harbor-sheet", c.harbor)

			engine := &failingEngine{IntegrationEngineAccess: c.eng, real: c.eng, prefix: "insert(", failWith: failure}
			_, err := c.transfer(t, engine, personCall(c.owner, componentAuth.RoleOwner))
			require.ErrorIs(t, err, failure, "a failed write did not fail the call")
			require.Equal(t, c.leaver, c.storedOwner(t, selfBin))
			require.Empty(t, c.auditEntries(t), "a failed transfer wrote an audit entry, as it did not before")
		})
	}
}

// THE SENTENCE OF A TRANSFER WHOSE AUDIT ENTRY COULD NOT BE WRITTEN names what
// moved and what was left: the transfer stood, and that sentence is the only
// record of it.
func TestAFailedAuditEntrysSentenceNamesBothCounts(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.harborOwner)
	c.sheet(t, "self-sheet", "self")
	c.bin(t, "self-bin", "self")
	c.sheet(t, "harbor-sheet", c.harbor)

	engine := &failingEngine{IntegrationEngineAccess: c.eng, real: c.eng, prefix: "mutation createAuditEvent(", failWith: errors.New("the audit log is not answering")}
	_, err := c.transfer(t, engine, personCall(c.owner, componentAuth.RoleOwner))
	require.ErrorContains(t, err, "moved 2 row(s)")
	require.ErrorContains(t, err, "left 1 row(s) where they were")
}

// engineWithoutTheBoundary is the real engine reached through the integration
// surface alone, so it cannot be asked the boundary's question.
type engineWithoutTheBoundary struct{ memql.IntegrationEngineAccess }

// AN ENGINE THAT CANNOT BE ASKED IS ASKED NOTHING, and the transfer skips
// nothing: it writes every row, and the write the boundary refuses fails the
// call where it stands, as it did before the transfer asked.
func TestAnEngineThatCannotBeAskedSkipsNothing(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.harborOwner)
	harborSheet := c.sheet(t, "harbor-sheet", c.harbor)

	_, err := c.transfer(t, engineWithoutTheBoundary{c.eng}, personCall(c.owner, componentAuth.RoleOwner))
	require.ErrorIs(t, err, memql.ErrOrganizationRowForbidden, "the transfer skipped a row nobody refused before the write")
	require.ErrorContains(t, err, harborSheet)
	require.Equal(t, c.leaver, c.storedOwner(t, harborSheet))
}

// THE OPERATOR CREDENTIAL IS NOT JUDGED, so it skips nothing: the rows a
// cluster owner outside harbor left are the rows it moves.
func TestTheOperatorCredentialSkipsNothing(t *testing.T) {
	c := newTransferCast(t)
	dbtest.SeedClientAccount(t, c.db.DB, c.harbor, "Harbor "+c.s, c.harborOwner)
	c.sheet(t, "self-sheet", "self")
	harborSheet, harborBin := c.sheet(t, "harbor-sheet", c.harbor), c.bin(t, "harbor-bin", c.harbor)

	first, err := c.transfer(t, c.eng, personCall(c.owner, componentAuth.RoleOwner))
	require.NoError(t, err)
	require.ElementsMatch(t, []transferRow{
		left(binConcept, harborBin, "client_account"), left(sheetConcept, harborSheet, "client_account"),
	}, first.Skipped, "the premise: a cluster owner outside harbor leaves its rows")

	second, err := c.transfer(t, c.eng, operatorCredentialCall())
	require.NoError(t, err)
	require.Empty(t, second.Skipped, "the operator credential was refused by the boundary")
	require.ElementsMatch(t, []transferRow{moved(binConcept, harborBin), moved(sheetConcept, harborSheet)}, second.Rows)
	require.Equal(t, c.heir, c.storedOwner(t, harborSheet))
	require.Equal(t, c.heir, c.storedOwner(t, harborBin))
}
