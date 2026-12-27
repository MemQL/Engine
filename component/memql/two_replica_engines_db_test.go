package memql

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

// twoReplicaEngines is two engines, as two replicas of one installation, over
// a store of their own: a schema made for the test from the engine's own
// migrations, its two row tables made hypertables as an engine's start makes
// them, reached through two connection pools. Nothing another test writes is
// in it, so a test may count every row or name the whole set of people; each
// engine keeps its own caches, so what one replica changes the other has to
// read from the rows. Both engines are quiet (newQuietEngineOn), and their
// caches close when the test ends.
func twoReplicaEngines(t *testing.T) (*MemQLEngine, *MemQLEngine, *bun.DB, *bun.DB, context.Context) {
	t.Helper()
	_, admin, ctx := sharedReadMergeEngine(t)
	schema := fmt.Sprintf("replicas_%d", time.Now().UnixNano())
	_, err := admin.ExecContext(ctx, `CREATE SCHEMA ?`, bun.Ident(schema))
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), `DROP SCHEMA ? CASCADE`, bun.Ident(schema)) })
	open := func() *bun.DB {
		// The driver waits ten seconds for an answer and five for a connection, and a
		// decision that cannot read the store says no. A busy machine may take longer.
		db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()), pgdriver.WithConnParams(map[string]any{"search_path": schema}),
			pgdriver.WithReadTimeout(time.Minute), pgdriver.WithDialTimeout(time.Minute))), pgdialect.New())
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	db, other := open(), open()
	migrations, err := filepath.Glob("../database/memory-nodes/migrations/*.up.sql")
	require.NoError(t, err)
	require.NotEmpty(t, migrations)
	sort.Strings(migrations)
	for _, path := range migrations {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, string(raw))
		require.NoError(t, err, "migration %s", filepath.Base(path))
	}
	for _, convert := range []string{
		`SELECT public.create_hypertable('"MemoryNodes"'::regclass, 'createdAt', create_default_indexes => FALSE)`,
		`SELECT public.create_hypertable('"SecretMemoryNodes"'::regclass, 'createdAt')`,
	} {
		_, err = db.ExecContext(ctx, convert)
		require.NoError(t, err)
	}
	engine := func(db *bun.DB) *MemQLEngine {
		e := newQuietEngineOn(t, db)
		require.NoError(t, bootPrivateEngine(e, memorynodes.DefaultRegistry()))
		return e
	}
	a, b := engine(db), engine(other)
	if castHasTwoOwners {
		castsWithTwoOwners = append(castsWithTwoOwners, a)
	}
	return a, b, db, other, clusterOwnerCtx("replica-owner")
}

// THE ACCOUNT FIXTURES the account and client-boundary tests share, over the two
// replicas above.

// seedSelfAccount stores the primary account row directly, naming owner, or
// nobody when owner is "".
func seedSelfAccount(t *testing.T, e *MemQLEngine, owner string) {
	t.Helper()
	payload := map[string]any{"name": "Primary", "status": "active", "domainStatus": "unverified"}
	if owner != "" {
		payload["ownerUserId"] = owner
	}
	seedAuthorityFixture(t, e, conceptAccount, "self", payload)
}

// hierarchyOnTwoEngines is the hierarchy fixture written through the first of
// two replicas over one store of their own. The primary account is left to the
// test.
func hierarchyOnTwoEngines(t *testing.T) (*MemQLEngine, *MemQLEngine, string) {
	t.Helper()
	e, other, _, _, _ := twoReplicaEngines(t)
	_, revision := seedHierarchy(t, e)
	return e, other, revision
}

// boundaryFixture is hierarchyOnTwoEngines with a primary account naming
// primary-owner.
func boundaryFixture(t *testing.T) (*MemQLEngine, *MemQLEngine, string) {
	t.Helper()
	e, other, revision := hierarchyOnTwoEngines(t)
	seedSelfAccount(t, e, "primary-owner")
	seedCastOwner(t, e)
	return e, other, revision
}

// blindTo fails every statement of one database handle that names one of these.
type blindTo struct {
	names []string
	while atomic.Bool
	hit   atomic.Int64
}

func (b *blindTo) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	for _, name := range b.names {
		if b.while.Load() && strings.Contains(q.Query, name) {
			b.hit.Add(1)
			gone, cancel := context.WithCancel(ctx)
			cancel()
			return gone
		}
	}
	return ctx
}

func (*blindTo) AfterQuery(context.Context, *bun.QueryEvent) {}

func boundaryState(t *testing.T, e *MemQLEngine, account string) *accountAccessState {
	t.Helper()
	s, err := loadAccountAccess(context.Background(), e.database(), account)
	require.NoError(t, err)
	return s
}

func membershipPayload(t *testing.T, e *MemQLEngine, groupID, userID string) (map[string]any, bool) {
	t.Helper()
	row, found, err := authorityRow(context.Background(), e.database(), conceptIdentityGroupMembership, groupID+"-"+userID)
	require.NoError(t, err)
	return accountRowPayload(row), found
}

func boundaryMembershipVersions(t *testing.T, e *MemQLEngine, groupID, userID string) int {
	t.Helper()
	var n int
	require.NoError(t, e.database().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept = ? AND id IN (?, ?)`,
		conceptIdentityGroupMembership, groupID+"-"+userID, conceptIdentityGroupMembership+":"+groupID+"-"+userID).Scan(context.Background(), &n))
	return n
}

func allRowVersions(t *testing.T, e *MemQLEngine) int {
	t.Helper()
	var n int
	require.NoError(t, e.database().NewRaw(`SELECT count(*) FROM "MemoryNodes"`).Scan(context.Background(), &n))
	return n
}

// plantClientMembership stores a membership row of acct-client directly, the
// way somebody outside the account (or the account, long ago) left it: origin
// added, no approval. role "" stores no role at all.
func plantClientMembership(t *testing.T, e *MemQLEngine, userID, status, role string) {
	t.Helper()
	payload := map[string]any{
		"groupId": conceptIdentityGroup + ":acct-client", "userId": conceptIdentityUser + ":" + userID, "accountId": conceptAccount + ":client",
		"ownerUserId": "", "origin": "added", "status": status, "addedBy": "primary-owner",
	}
	if role != "" {
		payload["organizationRole"] = role
	}
	seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-client-"+userID, payload)
}

// TestTwoReplicasShareOneStoreOfTheirOwn: what one replica writes the other
// reads, and the store holds nothing the process's other tests wrote.
func TestTwoReplicasShareOneStoreOfTheirOwn(t *testing.T) {
	first, second, db, other, ctx := twoReplicaEngines(t)
	var rows int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM "MemoryNodes"`).Scan(&rows))
	require.Zero(t, rows, "a new store starts empty")

	runMutation(t, ctx, first, "createNode", map[string]any{"id": "replica-a", "nodeType": "bff", "address": "replica:50051", "health": "healthy"})
	require.NoError(t, other.QueryRowContext(ctx, `SELECT count(*) FROM "MemoryNodes" WHERE id = 'v1:cluster:node:replica-a'`).Scan(&rows))
	require.Equal(t, 1, rows, "the second pool reads what the first wrote")
	row, found, err := authorityRow(ctx, second.database(), "v1:cluster:node", "replica-a")
	require.NoError(t, err)
	require.True(t, found, "the second replica reads the row the first wrote")
	require.Equal(t, "v1:cluster:node", row.Concept)

	var hypertables int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM timescaledb_information.hypertables WHERE hypertable_schema = current_schema()`).Scan(&hypertables))
	require.Equal(t, 2, hypertables, "both row tables are hypertables, as an engine's start makes them")
}
