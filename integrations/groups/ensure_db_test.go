package groups

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
)

// beforeTelling is the log of an event bus, which says there what it is about to
// deliver: on the goroutine of whoever wrote, and before anybody has heard it.
type beforeTelling struct {
	topic string
	does  func()
}

func (b beforeTelling) Enabled(context.Context, slog.Level) bool { return true }
func (b beforeTelling) WithAttrs([]slog.Attr) slog.Handler       { return b }
func (b beforeTelling) WithGroup(string) slog.Handler            { return b }
func (b beforeTelling) Handle(_ context.Context, line slog.Record) error {
	line.Attrs(func(says slog.Attr) bool {
		if line.Message == "publishing event" && says.Key == "topic" && says.Value.String() == b.topic {
			b.does()
		}
		return true
	})
	return nil
}

// readsOf counts the statements that ask the database for one row.
type readsOf struct {
	row string
	atomic.Int64
}

func (r *readsOf) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }
func (r *readsOf) AfterQuery(_ context.Context, q *bun.QueryEvent) {
	if strings.Contains(q.Query, "'"+r.row+"'") {
		r.Add(1)
	}
}

// noAccountYet is an engine that was asked for the primary account before it was there,
// and keeps for a while that there is none. ask asks it again in the same way, and
// ensure has it give the account its group.
func noAccountYet(t *testing.T) (eng *memql.MemQLEngine, db *bun.DB, integration *Integration, ask func() int, ensure func() error) {
	t.Helper()
	eng, db = connectionLocalEngine(t, "the group of a new account")
	reads := &readsOf{row: "v1:accounts:account:self"}
	db.AddQueryHook(reads)
	ctx := SystemActorContext(context.Background())
	integration = New(setupDBEngine{eng}, nil)
	ask = func() int {
		rows, err := integration.store.rows(ctx, `query clientAccountById(accountId: "self")`)
		require.NoError(t, err)
		return len(rows)
	}
	ensure = func() error {
		_, err := integration.handleGroupEnsureForAccount(ctx, map[string]any{"accountId": "self"}, 0)
		return err
	}
	require.ErrorContains(t, ensure(), "self names no account")
	untilKept(t, reads, func() { require.Zero(t, ask()) })
	return eng, db, integration, ask, ensure
}

// untilKept asks until the engine answers from what it has kept, without a read.
func untilKept(t *testing.T, reads *readsOf, ask func()) {
	t.Helper()
	for tries := 0; ; tries++ {
		before := reads.Load()
		ask()
		if reads.Load() == before {
			return
		}
		require.Less(t, tries, 1000, "the answer is not kept")
		time.Sleep(time.Millisecond)
	}
}

func hasItsGroup(t *testing.T, integration *Integration) {
	t.Helper()
	group, err := integration.store.GroupByID(SystemActorContext(context.Background()), AccountGroupID("self"))
	require.NoError(t, err)
	require.NotNil(t, group)
	require.Equal(t, StatusActive, group.Status)
}

// makesTheAccount writes the primary account through one engine.
func makesTheAccount(t *testing.T, eng *memql.MemQLEngine) {
	t.Helper()
	_, err := eng.Execute(SystemActorContext(context.Background()), `mutation createClientAccount(accountId: "self", name: "Example")`)
	require.NoError(t, err)
}

// TestANewAccountGetsItsGroupAsSoonAsItIsAnnounced: whatever hears of the account finds
// it, by any question, also when this node was asked for it before it was there.
func TestANewAccountGetsItsGroupAsSoonAsItIsAnnounced(t *testing.T) {
	eng, _, integration, ask, ensure := noAccountYet(t)
	made := events.BuildTopicWithConcept(events.TopicGraphNodeCreated, "v1:accounts:account")
	var found []int
	var ensured []error
	bus := events.NewBus(events.WithLogger(slog.New(beforeTelling{made, func() { found, ensured = append(found, ask()), append(ensured, ensure()) }})))
	t.Cleanup(bus.Close)
	bus.Subscribe(made, func(events.Event) {})
	eng.SetEventBus(bus)
	makesTheAccount(t, eng)

	require.Equal(t, []int{1}, found, "what hears of the account is answered from before it")
	require.Len(t, ensured, 1)
	require.NoError(t, ensured[0])
	hasItsGroup(t, integration)
}

// TestAnAccountThatAnotherNodeMadeGetsItsGroup: this node hears of the account, and
// what it has kept from before is not gone yet.
func TestAnAccountThatAnotherNodeMadeGetsItsGroup(t *testing.T) {
	_, db, integration, ask, ensure := noAccountYet(t)
	anotherNodeMakesTheAccount(t, db)

	require.Zero(t, ask(), "the answer from before is kept")
	require.NoError(t, ensure())
	hasItsGroup(t, integration)
}

func anotherNodeMakesTheAccount(t *testing.T, db *bun.DB) {
	t.Helper()
	makesTheAccount(t, anotherNode(t, db))
}

// anotherNode is an engine of its own over the same graph.
func anotherNode(t *testing.T, db *bun.DB) *memql.MemQLEngine {
	t.Helper()
	other, err := memql.New(db)
	require.NoError(t, err)
	other.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	require.NoError(t, other.Init(memorynodes.DefaultRegistry()))
	return other
}

// TestAGroupFollowsTheAccountAsItIsNow: only an account that is there and active is given
// a group, and its own group is not archived while it is. What this node has kept from
// before another one wrote the account decides neither.
func TestAGroupFollowsTheAccountAsItIsNow(t *testing.T) {
	_, db, integration, ask, ensure := noAccountYet(t)
	anotherNodeMakesTheAccount(t, db)
	require.NoError(t, ensure())

	owner := callerCtx("owner", auth.RoleOwner)
	_, err := integration.handleGroupCreate(owner, map[string]any{"name": "Team", "accountId": "self"}, 0)
	require.NoError(t, err)
	_, err = integration.handleGroupArchive(owner, map[string]any{"groupId": AccountGroupID("self")}, 0)
	require.Equal(t, CodeGroupAccountActive, RefusalCode(err), "%v", err)
	hasItsGroup(t, integration)
	require.Zero(t, ask(), "the answer from before is kept")
}

// goesOnFor counts the groups of an account that are active and the active places in
// them, as they are stored: by the newest version of each row, in either spelling of the
// account.
func (w *boundaryWorld) goesOnFor(t *testing.T, account string) (counts [2]int) {
	t.Helper()
	for i, kind := range []string{"v1:identity:group", "v1:identity:groupMembership"} {
		require.NoError(t, w.db.QueryRowContext(context.Background(), `SELECT count(*) FROM (
			SELECT DISTINCT ON (id) payload FROM "MemoryNodes" WHERE concept = $1 ORDER BY id, "createdAt" DESC
		) newest WHERE payload->>'accountId' IN ($2, 'v1:accounts:account:' || $2) AND payload->>'status' = 'active'`, kind, account).Scan(&counts[i]))
	}
	return counts
}

// TestEveryGroupOfAnArchivedAccountEnds: the account's own, and each that its people have
// made in it, with every place in them, of which there are more than one answer has. The
// automation does it when it hears that the account is archived, and a node's start for an
// account that was archived before. The account ends on another node, and what this one has
// kept of it does not decide.
func TestEveryGroupOfAnArchivedAccountEnds(t *testing.T) {
	t.Setenv("MEMQL_MEMORY_ENGINE_MAX_RESULTS", "2")
	server, owner := SystemActorContext(context.Background()), as("client-owner", auth.Role("viewer"))
	for how, ends := range map[string]func(*testing.T, *boundaryWorld){
		"by the call of the automation": func(t *testing.T, w *boundaryWorld) {
			res, err := w.eng.Execute(server, `builtin groupArchiveForAccount(accountId: "v1:accounts:account:client")`)
			require.NoError(t, err)
			rows := memql.MaterializeRows(res)
			require.Len(t, rows, 1)
			require.Equal(t, []any{"client", 4.0, 6.0}, []any{rows[0]["accountId"], rows[0]["groupsArchived"], rows[0]["membershipsRemoved"]})
		},
		"at a node's start": func(t *testing.T, w *boundaryWorld) {
			t.Cleanup(func() { _ = w.eng.SeedMaterializer().Stop(context.Background()) })
			require.NoError(t, w.eng.SeedMaterializer().Start(context.Background()))
		},
	} {
		t.Run(how, func(t *testing.T) {
			w := newBoundaryWorld(t)
			require.NoError(t, w.eng.RegisterIntegration(w.i))
			w.exec(t, `insert("v1:accounts:account", id="other", payload={"name":"Other", "ownerUserId":"client-owner", "status":"active", "domainStatus":"unverified"})`)
			for name, account := range map[string]string{"Board": "client", "Press": "client", "Theirs": "other"} {
				_, err := w.i.handleGroupCreate(owner, map[string]any{"name": name, "accountId": account}, 0)
				require.NoError(t, err)
			}
			for _, somebody := range []string{"client-owner", "member", "lead"} {
				w.member(t, "client-team", somebody, nil)
			}
			require.Equal(t, [2]int{4, 6}, w.goesOnFor(t, "client"))
			theirs := w.goesOnFor(t, "other")

			reads := &readsOf{row: "v1:accounts:account:client"}
			w.graph.AddQueryHook(reads)
			kept := func() string {
				rows, err := w.i.store.rows(server, `query clientAccountById(accountId: "client")`)
				require.NoError(t, err)
				require.Len(t, rows, 1)
				return rowString(rows[0], "status")
			}
			untilKept(t, reads, func() { kept() })
			_, err := anotherNode(t, w.graph).Execute(server, `mutation archiveClientAccount(accountId: "client")`)
			require.NoError(t, err)
			require.Equal(t, StatusActive, kept(), "the answer from before is kept")

			ends(t, w)
			require.Zero(t, w.goesOnFor(t, "client"), "groups and places")
			goesOn := w.goesOnFor(t, "other")
			require.True(t, theirs[0] > 0 && goesOn[0] >= theirs[0] && goesOn[1] >= theirs[1], "another account's groups and places: %v, now %v", theirs, goesOn)
		})
	}
}
