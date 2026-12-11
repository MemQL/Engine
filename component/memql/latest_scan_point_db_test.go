package memql

// latest_scan_point_db_test.go -- a read whose filter pins ONE row id is
// scanned through public.memql_latest_node, and returns exactly what the
// latest-key enumeration returns for it (latest_scan_point.go).
//
// HOW THE TWO PATHS ARE COMPARED. A read spelled `id == X` takes the function;
// the same read spelled `id in [X]` keeps the latest-key enumeration, because
// a membership is left on that path on purpose. So each case reads both
// spellings, holds both to rows written out by hand, and holds each to its own
// scan statement. Nothing in production is switched off to make the
// comparison.
//
// HOW A SCAN IS RECOGNISED. The engine sends its statements with their values
// inlined, so the statements of one read that name the row id are, in order,
// the scan and then (only when the scan returned a candidate) the true-latest
// recheck in latestMatchingNodes. A read the filter refuses therefore issues
// ONE such statement: that is what shows the refusal happened in SQL, on the
// row the function returned, and not in a later check.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

// statementLog collects the statements issued under the context that carries
// it. It rides the context rather than the hook, so one hook per pool serves
// every test and two reads never share a log.
type statementLog struct {
	mu         sync.Mutex
	statements []string
}

type statementLogKey struct{}

type statementLogHook struct{}

func (statementLogHook) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	return ctx
}

func (statementLogHook) AfterQuery(ctx context.Context, event *bun.QueryEvent) {
	log, _ := ctx.Value(statementLogKey{}).(*statementLog)
	if log == nil || event.Err != nil {
		return
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	log.statements = append(log.statements, event.Query)
}

var statementLogPools sync.Map // *bun.DB -> struct{}

// logStatements installs the statement log's hook on db, once per pool.
func logStatements(db *bun.DB) {
	if _, installed := statementLogPools.LoadOrStore(db, struct{}{}); !installed {
		db.AddQueryHook(statementLogHook{})
	}
}

// readNaming executes query fresh (no result cache on either side of it) and
// returns its result with the statements that name id, in the order issued.
func readNaming(t *testing.T, eng *MemQLEngine, ctx context.Context, id, query string) (*ExecuteResult, []string) {
	t.Helper()
	log := &statementLog{}
	result, err := eng.Execute(context.WithValue(ContextWithFreshRead(ctx), statementLogKey{}, log), query)
	require.NoError(t, err, "read %s", query)
	log.mu.Lock()
	defer log.mu.Unlock()
	var naming []string
	for _, statement := range log.statements {
		if strings.Contains(statement, "'"+id+"'") {
			naming = append(naming, statement)
		}
	}
	return result, naming
}

// requireFunctionScan holds a read's scan to the function: it reads the one id
// through public.memql_latest_node, at asOf when the read has one, and names
// neither row table itself, which is what leaves the statement nothing to plan
// per chunk.
func requireFunctionScan(t *testing.T, statements []string, id, asOf string) {
	t.Helper()
	require.NotEmpty(t, statements, "the read issued no statement naming %s", id)
	scan := statements[0]
	at := "NULL"
	if asOf != "" {
		at = "'" + asOf + "'"
	}
	require.Contains(t, scan, "FROM public.memql_latest_node('"+id+"'::text, "+at+"::timestamptz) AS mn",
		"a read pinned to one row id must scan through the latest-node function")
	require.NotContains(t, scan, `"MemoryNodes"`, "the scan statement itself must name no hypertable")
}

// requireLatestKeyScan holds a read's scan to the latest-key enumeration.
func requireLatestKeyScan(t *testing.T, statements []string) {
	t.Helper()
	require.NotEmpty(t, statements, "the read issued no statement naming its id")
	require.Contains(t, statements[0], "latest_keys", "this read must keep the latest-key enumeration")
	require.NotContains(t, statements[0], "memql_latest_node", "this read must not scan through the latest-node function")
}

// pointPlanFixture is an engine over a private schema whose "MemoryNodes" is a
// hypertable of one-day chunks carrying every index the migrations build,
// planned at production's settings. Its rows are one owner's, read by that
// owner by id: the read a caller really makes.
type pointPlanFixture struct {
	eng    *MemQLEngine
	db     *bun.DB
	reader context.Context
	schema string
	chunks int
	// busy is written fifty times on every full day and once on the newest;
	// old was written once, on the oldest day; absent was never written.
	busy, old, absent string
	busyVersions      int
}

// pointPlanOwner owns every row of the fixture.
const pointPlanOwner = "point-plan-owner"

// pointPlanConcept is the concept every row of the fixture is written under.
const pointPlanConcept = "v1:probe:row"

// newPointPlanFixture lays out `days` full days and a quiet newest one. Each
// full day holds the busy row's fifty versions and `rows` other rows written
// `versions` times each. The ids are as long as an installation's, which is
// what makes an index led by the id a taller tree than the createdAt one, and
// the newest day holds a handful of rows: the two conditions under which a
// newest-version read walks a whole chunk (newest_version_by_id_plan_db_test.go).
func newPointPlanFixture(t *testing.T, days, rows, versions int) pointPlanFixture {
	t.Helper()
	_, admin, ctx := sharedReadMergeEngine(t)
	var timescale bool
	require.NoError(t, admin.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname='timescaledb')`).Scan(&timescale))
	if !timescale {
		t.Skip("requires TimescaleDB chunk planning")
	}
	schema := fmt.Sprintf("pointplan_%d", time.Now().UnixNano())
	_, err := admin.ExecContext(ctx, `CREATE SCHEMA ?`, bun.Ident(schema))
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), `DROP SCHEMA ? CASCADE`, bun.Ident(schema)) })
	db := bun.NewDB(pointPlanPool(schema, nil), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	long := strings.Repeat("0123456789abcdef", 6)
	f := pointPlanFixture{db: db, schema: schema, chunks: days + 1, busyVersions: days*50 + 1, reader: rowAuthzCallerCtx(pointPlanOwner),
		busy: pointPlanConcept + ":busy-" + long, old: pointPlanConcept + ":old-" + long, absent: pointPlanConcept + ":absent-" + long}
	const first = `TIMESTAMPTZ '2026-01-01'`
	const owner = `'ownerUserId','v1:identity:user:` + pointPlanOwner + `'`
	for _, statement := range []string{
		`CREATE TABLE "MemoryNodes" (LIKE public."MemoryNodes" INCLUDING ALL)`,
		`SELECT public.create_hypertable('"MemoryNodes"','createdAt',chunk_time_interval=>interval '1 day')`,
		fmt.Sprintf(`INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",schema,payload)
         SELECT '%s:row-'||r||'-%s','%s',%s+d*interval '1 day'+r*interval '5 minutes'+v*interval '1 second','fixture','{}',
           jsonb_build_object(%s,'rev',v,'detail',repeat(md5(v::text),20))
         FROM generate_series(0,%d) d CROSS JOIN generate_series(1,%d) r CROSS JOIN generate_series(1,%d) v`,
			pointPlanConcept, long, pointPlanConcept, first, owner, days-1, rows, versions),
		fmt.Sprintf(`INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",schema,payload)
         SELECT '%s','%s',%s+d*interval '1 day'+interval '20 hours'+v*interval '1 minute','fixture','{}',
           jsonb_build_object(%s,'rev',d*50+v,'detail',repeat(md5(v::text),20))
         FROM generate_series(0,%d) d CROSS JOIN generate_series(1,50) v`, f.busy, pointPlanConcept, first, owner, days-1),
		fmt.Sprintf(`INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",schema,payload)
         VALUES ('%s','%s',%s+interval '1 second','fixture','{}',jsonb_build_object(%s,'rev',1))`, f.old, pointPlanConcept, first, owner),
		fmt.Sprintf(`INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",schema,payload)
         SELECT '%s:quiet-'||r,'%s',%s+%d*interval '1 day'+r*interval '1 minute','fixture','{}',jsonb_build_object(%s)
         FROM generate_series(1,10) r`, pointPlanConcept, pointPlanConcept, first, days, owner),
		fmt.Sprintf(`INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",schema,payload)
         VALUES ('%s','%s',%s+%d*interval '1 day'+interval '1 hour','fixture','{}',jsonb_build_object(%s,'rev',%d))`, f.busy, pointPlanConcept, first, days, owner, f.busyVersions),
		`VACUUM ANALYZE "MemoryNodes"`,
	} {
		_, err := db.ExecContext(ctx, statement)
		require.NoError(t, err, statement)
	}
	var chunks int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM timescaledb_information.chunks WHERE hypertable_schema=? AND hypertable_name='MemoryNodes'`, schema).Scan(&chunks))
	require.Equal(t, f.chunks, chunks)
	f.eng, err = New(db)
	require.NoError(t, err)
	t.Cleanup(f.eng.cache.close)
	require.NoError(t, bootPrivateEngine(f.eng, memorynodes.DefaultRegistry()))
	logStatements(db)
	return f
}

// pointPlanPool opens a pool on the fixture's schema at production's planner
// settings, with any further session settings a case needs.
func pointPlanPool(schema string, settings map[string]any) *sql.DB {
	params := map[string]any{"search_path": schema, "random_page_cost": "4", "effective_cache_size": "3GB", "work_mem": "8MB"}
	for name, value := range settings {
		params[name] = value
	}
	return sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()), pgdriver.WithConnParams(params)))
}

// pointPlanCost is what one statement cost to plan and run, as EXPLAIN reports
// it on one connection.
type pointPlanCost struct {
	planningMS, executionMS float64
	// buffers is every shared buffer the statement touched: while it was
	// planned, and while it ran, whatever it called included.
	buffers float64
	// chunks is how many chunk relations its plan names.
	chunks int
}

func explainPointPlan(t *testing.T, conn *sql.Conn, statement string) pointPlanCost {
	t.Helper()
	var raw []byte
	require.NoError(t, conn.QueryRowContext(context.Background(), "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+statement).Scan(&raw))
	var results []struct {
		Plan            map[string]any
		PlanningBuffers map[string]float64 `json:"Planning"`
		Planning        float64            `json:"Planning Time"`
		Execution       float64            `json:"Execution Time"`
	}
	require.NoError(t, json.Unmarshal(raw, &results))
	result := results[0]
	cost := pointPlanCost{planningMS: result.Planning, executionMS: result.Execution}
	for _, counter := range []string{"Shared Hit Blocks", "Shared Read Blocks"} {
		cost.buffers += result.PlanningBuffers[counter]
		if blocks, ok := result.Plan[counter].(float64); ok {
			cost.buffers += blocks
		}
	}
	chunks := map[string]bool{}
	var walk func(map[string]any)
	walk = func(plan map[string]any) {
		if relation, _ := plan["Relation Name"].(string); strings.Contains(relation, "_chunk") {
			chunks[relation] = true
		}
		children, _ := plan["Plans"].([]any)
		for _, child := range children {
			walk(child.(map[string]any))
		}
	}
	walk(result.Plan)
	cost.chunks = len(chunks)
	return cost
}

// measurePointPlan explains statement once on a NEW connection (nothing
// cached: what a pool pays each time it opens one) and then repeatedly on that
// connection, returning the first cost and the median of the rest.
func (f pointPlanFixture) measurePointPlan(t *testing.T, statement string, settings map[string]any) (first, reused pointPlanCost) {
	t.Helper()
	// A pool hands back the connection it just released; a pool of its own is
	// the only way to be sure this connection has planned nothing yet.
	pool := pointPlanPool(f.schema, settings)
	defer pool.Close()
	conn, err := pool.Conn(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	first = explainPointPlan(t, conn, statement)
	const runs = 21
	costs := make([]pointPlanCost, 0, runs)
	for n := 0; n < runs; n++ {
		costs = append(costs, explainPointPlan(t, conn, statement))
	}
	sort.Slice(costs, func(i, j int) bool {
		return costs[i].planningMS+costs[i].executionMS < costs[j].planningMS+costs[j].executionMS
	})
	return first, costs[runs/2]
}

// byIDQuery is the read of one row by its id: probeRowById, which pins the
// read to the row, or the one-member list that keeps the latest-key
// enumeration.
func (f pointPlanFixture) byIDQuery(id string, listed bool) string {
	if listed {
		return fmt.Sprintf(`concept==%s && id in [%q]`, pointPlanConcept, id)
	}
	return fmt.Sprintf(`query probeRowById(rowId: %s)`, langparser.QuoteString(strings.TrimPrefix(id, pointPlanConcept+":")))
}

// byID makes that read as the rows' owner and returns its scan statement.
func (f pointPlanFixture) byID(t *testing.T, id string, listed bool) (*ExecuteResult, string) {
	t.Helper()
	result, statements := readNaming(t, f.eng, f.reader, id, f.byIDQuery(id, listed))
	if listed {
		requireLatestKeyScan(t, statements)
	} else {
		requireFunctionScan(t, statements, id, "")
	}
	return result, statements[0]
}

// latestNodeKeyRead is the first statement of public.memql_latest_node as the
// database holds it: the read that finds the newest instant of one id, with
// the function's two arguments as $1 and $2. Taken from the installed
// function, so the plan below is the plan of what runs and not of a copy.
func latestNodeKeyRead(t *testing.T, db *bun.DB) string {
	t.Helper()
	var body string
	require.NoError(t, db.QueryRowContext(context.Background(),
		`SELECT prosrc FROM pg_proc WHERE oid='public.memql_latest_node(text,timestamptz)'::regprocedure`).Scan(&body))
	const opens, closes = `SELECT "createdAt" INTO newest_at`, `LIMIT 1;`
	start := strings.Index(body, opens)
	require.GreaterOrEqual(t, start, 0, "the function does not open with its key read; this test must be taught its text")
	end := strings.Index(body[start:], closes)
	require.Greater(t, end, 0, "the key read does not end at LIMIT 1")
	read := strings.Replace(body[start:start+end+len(closes)-1], " INTO newest_at", "", 1)
	read = regexp.MustCompile(`\bwanted_id\b`).ReplaceAllString(read, "$$1")
	read = regexp.MustCompile(`\bas_of\b`).ReplaceAllString(read, "$$2")
	require.Contains(t, read, "$1")
	require.Contains(t, read, "$2")
	return read
}

// THE FUNCTION'S KEY READ IS A NEWEST-VERSION READ OF ONE ID, AND IS HELD TO
// WHAT THE ENGINE'S OTHER ONES ARE (newest_version_by_id_plan_db_test.go).
// ORDER BY "createdAt" DESC LIMIT 1 becomes TimescaleDB's ordered walk of the
// chunks, costed by its first chunk alone, and for a row about to be created
// that walk reads a whole chunk through its createdAt index. The function runs
// for every read of one row, for ids that have no version anywhere and for
// rows last written long ago, with a plan made once for every id. So that plan
// must not depend on ordered append, must probe every chunk through an index
// the id leads, and must read no other row's version, whichever way ordered
// append is set and whatever the newest chunk holds.
func TestTheLatestNodeFunctionProbesEveryChunkByItsId(t *testing.T) {
	for _, layout := range []struct {
		name       string
		busyNewest bool
	}{
		{"a quiet newest day", false},
		{"a newest day a few rows dominate, never vacuumed or analyzed", true},
	} {
		t.Run(layout.name, func(t *testing.T) {
			f := newPointPlanFixture(t, 4, 40, 250)
			ctx := context.Background()
			hot := pointPlanConcept + ":hot-" + strings.Repeat("fedcba9876543210", 6)
			if layout.busyNewest {
				// After the fixture's VACUUM ANALYZE, on its newest day: three
				// rows written two thousand times each.
				_, err := f.db.ExecContext(ctx, fmt.Sprintf(`INSERT INTO "MemoryNodes" (id,concept,"createdAt","createdBy",schema,payload)
					SELECT '%s'||'-'||r,'%s',TIMESTAMPTZ '2026-01-01'+4*interval '1 day'+interval '2 hours'+r*interval '1 hour'+v*interval '1 second','fixture','{}',
					  jsonb_build_object('ownerUserId','v1:identity:user:%s','rev',v)
					FROM generate_series(1,3) r CROSS JOIN generate_series(1,2000) v`, hot, pointPlanConcept, pointPlanOwner))
				require.NoError(t, err)
			}
			key := latestNodeKeyRead(t, f.db)
			ids := map[string]string{"an id nothing was written under": f.absent, "a row written once, on the oldest day": f.old, "a row written every day": f.busy}
			if layout.busyNewest {
				ids["a row written two thousand times on the newest day"] = hot + "-1"
			}
			shapes := map[string]string{}
			for _, orderedAppend := range []string{"on", "off"} {
				pool := pointPlanPool(f.schema, map[string]any{"timescaledb.enable_ordered_append": orderedAppend, "plan_cache_mode": "force_generic_plan"})
				conn, err := pool.Conn(ctx)
				require.NoError(t, err)
				_, err = conn.ExecContext(ctx, `PREPARE point_key(text, timestamptz) AS `+key)
				require.NoError(t, err, key)
				for name, id := range ids {
					var raw []byte
					require.NoError(t, conn.QueryRowContext(ctx, fmt.Sprintf(`EXPLAIN (ANALYZE, FORMAT JSON) EXECUTE point_key('%s', NULL)`, id)).Scan(&raw))
					plan := parseNewestByIDPlan(t, raw)
					require.False(t, plan.orderedChunkWalk, "%s, ordered append %s: an ordered chunk walk costs only its first chunk: %s", name, orderedAppend, plan.raw)
					require.Equal(t, f.chunks, plan.chunkScans, "%s, ordered append %s: every chunk is probed once: %s", name, orderedAppend, plan.raw)
					require.Empty(t, plan.unprobed, "%s, ordered append %s: every chunk must be read through an index that finds the id: %s", name, orderedAppend, plan.raw)
					require.Zero(t, plan.discarded, "%s, ordered append %s: no version of another row may be read and thrown away: %s", name, orderedAppend, plan.raw)
				}
				rows, err := conn.QueryContext(ctx, `EXPLAIN (COSTS OFF) EXECUTE point_key('absent', NULL)`)
				require.NoError(t, err)
				var lines []string
				for rows.Next() {
					var line string
					require.NoError(t, rows.Scan(&line))
					lines = append(lines, line)
				}
				require.NoError(t, rows.Err())
				require.NoError(t, rows.Close())
				shapes[orderedAppend] = strings.Join(lines, "\n")
				require.NoError(t, conn.Close())
				require.NoError(t, pool.Close())
			}
			require.Equal(t, shapes["off"], shapes["on"], "the plan must not change with ordered append")
		})
	}
}
