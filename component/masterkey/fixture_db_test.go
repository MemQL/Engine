package masterkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/secret"
	"github.com/MemQL/Engine/core/common"
)

// fixture_db_test.go -- what the tests of this package share.
//
// Each test gets an instance of its own: the Engine's tables in a database that
// nobody else uses, because a pass reads every table there is, and keys made up
// for it. No message of a test shows a text that was compared, only where it
// stands: the values here are made up, the rule is not.

// instance is one test's instance.
type instance struct {
	t   *testing.T
	ctx context.Context
	dsn string
	db  *bun.DB
	// The key in use so far, the one that takes its place, and one that no node
	// holds.
	old, new, other string
	now             time.Time
	log             *lockedBuffer
	// said is what the nodes have said of themselves, oldest first.
	said []heard
	// kinds is what the services know of the kinds of records.
	kinds memorynodes.Registry
	// The kinds Invalidate was called for, and the server's processes behind the
	// maintenance sessions that were opened.
	mu          sync.Mutex
	invalidated []string
	sessions    []int64
}

// secretWords begins everything the tests seal, so that a log can be searched
// for it.
const secretWords = "words nobody may read"

func newInstance(t *testing.T) *instance {
	t.Helper()
	dsn := dbtest.EmptyDatabase(t, "replacing a master key")
	var base database.Database
	engineDB, err := database.NewTimescaleDBDatabase(common.ComponentName("masterkey-test"), database.WithDSN(dsn), base.WithLoggerWriter(io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	engineDB.Start(t.Context())
	select {
	case <-engineDB.Ready():
	case <-time.After(time.Minute):
		t.Fatal("the Engine's tables were not built within a minute")
	}
	if err := engineDB.MigrationError(); err != nil {
		t.Fatal(err)
	}
	engineDB.Stop(t.Context())

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)
	i := &instance{t: t, ctx: ctx, dsn: dsn, old: madeUpKey(t), new: madeUpKey(t), other: madeUpKey(t), now: time.Now().UTC(), log: &lockedBuffer{}}
	i.db = openPool(dsn)
	t.Cleanup(func() { _ = i.db.Close() })
	i.hold(i.new, i.old)
	// Chunks of a day, so that a few days of records make a few chunks, and none
	// that is compressed but by a test.
	i.exec(`SELECT set_chunk_time_interval('"MemoryNodes"', interval '1 day'), set_chunk_time_interval('"SecretMemoryNodes"', interval '1 day')`)
	i.exec(`SELECT remove_compression_policy('"MemoryNodes"')`)
	// Nor does the server's own vacuum come to one in the middle of a test. A chunk
	// is in use for as long as it is there.
	for _, table := range recordTables {
		i.exec(`ALTER TABLE ` + table + ` SET (autovacuum_enabled = false)`)
	}
	t.Cleanup(i.nothingSecretInTheLog)
	return i
}

func openPool(dsn string) *bun.DB {
	return bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
}

func madeUpKey(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(key)
}

// hold gives this process its two keys; an empty one is a key it does not hold.
func (i *instance) hold(first, second string) {
	i.t.Helper()
	i.t.Setenv(secret.EnvMasterKey, first)
	i.t.Setenv(secret.EnvSecondMasterKey, second)
}

// with runs do in a process that holds key alone.
func (i *instance) with(key string, do func()) {
	i.t.Helper()
	i.hold(key, "")
	defer i.hold(i.new, i.old)
	do()
}

// sealed is words, as the Engine seals them under key.
func (i *instance) sealed(key, words string) (value string) {
	i.t.Helper()
	i.with(key, func() {
		var err error
		if value, _, err = secret.Encrypt(secretWords + ": " + words); err != nil {
			i.t.Fatal(err)
		}
	})
	return value
}

var looksSealed = regexp.MustCompile(`[A-Za-z0-9+/]{55,}={0,2}`)

// opened is what key opens of values; an empty text is one it does not open.
func (i *instance) opened(key string, values []string) []string {
	i.t.Helper()
	words := make([]string, len(values))
	i.with(key, func() {
		for n, value := range values {
			words[n], _ = secret.Decrypt(value)
		}
	})
	return words
}

// sealedAgain is whether is is what was was, byte for byte, but for the values
// that the old key opened: the new key opens the same words in their places.
func (i *instance) sealedAgain(was, is string) bool {
	i.t.Helper()
	if len(was) != len(is) {
		return false
	}
	var before, after []string
	around := func(text string, values *[]string) string {
		return looksSealed.ReplaceAllStringFunc(text, func(value string) string {
			*values = append(*values, value)
			return "|"
		})
	}
	if around(was, &before) != around(is, &after) || len(before) != len(after) {
		return false
	}
	old, new := i.opened(i.old, before), i.opened(i.new, after)
	for n := range before {
		if old[n] == "" && before[n] != after[n] || old[n] != "" && old[n] != new[n] {
			return false
		}
	}
	return true
}

// holds is how many values in text the old key opens.
func (i *instance) holds(text string) int {
	i.t.Helper()
	keys, err := secret.NewReplacement()
	if err != nil {
		i.t.Fatal(err)
	}
	return keys.Holds(text)
}

func (i *instance) exec(query string, args ...any) {
	i.t.Helper()
	if _, err := i.db.ExecContext(i.ctx, query, args...); err != nil {
		i.t.Fatalf("a statement of the test failed: %v", said(err))
	}
}

// ask reads one row.
func (i *instance) ask(query string, args []any, into ...any) {
	i.t.Helper()
	if err := i.db.QueryRowContext(i.ctx, query, args...).Scan(into...); err != nil {
		i.t.Fatalf("a question of the test failed: %v", said(err))
	}
}

// day is a time on the day n days before today.
func (i *instance) day(n int, later time.Duration) time.Time {
	return i.now.Truncate(24*time.Hour).AddDate(0, 0, -n).Add(later)
}

// dayText is the first moment of that day, as the server writes it.
func (i *instance) dayText(n int) (text string) {
	i.t.Helper()
	i.ask(`SELECT ?::timestamptz::text`, []any{i.day(n, 0)}, &text)
	return text
}

// version is one stored version of a record. by is who wrote it.
type version struct {
	table, concept, id, by        string
	at                            time.Time
	payload, metadata, provenance string
}

// store writes a version, as an insert of the Engine leaves it.
func (i *instance) store(v version) {
	i.t.Helper()
	orElse := func(s, other string) string {
		if s == "" {
			return other
		}
		return s
	}
	i.exec(`INSERT INTO ? (id, "createdAt", "createdBy", concept, type, schema, payload, metadata, provenance)
		VALUES (?, ?, ?, ?, 'object', '{"$id": "a-schema"}', ?::jsonb, ?::jsonb, ?::jsonb)`,
		bun.Ident(orElse(v.table, "MemoryNodes")), v.id, v.at, orElse(v.by, "somebody"), orElse(v.concept, "v1:test:kept"),
		orElse(v.payload, `{}`), orElse(v.metadata, `{}`), orElse(v.provenance, `{"kind": "user"}`))
}

// compress compresses the chunk of table that the time at falls into.
func (i *instance) compress(table string, at time.Time) {
	i.t.Helper()
	i.exec(`SELECT compress_chunk(?)`, i.chunk(table, at))
}

// chunk is the name of the chunk of table that the time at falls into.
func (i *instance) chunk(table string, at time.Time) (name string) {
	i.t.Helper()
	i.ask(`SELECT format('%I.%I', chunk_schema, chunk_name) FROM timescaledb_information.chunks
		WHERE hypertable_name = ? AND range_start <= ? AND range_end > ?`, []any{table, at, at}, &name)
	return name
}

// recordColumns is every column of the two tables of records, and what tells
// one row of theirs from the others.
var recordColumns = []string{`"createdBy"`, "schema", "payload", "metadata", `"type"`, "concept", "provenance"}

const recordKey = `id || ' ' || "createdAt"::text`

// rows is the columns of every row of table, as text, by key.
func (i *instance) rows(table, key string, columns ...string) map[string]map[string]string {
	i.t.Helper()
	texts := make([]string, len(columns))
	for n, column := range columns {
		texts[n] = `coalesce((` + column + `)::text, 'NULL')`
	}
	rows, err := i.db.QueryContext(i.ctx, `SELECT `+key+`, `+strings.Join(texts, ", ")+` FROM `+table)
	if err != nil {
		i.t.Fatalf("read %s: %v", table, said(err))
	}
	defer rows.Close()
	out := map[string]map[string]string{}
	for rows.Next() {
		values := make([]string, len(columns)+1)
		into := make([]any, len(values))
		for n := range values {
			into[n] = &values[n]
		}
		if err := rows.Scan(into...); err != nil {
			i.t.Fatal(err)
		}
		if out[values[0]] != nil {
			i.t.Fatalf("%s: two rows are %s", table, values[0])
		}
		out[values[0]] = map[string]string{}
		for n, column := range columns {
			out[values[0]][column] = values[n+1]
		}
	}
	if err := rows.Err(); err != nil {
		i.t.Fatalf("read %s: %v", table, said(err))
	}
	return out
}

// onlySealedAgain compares a table with what it was: the old key opens nothing
// in it any more, the new key opens the same words in the same places, and
// everything around them, and in every other column, is what it was.
func (i *instance) onlySealedAgain(table string, before, after map[string]map[string]string) {
	i.t.Helper()
	if !slices.Equal(slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after))) {
		i.t.Errorf("%s holds other rows than before", table)
	}
	for key, was := range before {
		for column, text := range was {
			is := after[key][column]
			if n := i.holds(is); n > 0 {
				i.t.Errorf("%s, %s, %s: the old key still opens %d values", table, key, column, n)
			}
			if i.holds(text) == 0 {
				if is != text {
					i.t.Errorf("%s, %s, %s: it held nothing of the old key, and changed", table, key, column)
				}
				continue
			}
			if !i.sealedAgain(text, is) {
				i.t.Errorf("%s, %s, %s: it does not open to what it held, or something around it changed", table, key, column)
			}
		}
	}
}

// nothingLeft fails when the old key still opens anything in table.
func (i *instance) nothingLeft(table, key string, columns ...string) {
	i.t.Helper()
	var left []string
	for row, texts := range i.rows(table, key, columns...) {
		for column, text := range texts {
			if i.holds(text) > 0 {
				left = append(left, row+", "+column)
			}
		}
	}
	if len(left) > 0 {
		slices.Sort(left)
		i.t.Errorf("%s: the old key still opens something in %d places, the first being %s", table, len(left), left[0])
	}
}

// service is a node's service on this instance, which holds the two keys this
// process holds now.
func (i *instance) service() *Service {
	i.t.Helper()
	s, err := New(Options{
		DB:          i.pool,
		OpenSession: i.openSession(i.dsn),
		Concepts:    i.kinds,
		Invalidate: func(concept string) {
			i.mu.Lock()
			defer i.mu.Unlock()
			i.invalidated = append(i.invalidated, concept)
		},
		Logger: slog.New(slog.NewTextHandler(i.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		i.t.Fatal(err)
	}
	return s
}

func (i *instance) pool() *bun.DB { return i.db }

// openSession opens maintenance sessions like a node's, and notes the server's
// process behind each.
func (i *instance) openSession(dsn string) func(context.Context) (*sql.Conn, func(), error) {
	return func(ctx context.Context) (*sql.Conn, func(), error) {
		conn, done, err := database.OpenMaintenanceSessionDSN(ctx, dsn)
		if err != nil {
			return nil, nil, err
		}
		var pid int64
		if err := conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			done()
			return nil, nil, err
		}
		i.mu.Lock()
		defer i.mu.Unlock()
		i.sessions = append(i.sessions, pid)
		return conn, done, nil
	}
}

// role is a role of the server's, for this test alone, that owns nothing.
func (i *instance) role() string {
	i.t.Helper()
	role := "limited_" + strings.ReplaceAll(fmt.Sprint(time.Now().UnixNano()), "-", "")
	i.exec(`CREATE ROLE ` + role)
	i.t.Cleanup(func() { _, _ = i.db.ExecContext(context.Background(), `DROP OWNED BY `+role+`; DROP ROLE `+role) })
	return role
}

// as opens maintenance sessions with the rights of a role.
func (i *instance) as(role string) func(context.Context) (*sql.Conn, func(), error) {
	return func(ctx context.Context) (*sql.Conn, func(), error) {
		conn, done, err := i.openSession(i.dsn)(ctx)
		if err == nil {
			_, err = conn.ExecContext(ctx, `SET ROLE `+role)
		}
		return conn, done, err
	}
}

// cutSessions ends every maintenance session from the server's side, and
// answers how many there were.
func (i *instance) cutSessions() (n int) {
	i.t.Helper()
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, pid := range i.sessions {
		var ended bool
		i.ask(`SELECT coalesce(bool_or(pg_terminate_backend(pid)), false) FROM pg_stat_activity WHERE pid = ?`, []any{pid}, &ended)
		if ended {
			n++
		}
	}
	i.sessions = nil
	return n
}

// runner is a node's runner on this instance. seen is called at each step of its
// work. However busy this machine is, its transactions in a chunk end by their
// rows, and seen may take its time in one.
func (i *instance) runner(seen func(step, table, until string)) *Runner {
	i.t.Helper()
	r, err := i.service().NewRunner()
	if err != nil {
		i.t.Fatal(err)
	}
	r.watchEvery, r.chunkTime, r.chunkIdle, r.lookPause = 50*time.Millisecond, time.Minute, time.Minute, 10*time.Millisecond
	if seen != nil {
		r.seen = seen
	}
	return r
}

// chunksLocked is the locks that a transaction of a pass has, or waits for, on the
// chunk of its rows: those it has, and those it waits for.
const (
	chunksLocked = `SELECT relation FROM pg_locks WHERE mode = 'ShareRowExclusiveLock' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`
	chunksInHand = chunksLocked + ` AND granted`
	chunksWanted = chunksLocked + ` AND NOT granted`
)

// begin opens a replacement of the old key by the new one.
func (i *instance) begin() {
	i.t.Helper()
	keys, err := secret.NewReplacement()
	if err != nil {
		i.t.Fatal(err)
	}
	i.exec(`INSERT INTO master_key_replacement (from_mark, to_mark, started_by, started_at) VALUES (?, ?, 'somebody', clock_timestamp())`, keys.From(), keys.To())
}

// start is a start by an owner that nothing stands in the way of.
func (i *instance) start() {
	i.t.Helper()
	if err := i.service().Start(i.ctx, "somebody"); err != nil {
		i.t.Fatalf("the start says %v", err)
	}
}

// look has a runner look for work once. When there is some that nobody does,
// that is one pass, or the rest of one.
func (i *instance) look(r *Runner) {
	i.t.Helper()
	if err := r.look(i.ctx); err != nil {
		i.t.Fatalf("the work stopped: %v", err)
	}
}

// wake lets the next pass begin now, or the lease of a node that is gone run
// out.
func (i *instance) wake() {
	i.t.Helper()
	i.exec(`UPDATE master_key_replacement SET lease_until = '-infinity'`)
}

// later lets time go by. Every node in service has said the same again each
// minute, and no lease has lasted so long.
//
// The server's own clock cannot be set. So whatever it has given a time becomes as
// much older: the replacements, and what the nodes have said. Of that it keeps no
// more than the last hour, like the instance (component/node, the status
// history), and each node's last word.
func (i *instance) later(d time.Duration) {
	i.t.Helper()
	i.exec(`UPDATE master_key_replacement SET started_at = started_at - ?0, finished_at = finished_at - ?0, pass_started_at = pass_started_at - ?0, last_found_at = last_found_at - ?0, got_on_at = got_on_at - ?0`,
		bun.Safe(fmt.Sprintf("interval '%d milliseconds'", d.Milliseconds())))
	var now time.Time
	i.ask(`SELECT clock_timestamp()`, nil, &now)
	last := map[string]int{}
	for n, h := range i.said {
		last[h.id] = n
	}
	var said []heard
	for n, h := range i.said {
		h.at = h.at.Add(-d)
		if last[h.id] == n || now.Sub(h.at) < time.Hour {
			said = append(said, h)
		}
		if last[h.id] == n && h.health != "stopped" {
			for ago := min(d, time.Hour).Truncate(time.Minute); ago >= 0; ago -= time.Minute {
				said = append(said, heard{h.node, now.Add(-ago)})
			}
		}
	}
	i.said = nil
	i.exec(`DELETE FROM "MemoryNodes" WHERE concept = 'v1:cluster:node'`)
	for _, h := range said {
		i.hear(h)
	}
	i.wake()
}

// state is the open replacement's row.
type state struct {
	Pass          int
	Found, Sealed int64
	Place, HeldBy string
	Generation    int64
	Free          bool
}

func (i *instance) state() (s state) {
	i.t.Helper()
	i.ask(`SELECT pass, pass_found, sealed_again, coalesce(position_table, ''), coalesce(held_by, ''), generation, lease_until <= clock_timestamp()
		FROM master_key_replacement WHERE finished_at IS NULL`, nil, &s.Pass, &s.Found, &s.Sealed, &s.Place, &s.HeldBy, &s.Generation, &s.Free)
	return s
}

// ended is when the newest replacement ended. A zero time says that it is open.
func (i *instance) ended() (at time.Time) {
	i.t.Helper()
	i.ask(`SELECT coalesce(finished_at, '0001-01-01 00:00:00+00') FROM master_key_replacement ORDER BY id DESC LIMIT 1`, nil, &at)
	return at.UTC()
}

// named is the names that the replacements have kept, a kind and a record on a line.
func (i *instance) named() (names []string) {
	i.t.Helper()
	if err := i.db.NewRaw(`SELECT DISTINCT concept || ' ' || record FROM master_key_replaced_record ORDER BY 1`).Scan(i.ctx, &names); err != nil {
		i.t.Fatal(said(err))
	}
	return names
}

// waiting is how many sessions wait for a lock on this instance.
func (i *instance) waiting() (n int) {
	i.t.Helper()
	i.ask(`SELECT count(DISTINCT pid) FROM pg_locks JOIN pg_stat_activity USING (pid) WHERE NOT granted AND datname = current_database()`, nil, &n)
	return n
}

// countUpdates counts, from now on, every row that is updated in table.
func (i *instance) countUpdates(table string) {
	i.t.Helper()
	i.exec(`CREATE TABLE IF NOT EXISTS counted_updates (row_id text)`)
	i.exec(`CREATE OR REPLACE FUNCTION count_update() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN INSERT INTO counted_updates VALUES (concat_ws(' ', to_jsonb(NEW)->>'id', to_jsonb(NEW)->>'createdAt')); RETURN NEW; END $$`)
	i.exec(`CREATE TRIGGER counted AFTER UPDATE ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION count_update()`)
}

// updates is how often each row was updated since countUpdates.
func (i *instance) updates() map[string]int {
	i.t.Helper()
	out := map[string]int{}
	rows, err := i.db.QueryContext(i.ctx, `SELECT row_id, count(*) FROM counted_updates GROUP BY row_id`)
	if err != nil {
		i.t.Fatal(said(err))
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		var n int
		if err := rows.Scan(&row, &n); err != nil {
			i.t.Fatal(err)
		}
		out[row] = n
	}
	return out
}

// nothingSecretInTheLog runs after every test: no key, nothing that could be a
// sealed value, and nothing of what one holds.
func (i *instance) nothingSecretInTheLog() {
	log := i.log.String()
	for what, shown := range map[string]bool{
		"a key":                          strings.Contains(log, i.old) || strings.Contains(log, i.new),
		"something that could be sealed": looksSealed.MatchString(log),
		"what a value holds":             strings.Contains(log, secretWords),
	} {
		if shown {
			i.t.Errorf("the log shows %s", what)
		}
	}
}

// lockedBuffer is a log that two nodes can write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// arrives waits for something to come through a channel, or for its end.
func arrives[V any](t *testing.T, what string, from <-chan V) (v V) {
	t.Helper()
	select {
	case v = <-from:
	case <-time.After(30 * time.Second):
		t.Fatalf("waited 30 seconds for %s", what)
	}
	return v
}

// waitFor waits until something is so.
func waitFor(t *testing.T, what string, limit time.Duration, so func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !so(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("after %v: %s", limit, what)
		}
	}
}

// record is the payload of a record with one sealed value, and a number.
func record(sealed string, n int) string {
	return fmt.Sprintf(`{"value": %q, "n": %d}`, sealed, n)
}
