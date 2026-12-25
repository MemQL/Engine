package masterkey

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/database/dbtest"
)

// settings_db_test.go -- that no setting of the database keeps rows from a pass or a look
// without a word. TimescaleDB packs the rows of a chunk, and with some of its settings the
// server leaves all the packed ones out of what it answers, as if they were not there.

// packedLetters makes app_letters with a chunk that is packed, one that has an open row
// beside its packed ones, and an open one. It answers how many rows there are, and the old
// key opens something in each.
func (i *instance) packedLetters() (rows int) {
	i.t.Helper()
	i.letters(true)
	store := func(days ...int) {
		for _, day := range days {
			i.exec(`INSERT INTO app_letters VALUES (?, ?)`, i.day(day, 0), i.sealed(i.old, "a letter"))
			rows++
		}
	}
	store(5, 5, 4, 4, 3)
	i.compress("app_letters", i.day(5, 0))
	i.compress("app_letters", i.day(4, 0))
	store(4)
	return rows
}

// restore has somebody begin to restore the database (pre) or say that it is over (post),
// the way TimescaleDB asks for it. That holds for whoever comes after it, and for no session
// that is open.
func (i *instance) restore(is string) {
	i.t.Helper()
	pool := openPool(i.dsn)
	defer pool.Close()
	if _, err := pool.ExecContext(i.ctx, `SELECT timescaledb_`+is+`_restore()`); err != nil {
		i.t.Fatalf("%s: %v", is, said(err))
	}
}

// reconnect gives the nodes new connections, as their restart does. One that they have is set
// as the database was when it was opened, and they keep it for up to an hour.
func (i *instance) reconnect() {
	i.t.Helper()
	_ = i.db.Close()
	i.db = openPool(i.dsn)
}

// bringBack stores again what nobody is shown of a table, the way that MASTER_KEY.md has it for
// a superuser, step by step. No node has a connection from the restore any more.
func (i *instance) bringBack(table string) {
	i.t.Helper()
	pool := openPool(i.dsn)
	defer pool.Close()
	session, err := pool.Conn(i.ctx)
	if err != nil {
		i.t.Fatal(said(err))
	}
	defer session.Close()
	for _, statement := range []string{
		`BEGIN`,
		`SET LOCAL timescaledb.restoring = on`,
		`CREATE TEMPORARY TABLE meanwhile ON COMMIT DROP AS SELECT * FROM ONLY ` + table,
		`DELETE FROM ONLY ` + table,
		`SET LOCAL timescaledb.restoring = off`,
		`INSERT INTO ` + table + ` SELECT * FROM meanwhile`,
		`COMMIT`,
		`VACUUM ` + table,
	} {
		if _, err := session.ExecContext(i.ctx, statement); err != nil {
			i.t.Fatalf("%s: %v", statement, said(err))
		}
	}
}

// passes has the nodes go on until the work has ended, or for five passes.
func (i *instance) passes() {
	i.t.Helper()
	for n := 0; n < 5 && i.ended().IsZero(); n++ {
		i.later(5 * time.Minute)
		i.look(i.runner(nil))
	}
}

// The two sessions of a runner, in the order in which it opens them.
const (
	writes = iota
	reads
)

// toldOfARestore is a runner that hears of a restore in the middle of its work: when its
// first look begins, one of its two sessions is told. A server tells its sessions of a new
// setting between two questions, and each by itself.
func (i *instance) toldOfARestore(which int) *Runner {
	i.t.Helper()
	s, sessions, told := i.service(), []*sql.Conn(nil), false
	open := s.OpenSession
	s.OpenSession = func(ctx context.Context) (*sql.Conn, func(), error) {
		conn, done, err := open(ctx)
		sessions = append(sessions, conn)
		return conn, done, err
	}
	r, err := s.NewRunner()
	if err != nil {
		i.t.Fatal(err)
	}
	r.watchEvery, r.renewEvery = time.Hour, time.Hour // and its keeper asks nothing meanwhile
	r.seen = func(step, _, _ string) {
		if step != "look" || told {
			return
		}
		told = true
		if _, err := sessions[which].ExecContext(i.ctx, `SET timescaledb.restoring = on`); err != nil {
			i.t.Error(said(err))
		}
	}
	return r
}

// NO SETTING OF TIMESCALEDB'S HIDES A ROW WITHOUT A WORD. Each that a database can have a
// value of its own for gets every other one there is, or the least and the most. Then a
// session reads as a pass does, and as a look does. It sees every row, or says that it could
// not. So a later release with one more setting of this kind is noticed here.
func TestNoSettingHidesARow(t *testing.T) {
	i := newInstance(t)
	rows := i.packedLetters()
	own, err := i.db.Conn(i.ctx) // one that is open before anything is set
	if err != nil {
		t.Fatal(said(err))
	}
	defer own.Close()
	tables, err := list(i.ctx, own.Conn, true)
	if err != nil {
		t.Fatal(said(err))
	}
	letters := tables[slices.IndexFunc(tables, func(t table) bool { return t.name == "app_letters" })].whole()
	read := func() (seen []int, err error) {
		s, err := openSession(i.ctx, i.openSession(i.dsn), 10*time.Second, readerSettings)
		if err != nil {
			return nil, err
		}
		defer s.done()
		for _, question := range []string{letters.read(), letters.look()} {
			n := 0
			if _, err := s.each(i.ctx, 10*time.Second, letters.source(), question, func([]sql.NullString) error { n++; return nil }); err != nil {
				return nil, err
			}
			seen = append(seen, n)
		}
		return seen, nil
	}

	var settings []struct{ Name, Value string }
	if err := own.NewRaw(`SELECT name, value FROM pg_settings, unnest(CASE vartype WHEN 'bool' THEN ARRAY['on', 'off'] WHEN 'enum' THEN enumvals
			WHEN 'string' THEN ARRAY['', 'odd', 'apache'] ELSE ARRAY[min_val, max_val] END) AS value
		 WHERE name LIKE 'timescaledb%' AND value <> setting ORDER BY 1, 2`).Scan(i.ctx, &settings); err != nil {
		t.Fatal(said(err))
	}
	says := map[string]error{}
	for _, s := range settings {
		alter := func(how string) error {
			_, err := own.ExecContext(i.ctx, `DO $do$ BEGIN EXECUTE format('ALTER DATABASE %I ', current_database()) || $set$`+how+`$set$; END $do$`)
			return err
		}
		if alter(`SET `+s.Name+` = '`+s.Value+`'`) != nil {
			continue // it takes no such value, or only from the server's own file
		}
		is := s.Name + " = " + s.Value
		seen, err := read()
		if says[is] = err; err == nil && !slices.Equal(seen, []int{rows, rows}) {
			t.Errorf("with %s a pass and a look see %v of %d rows, and say nothing", is, seen, rows)
		}
		if err := alter(`RESET ` + s.Name); err != nil {
			t.Fatal(said(err))
		}
	}
	for is, want := range map[string]error{
		"timescaledb.restoring = on": errRestoring, "timescaledb.enable_columnarscan = off": nil, "timescaledb.disable_load = on": nil,
	} {
		if err, tried := says[is]; !tried || !errors.Is(err, want) {
			t.Errorf("with %s (tried: %v) a read says %v, want %v", is, tried, err, want)
		}
	}
}

// WHAT A SESSION CAN SET BACK ITSELF KEEPS NOTHING FROM IT, neither from the one that reads
// nor from the one that writes: a packed row is found, and sealed again.
func TestPackedRowsAreSealedAgainWhateverTheDefault(t *testing.T) {
	for setting, value := range map[string]string{"timescaledb.enable_columnarscan": "off", "timescaledb.disable_load": "on"} {
		t.Run(setting, func(t *testing.T) {
			i := newInstance(t)
			rows := i.packedLetters()
			i.store(version{id: "1", at: i.day(5, 0), payload: record(i.sealed(i.old, "a token"), 1)})
			i.compress("MemoryNodes", i.day(5, 0))
			i.begin()
			i.defaultsTo(setting, value)
			i.look(i.runner(nil))
			if s := i.state(); s.Sealed != int64(rows)+1 {
				t.Errorf("the pass has sealed %d values again, want %d", s.Sealed, rows+1)
			}
			i.nothingLeft("app_letters", "(row_number() OVER ())::text", "envelope")
			i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
		})
	}
}

// AT A SERVER THAT REFUSES ONE OF THE TWO the other one is set back all the same. This one
// takes any name that begins with TimescaleDB's, and refuses it without the dot.
func TestAServerThatRefusesASettingThatHidesRows(t *testing.T) {
	for name, other := range map[string][2]string{
		".disable_load": {"timescaledb.enable_columnarscan", "off"}, ".enable_columnarscan": {"timescaledb.disable_load", "on"},
	} {
		t.Run(name, func(t *testing.T) {
			worksWithout(t, name, func(i *instance) {
				i.compress("MemoryNodes", i.day(1, 0))
				i.defaultsTo(other[0], other[1])
			})
		})
	}
}

// WHILE THE DATABASE IS SET FOR A RESTORE a node cannot see the packed rows, and cannot
// change that. So no pass begins and no look, and the owner reads why. When it is over, the
// work goes on by itself. What came back with the restore can have been read by then, and be
// on its way: so a pass that was under way does not end the work.
func TestTheWorkWaitsForTheEndOfARestore(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(5, 0), payload: record(i.sealed(i.old, "a token"), 1)})
	i.compress("MemoryNodes", i.day(5, 0))
	i.nodes("one")
	i.start()
	i.later(3 * time.Minute)
	i.restore("pre")
	for range 2 {
		if err := i.runner(nil).look(i.ctx); !errors.Is(err, errRestoring) {
			t.Errorf("while the database is set for a restore the work says %v", err)
		}
		i.is("while the database is set for a restore", "held")
		if s, next := i.state(), i.stands().Next; s.Pass != 0 || s.Free || next != whenRestoring {
			t.Errorf("while the database is set for a restore it stands at %+v, and the owner reads %q; want no pass, nobody who asks again at once, and the reason", s, next)
		}
		i.later(4 * time.Minute)
	}
	if places, err := i.service().Look(i.ctx); !errors.Is(err, errRestoring) || len(places) > 0 {
		t.Errorf("while the database is set for a restore a look says %+v, %v", places, err)
	}
	i.later(10 * time.Minute)
	if s := i.stands(); s.Next != whenRestoring || s.QuietSince == nil {
		t.Errorf("after ten minutes of that the owner reads %q, and that the work has not got on since %v", s.Next, s.QuietSince)
	}

	i.restore("post")
	var meanwhile string
	i.look(i.runner(func(string, string, string) { meanwhile = i.stands().State }))
	if meanwhile != "running" {
		t.Errorf("during the pass after it the replacement is %q", meanwhile)
	}
	i.is("after the pass after it", "running")
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)

	i.later(5 * time.Minute)
	r := i.toldOfARestore(reads)
	if err := r.look(i.ctx); !errors.Is(err, errRestoring) {
		t.Errorf("when a restore begins during a look the work says %v", err)
	}
	i.is("when a restore begins during a look", "held")
	if len(r.stops) > 0 {
		t.Error("the table that the look was at counts as one with trouble of its own")
	}
	i.wake()
	i.look(r)
	i.is("after the pass that was under way", "running")
	i.later(5 * time.Minute)
	i.look(r)
	i.is("after the next one", "done")
}

// A PASS THAT IS UNDER WAY STOPS WHEN A RESTORE BEGINS. The server tells only the sessions
// that come after that, and the two of the pass go on seeing every row. But what the restore
// brings back can come into a table that they have been through, and the work would end
// without it, or without what a node stores over a connection that it opens then. How the
// database next door is set is nothing to it, nor what another role has for itself.
func TestAPassStopsWhenARestoreBegins(t *testing.T) {
	i := newInstance(t)
	i.letters(true)
	i.nodes("one")
	i.start()
	i.later(3 * time.Minute)
	next := openPool(dbtest.EmptyDatabase(t, "the database next door"))
	defer next.Close()
	if _, err := next.ExecContext(i.ctx, `DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET timescaledb.restoring = on', current_database()); END $$`); err != nil {
		t.Fatal(said(err))
	}
	t.Cleanup(func() {
		_, _ = i.db.ExecContext(context.Background(), `DO $$ BEGIN EXECUTE format('DROP ROLE %I', 'restores_' || current_database()); END $$`)
	})
	i.exec(`DO $$ BEGIN EXECUTE format('CREATE ROLE %1$I; ALTER ROLE %1$I IN DATABASE %2$I SET timescaledb.restoring = on', 'restores_' || current_database(), current_database()); END $$`)

	begun := false
	err := i.runner(func(step, _, _ string) {
		if step == "look" && !begun {
			begun = true
			i.restore("pre")
		}
	}).look(i.ctx)
	if !begun || !errors.Is(err, errRestoring) {
		t.Errorf("a restore begins beside the look (%v), and the work says %v", begun, err)
	}
	i.is("when a restore begins beside the look", "held")
	i.exec(`INSERT INTO app_letters VALUES (?, ?)`, i.day(5, 0), i.sealed(i.old, "a letter"))
	i.reconnect()
	i.exec(`INSERT INTO app_letters VALUES (?, ?)`, i.day(4, 0), i.sealed(i.old, "another letter"))
	i.restore("post")
	i.reconnect()
	i.passes()
	i.is("after the restore", "held", "app_letters")
	i.bringBack("app_letters")
	i.passes()
	i.is("after the second letter has come back", "done")
	i.nothingLeft("app_letters", "tableoid::text || ctid::text", "envelope")
	if n := len(i.rows("app_letters", "tableoid::text || ctid::text", "envelope")); n != 2 {
		t.Errorf("there are %d letters, want both", n)
	}
}

// WHAT IS STORED OVER A CONNECTION FROM A RESTORE HOLDS THE END. A node that opens one while
// the database is set for a restore stores its rows in the file of the table itself, and not in
// a chunk. So does a view that TimescaleDB keeps up to date, when it is refreshed over one. Once
// the restore is over the server shows those rows to nobody, and the old key can open something
// in them. What it shows is sealed again all the same, and the owner reads which tables that
// are, apart from one that something else holds. One that a pass cannot change either is named
// once. When the rows have come back, the work goes on by itself and ends. In one of the tables
// nothing was ever stored before.
func TestWhatIsStoredOverAConnectionFromARestoreHoldsTheEnd(t *testing.T) {
	i := newInstance(t)
	i.letters(true)
	i.exec(`INSERT INTO app_letters VALUES (?, ?)`, i.day(4, 0), i.sealed(i.old, "a letter from before"))
	i.store(version{id: "0", at: i.day(4, 0), payload: record(i.sealed(i.old, "a token from before"), 0)})
	i.exec(`CREATE MATERIALIZED VIEW app_by_day WITH (timescaledb.continuous) AS SELECT time_bucket('1 day', "at") AS day, min(envelope) AS envelope FROM app_letters GROUP BY 1 WITH NO DATA`)
	i.exec(`CREATE TABLE app_ledger (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_ledger VALUES (1, ?)`, i.sealed(i.old, "an entry"))
	i.exec(`CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'an entry is never changed'; END $$`)
	for _, table := range []string{"app_ledger", "app_letters"} {
		i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION refuses()`)
	}
	i.nodes("one")
	i.start()
	i.restore("pre")
	i.reconnect()
	i.exec(`INSERT INTO app_letters VALUES (?, ?)`, i.day(5, 0), i.sealed(i.old, "a letter"))
	i.exec(`CALL refresh_continuous_aggregate('app_by_day', NULL, NULL)`)
	i.store(version{id: "1", at: i.day(5, 0), payload: record(i.sealed(i.old, "a token"), 1)})
	i.store(version{table: "SecretMemoryNodes", id: "2", at: i.day(5, 0), payload: record(i.sealed(i.old, "a password"), 2)})
	i.restore("post")
	i.reconnect()

	hiding := []string{`"MemoryNodes"`, `"SecretMemoryNodes"`, "app_by_day", "app_letters"}
	i.passes()
	i.is("after the restore", "held", `"MemoryNodes"`, `"SecretMemoryNodes"`, "app_by_day", "app_ledger", "app_letters")
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	why := strings.Join(hiding, ", ") + whenHiding
	if next, want := i.stands().Next, whatToDo["held"]+" "+why; next != want {
		t.Errorf("after the restore the owner reads\n%s\nwant\n%s", next, want)
	}
	places, err := i.service().Look(i.ctx)
	if !slices.Equal(places, []Place{{"app_ledger", 1}, {"app_letters", 1}}) || err == nil || !strings.HasSuffix(err.Error(), ": "+strings.Join(hiding, ", ")+". "+why) {
		t.Errorf("after the restore a look says %+v, %v; want the entry and the first letter, and which tables it could not see everything of, and why", places, err)
	}
	const reason = " (it may have rows that the server shows to nobody), "
	if inTheLog := `heldBy="` + strings.Join(hiding[:3], reason) + reason + "app_ledger, app_letters" + strings.TrimSuffix(reason, ", ") + `"`; !strings.Contains(strings.ReplaceAll(i.log.String(), `\"`, `"`), inTheLog) {
		t.Errorf("after the restore the log does not say %s", inTheLog)
	}

	var kept string // where the rows of the view are
	i.ask(`SELECT format('%I.%I', materialization_hypertable_schema, materialization_hypertable_name) FROM timescaledb_information.continuous_aggregates WHERE view_name = 'app_by_day'`, nil, &kept)
	for _, table := range []string{`"MemoryNodes"`, `"SecretMemoryNodes"`, kept, "app_letters"} {
		i.bringBack(table)
	}
	i.exec(`DELETE FROM app_ledger`)
	i.exec(`DROP TRIGGER refuses ON app_letters`)
	i.passes()
	i.is("after everything has come back", "held", "app_by_day")
	if next := i.stands().Next; next != whatToDo["held"] {
		t.Errorf("after everything has come back the owner reads %s", next)
	}
	i.exec(`CALL refresh_continuous_aggregate('app_by_day', NULL, NULL)`)
	i.passes()
	i.is("after the view was refreshed as well", "done")
	i.nothingFound("after the view was refreshed as well")
	for _, table := range []string{"app_letters", "app_by_day"} {
		i.nothingLeft(table, "envelope", "envelope")
		if n := len(i.rows(table, "envelope", "1")); n != 2 {
			t.Errorf("%s shows %d rows, want one for each of the two letters", table, n)
		}
	}
	for table, want := range map[string]int{`"MemoryNodes"`: 2, `"SecretMemoryNodes"`: 1} {
		i.nothingLeft(table, recordKey, recordColumns...)
		if n := len(i.rows(table+` WHERE concept = 'v1:test:kept'`, recordKey, "concept")); n != want {
			t.Errorf("%s shows %d records of the test, want %d", table, n, want)
		}
	}
}

// A RESTORE CAN BEGIN BETWEEN TWO QUESTIONS OF ONE READ. What counts is how the database is
// set while the cursor is planned. Here the question right before that is another one when
// it comes to the server, and sets it.
func TestARestoreThatBeginsRightBeforeTheCursor(t *testing.T) {
	i := newInstance(t)
	i.packedLetters()
	line, begins := newLine(t, i.dsn), []byte("SET timescaledb.restoring = on")
	var begun atomic.Bool
	line.listen(func(question []byte) {
		n := bytes.Index(question, []byte("EXPLAIN "))
		if n < 0 || !bytes.Contains(question, []byte("app_letters")) {
			return
		}
		for at := range question[n : len(question)-1] { // the last byte ends it
			question[n+at] = ' '
		}
		copy(question[n:], begins)
		begun.Store(true)
	}, nil)
	s := i.service()
	s.OpenSession = i.openSession(line.dsn)
	if places, err := s.Look(i.ctx); !errors.Is(err, errRestoring) || len(places) > 0 || !begun.Load() {
		t.Errorf("the look says %+v, %v (a restore has begun: %v); want that it cannot see everything", places, err, begun.Load())
	}
}

// NOR IS A NODE OVERLOOKED WHOSE RECORD IS PACKED. The session that writes asks for the nodes
// in service. One of them holds the old key alone, and has not been heard of since it said
// so. What hides its record would end the work beside it.
func TestNoNodeIsOverlookedWhoseRecordIsPacked(t *testing.T) {
	for when, works := range map[string]func(*instance) error{
		"when the default hides packed rows": func(i *instance) error {
			i.defaultsTo("timescaledb.enable_columnarscan", "off")
			return i.runner(nil).look(i.ctx)
		},
		"when a restore begins before the nodes are asked": func(i *instance) error {
			if err := i.toldOfARestore(writes).look(i.ctx); !errors.Is(err, errRestoring) {
				return fmt.Errorf("%v, and could not see everything", err)
			}
			return nil
		},
	} {
		t.Run(when, func(t *testing.T) {
			i := newInstance(t)
			i.nodes("one")
			i.start()
			i.later(3 * time.Minute)
			old, _ := i.marks()
			i.heartbeat(node{id: "two", kind: "bff", health: "healthy", keys: &[2]string{old, ""}})
			i.compress("MemoryNodes", i.said[len(i.said)-1].at)
			i.nodes("one")
			if err := works(i); err != nil {
				t.Errorf("%s the work says %v", when, err)
			}
			i.is(when, "held", "two")
		})
	}
}

// A SERVER THAT HAS NOT LOADED TIMESCALEDB leaves the packed rows out as well, and knows
// no such setting. So nobody takes what it shows for all there is.
func TestAServerThatHasNotLoadedTimescaleDB(t *testing.T) {
	i := newInstance(t)
	i.packedLetters()
	i.begin()
	i.defaultsTo("timescaledb.disable_load", "on")
	line := newLine(t, i.dsn)
	line.listen(func(question []byte) {
		if n := bytes.Index(question, []byte("disable_load")); n >= 0 {
			question[n] = 'x' // the session cannot set it back
		}
	}, nil)
	s := i.service()
	s.OpenSession = i.openSession(line.dsn)
	if places, err := s.Look(i.ctx); !errors.Is(err, errNotLoaded) || len(places) > 0 {
		t.Errorf("the look says %+v, %v; want that it cannot see everything", places, err)
	}
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.look(i.ctx); !errors.Is(err, errNotLoaded) {
		t.Errorf("the work says %v; want that it cannot see everything", err)
	}
	if s := i.state(); s.Pass != 0 {
		t.Errorf("it stands at %+v; want no pass", s)
	}
}
