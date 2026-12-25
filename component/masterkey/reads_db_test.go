package masterkey

import (
	"bytes"
	"context"
	"database/sql"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// reads_db_test.go -- that no read passes over anything without a word, whatever others
// do meanwhile.

// untilAwaited runs statements in a transaction of somebody else's, which ends as
// soon as anybody waits for what it holds. It answers what waits for its end.
func (i *instance) untilAwaited(statements string) (over func()) {
	i.t.Helper()
	tx, err := i.db.BeginTx(i.ctx, nil)
	if err != nil {
		i.t.Fatal(said(err))
	}
	i.t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.ExecContext(i.ctx, statements); err != nil {
		i.t.Fatalf("%s: %v", statements, said(err))
	}
	awaited, ended := false, make(chan error, 1)
	go func() {
		for deadline := time.Now().Add(20 * time.Second); !awaited && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if i.db.NewRaw(`SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid() <> pid AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(i.ctx, &awaited) != nil {
				break
			}
		}
		ended <- tx.Commit()
	}()
	return func() {
		i.t.Helper()
		if err := arrives(i.t, "the end of somebody else's transaction", ended); err != nil {
			i.t.Errorf("%s: %v", statements, said(err))
		}
		if !awaited {
			i.t.Errorf("nobody waited for this, and the test shows nothing: %s", statements)
		}
	}
}

// NO ROW IS OVERLOOKED THAT GETS ANOTHER PLACE WHILE ITS READ WAITS. Somebody unpacks
// a chunk, or writes a table anew, and is done when the look waits for them. The rows
// they have written are newer than what was there when the look asked. It finds the
// value all the same, whatever the database takes for the default of a transaction.
func TestNoRowIsOverlookedThatMovesWhileItsReadWaits(t *testing.T) {
	for _, isolation := range []string{"read committed", "repeatable read"} {
		t.Run(isolation, func(t *testing.T) {
			i := newInstance(t)
			defer func() { i.t = t }()
			i.defaultsTo("default_transaction_isolation", isolation)
			at := i.day(3, 0)
			letters := func(chunks bool) {
				i.letters(chunks)
				i.exec(`INSERT INTO app_letters VALUES (?, ?)`, at, i.sealed(i.old, "a letter"))
			}
			for what, begins := range map[string]func() (table, does string){
				"a chunk of records is unpacked": func() (string, string) {
					i.store(version{id: "1", at: at, payload: record(i.sealed(i.old, "a token"), 1)})
					i.compress("MemoryNodes", at)
					return `"MemoryNodes"`, `SELECT decompress_chunk('` + i.chunk("MemoryNodes", at) + `')`
				},
				"a chunk of an app's is unpacked": func() (string, string) {
					letters(true)
					i.compress("app_letters", at)
					return "app_letters", `SELECT decompress_chunk('` + i.chunk("app_letters", at) + `')`
				},
				"a chunk is emptied, and its rows are put back": func() (string, string) {
					letters(true)
					return "app_letters", putBack(i.chunk("app_letters", at))
				},
				"a table is emptied, and its rows are put back": func() (string, string) {
					letters(false)
					return "app_letters", putBack("app_letters")
				},
				"a column gets another type": func() (string, string) {
					letters(false)
					return "app_letters", `ALTER TABLE app_letters ALTER COLUMN "at" TYPE text`
				},
				"a table is made a hypertable": func() (string, string) {
					letters(false)
					return "app_letters", `SELECT create_hypertable('app_letters', 'at', migrate_data => true)`
				},
			} {
				t.Run(what, func(t *testing.T) {
					i.t = t
					i.exec(`DROP TABLE IF EXISTS app_letters`)
					i.exec(`DELETE FROM "MemoryNodes"`)
					table, does := begins()
					over := i.untilAwaited(does)
					places, err := i.service().Look(i.ctx)
					over()
					if err != nil || !slices.Equal(places, []Place{{table, 1}}) {
						t.Errorf("the look says %+v, %v; want the one value in %s", places, err, table)
					}
				})
			}
		})
	}
}

// NOR DOES THE WORK END OVER SUCH A ROW. Somebody unpacks its chunk whenever a read comes
// to it, in what would be the last pass and in the look after that. When they are gone,
// the value is sealed again, and then the work ends.
func TestTheWorkDoesNotEndOverAChunkThatIsUnpacked(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(40, 0), payload: record(i.sealed(i.old, "a token"), 1)})
	chunk, ends := i.chunk("MemoryNodes", i.day(40, 0)), i.dayText(39)
	i.nodes("one")
	i.start()
	i.later(3 * time.Minute)
	var over []func()
	i.look(i.runner(func(step, table, until string) {
		if table == `"MemoryNodes"` && until == ends && (step == "read" || step == "look") {
			i.exec(`SELECT compress_chunk(?, if_not_compressed => true)`, chunk)
			over = append(over, i.untilAwaited(`SELECT decompress_chunk('`+chunk+`')`))
		}
	}))
	for _, over := range over {
		over()
	}
	if len(over) == 0 {
		t.Error("nobody was in the way of a read, and this shows nothing")
	}
	if !i.ended().IsZero() {
		t.Error("the replacement has ended while somebody unpacked the chunk")
	}
	for range 3 {
		i.later(5 * time.Minute)
		i.look(i.runner(nil))
	}
	i.is("when nobody is in the way any more", "done")
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
}

// NOR IS A NODE IN SERVICE OVERLOOKED while somebody unpacks the chunk of its record. What
// these records say holds the end. They are read by one statement and no cursor, and it is
// the session that has to say what such a statement sees.
func TestNoNodeIsOverlookedWhoseRecordMoves(t *testing.T) {
	i := newInstance(t)
	i.defaultsTo("default_transaction_isolation", "repeatable read")
	i.nodes("one", "two")
	var reported time.Time
	i.ask(`SELECT max("createdAt") FROM "MemoryNodes"`, nil, &reported)
	i.compress("MemoryNodes", reported)
	s, err := openSession(i.ctx, i.openSession(i.dsn), 10*time.Second, writerSettings+`; SET lock_timeout = '10s'`)
	if err != nil {
		t.Fatal(err)
	}
	defer s.done()
	over := i.untilAwaited(`SELECT decompress_chunk('` + i.chunk("MemoryNodes", reported) + `')`)
	var nodes []NodeKeys
	err = s.step(i.ctx, 20*time.Second, func(ctx context.Context, conn *sql.Conn) (err error) {
		nodes, _, err = nodesInService(ctx, conn, time.Time{})
		return err
	})
	over()
	if err != nil || len(nodes) != 2 {
		t.Errorf("%d nodes are seen in service (%v), want both", len(nodes), said(err))
	}
}

// NOR IS ONE OVERLOOKED THAT IS PACKED AFTER THE LOCKS ARE TAKEN. A packed chunk keeps
// new rows open beside the packed ones, until somebody packs those as well, and that waits
// for no reader. The cursor sees the row where it was, and the server looks a moment later
// how the chunk is to be read. Here the moment lasts until the row is packed: whoever does
// it has a list in their hands that the server needs for its plan.
func TestARowPackedAfterTheLocksIsNotOverlooked(t *testing.T) {
	i := newInstance(t)
	i.letters(true)
	i.exec(`INSERT INTO app_letters VALUES (?, 'nothing to see')`, i.day(3, 0))
	i.compress("app_letters", i.day(3, 0))
	i.exec(`INSERT INTO app_letters VALUES (?, ?)`, i.day(3, 0), i.sealed(i.old, "a letter"))
	chunk := i.chunk("app_letters", i.day(3, 0))
	places, err := i.lookWhile(func() {
		// The server forgets what it knows of the table, and has to ask for the list again.
		i.exec(`SELECT set_chunk_time_interval('app_letters', interval '1 day')`)
	}, func() (holds, then string) {
		return `LOCK TABLE _timescaledb_catalog.dimension IN ACCESS EXCLUSIVE MODE`, `SELECT compress_chunk('` + chunk + `')`
	})
	if err != nil || !slices.Equal(places, []Place{{"app_letters", 1}}) {
		t.Errorf("the look says %+v, %v; want the one value in app_letters", places, err)
	}
}

// NOR ONE IN A CHUNK THAT COMES AFTER THE LOCKS ARE TAKEN. The look has no lock on it, and
// so its cursor has to wait after all, for somebody who empties the chunk and puts its rows
// back. Or they drop it, and store its rows in an older one. Then the table has the same
// chunks as before it all: only the cursor has seen another one.
func TestARowInAChunkThatComesAfterTheLocksIsNotOverlooked(t *testing.T) {
	for what, does := range map[string]func(chunk, older string) string{
		"it is emptied, and its rows are put back": func(chunk, _ string) string { return putBack(chunk) },
		"it is dropped, and its rows go into an older one": func(chunk, older string) string {
			return `CREATE TEMP TABLE kept ON COMMIT DROP AS SELECT * FROM ` + chunk + `; DROP TABLE ` + chunk + `; INSERT INTO app_letters SELECT '` + older + `', envelope FROM kept`
		},
	} {
		t.Run(what, func(t *testing.T) {
			i := newInstance(t)
			i.letters(true)
			i.exec(`INSERT INTO app_letters VALUES (?, 'nothing to see')`, i.day(3, 0))
			places, err := i.lookWhile(func() {
				i.exec(`INSERT INTO app_letters VALUES (?, ?)`, i.day(1, 0), i.sealed(i.old, "a letter"))
			}, func() (holds, then string) {
				return does(i.chunk("app_letters", i.day(1, 0)), i.dayText(3)), ""
			})
			if err != nil || !slices.Equal(places, []Place{{"app_letters", 1}}) {
				t.Errorf("the look says %+v, %v; want the one value in app_letters", places, err)
			}
		})
	}
}

// WHAT IS COMPARED OF A TABLE are its own chunks, and of a view those in which it keeps its
// rows. Whatever changes how one of them is to be read counts. Another row in a chunk that
// is read already as a whole does not, nor does anything in another table: for that nobody
// reads this one again.
func TestWhatIsComparedOfATable(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_plain (n int)`)
	i.exec(`CREATE TABLE app_other ("at" timestamptz NOT NULL)`)
	i.exec(`SELECT create_hypertable('app_other', 'at', chunk_time_interval => interval '1 day')`)
	i.letters(true)
	store := func(table string, day int) {
		i.exec(`INSERT INTO `+table+` ("at") VALUES (?)`, i.day(day, 0))
	}
	store("app_letters", 3)
	i.exec(`CREATE MATERIALIZED VIEW app_days WITH (timescaledb.continuous) AS SELECT time_bucket('1 day', "at") AS day FROM app_letters GROUP BY 1`)
	compared := func(name string) (chunks string) {
		t.Helper()
		conn, err := i.db.Conn(i.ctx)
		if err != nil {
			t.Fatal(said(err))
		}
		defer conn.Close()
		tables, err := list(i.ctx, conn.Conn, true)
		if err != nil {
			t.Fatal(said(err))
		}
		n := slices.IndexFunc(tables, func(t table) bool { return t.name == name })
		if n < 0 {
			t.Fatalf("there is no %s", name)
		}
		if err := conn.Conn.QueryRowContext(i.ctx, chunksOf, tables[n].whole().source()).Scan(&chunks); err != nil {
			t.Fatal(said(err))
		}
		return chunks
	}
	if compared("app_plain") != "" || compared("app_days") == "" || compared("app_days") == compared("app_letters") {
		t.Errorf("of a plain table %q is compared, of a view %q, and of its table %q; want nothing, and chunks of their own for the others", compared("app_plain"), compared("app_days"), compared("app_letters"))
	}

	chunk := i.chunk("app_letters", i.day(3, 0))
	for _, change := range []struct {
		what   string
		counts bool
		does   func()
	}{
		{"another row in an open chunk", false, func() { store("app_letters", 3) }},
		{"a new chunk of another table", false, func() { store("app_other", 3) }},
		{"a new chunk", true, func() { store("app_letters", 2) }},
		{"a chunk is packed", true, func() { i.exec(`SELECT compress_chunk(?)`, chunk) }},
		{"a row is open beside the packed ones", true, func() { store("app_letters", 3) }},
		{"another one is", false, func() { store("app_letters", 3) }},
		{"they are packed as well, and the next one is open", true, func() { i.exec(`SELECT compress_chunk(?)`, chunk); store("app_letters", 3) }},
		{"that one is packed as well", true, func() { i.exec(`SELECT compress_chunk(?)`, chunk) }},
		{"a chunk is unpacked", true, func() { i.exec(`SELECT decompress_chunk(?)`, chunk) }},
		{"a chunk is gone", true, func() { i.exec(`DROP TABLE ` + chunk) }},
	} {
		was := compared("app_letters")
		change.does()
		if counts := compared("app_letters") != was; counts != change.counts {
			t.Errorf("%s: it counts: %v, want %v", change.what, counts, change.counts)
		}
	}
}

// defaultsTo is what a setting is for every new session from now on, unless that says
// something else itself.
func (i *instance) defaultsTo(setting, value string) {
	i.t.Helper()
	i.exec(`DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET ` + setting + ` = %L', current_database(), '` + value + `'); END $$`)
}

// letters makes a table of an app's, one with chunks that can be packed or a plain one.
func (i *instance) letters(chunks bool) {
	i.t.Helper()
	i.exec(`CREATE TABLE app_letters ("at" timestamptz NOT NULL, envelope text)`)
	if chunks {
		i.exec(`SELECT create_hypertable('app_letters', 'at', chunk_time_interval => interval '1 day')`)
		i.exec(`ALTER TABLE app_letters SET (timescaledb.compress)`)
	}
}

// putBack empties app_letters, or one of its chunks, and stores the rows of it anew.
func putBack(table string) string {
	return `CREATE TEMP TABLE kept ON COMMIT DROP AS SELECT * FROM ` + table + `; TRUNCATE ` + table + `; INSERT INTO app_letters SELECT * FROM kept`
}

// lookWhile makes a look while somebody else is at work on app_letters. It calls first when
// the server has planned the read for EXPLAIN, before anything else that the look asks. Then
// it does two things in one transaction: one before the cursor goes to the server, and the
// other when the cursor waits for that.
func (i *instance) lookWhile(first func(), does func() (holds, then string)) ([]Place, error) {
	i.t.Helper()
	line, asks, goesOn := newLine(i.t, i.dsn), make(chan bool), make(chan bool)
	var planned, over bool // of the one connection that asks about the table
	line.listen(func(question []byte) {
		is := func(word string) bool { return bytes.Contains(question, []byte(word)) }
		if !is("app_letters") || over {
			return
		}
		if over = is("DECLARE"); over || planned {
			asks <- over
			<-goesOn
		}
		planned = is("EXPLAIN")
	}, nil)
	s := i.service()
	s.OpenSession = i.openSession(line.dsn)
	type looked struct {
		places []Place
		err    error
	}
	answer := make(chan looked, 1)
	go func() {
		places, err := s.Look(i.ctx)
		answer <- looked{places, err}
	}()

	first = sync.OnceFunc(first)
	for cursor := false; !cursor; {
		if cursor = arrives(i.t, "what the look asks", asks); !cursor {
			first()
			goesOn <- true
		}
	}
	first()
	tx, err := i.db.BeginTx(i.ctx, nil)
	if err != nil {
		i.t.Fatal(said(err))
	}
	defer func() { _ = tx.Rollback() }()
	holds, then := does()
	if _, err := tx.ExecContext(i.ctx, holds); err != nil {
		i.t.Fatalf("%s: %v", holds, said(err))
	}
	goesOn <- true
	waitFor(i.t, "the cursor waits for nobody, and this shows nothing", 10*time.Second, func() bool { return i.waiting() > 0 })
	if then != "" {
		if _, err := tx.ExecContext(i.ctx, then); err != nil {
			i.t.Fatalf("%s: %v", then, said(err))
		}
	}
	if err := tx.Commit(); err != nil {
		i.t.Fatal(said(err))
	}
	got := arrives(i.t, "the end of the look", answer)
	return got.places, got.err
}

// WHEN ANOTHER TABLE IS NOT THERE, one that a read asks for on its way, the server
// answers as it does for a table that is gone itself. Neither a pass nor the look takes
// that for a place in which nothing is. An app's own type can ask for a table that was
// dropped. And a later TimescaleDB could keep the list of its chunks somewhere else:
// here the question for it is changed on its way to the server.
func TestATableIsNotTakenForGoneBecauseAnotherOneIs(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters VALUES (1, ?)`, i.sealed(i.old, "a letter"))
	i.exec(`CREATE TYPE kind AS ENUM ('a')`)
	i.exec(`CREATE FUNCTION in_words(kind) RETURNS json LANGUAGE plpgsql AS $$ BEGIN RETURN (SELECT to_json(words) FROM app_words LIMIT 1); END $$`)
	i.exec(`CREATE CAST (kind AS json) WITH FUNCTION in_words(kind)`)
	i.exec(`CREATE TABLE app_odd (kind kind, envelope bytea)`)
	i.exec(`INSERT INTO app_odd VALUES ('a', convert_to(?, 'UTF8'))`, i.sealed(i.old, "another"))
	if places, err := i.service().Look(i.ctx); err == nil || !strings.HasSuffix(err.Error(), ": app_odd") || !slices.Equal(places, []Place{{"app_letters", 1}}) {
		t.Errorf("the look says %+v, %v; want the value in app_letters, and that app_odd could not be read", places, err)
	}

	line := newLine(t, i.dsn)
	line.listen(func(question []byte) {
		if n := bytes.Index(question, []byte("_timescaledb_catalog.chunk ")); n >= 0 {
			question[n] = 'x'
		}
	}, nil)
	s := i.service()
	s.OpenSession = i.openSession(line.dsn)
	if places, err := s.Look(i.ctx); err == nil || len(places) > 0 || !strings.Contains(err.Error(), "app_letters") || !strings.Contains(err.Error(), `"MemoryNodes"`) {
		t.Errorf("without a list of chunks the look says %+v, %v; want that it could read nothing", places, err)
	}
	i.begin()
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	i.look(r)
	if s := i.state(); s.Pass != 1 || s.Sealed != 0 || s.Found == 0 || !strings.Contains(s.HeldBy, "app_letters") || !strings.Contains(s.HeldBy, "MemoryNodes") {
		t.Errorf("without a list of chunks the pass says %+v, want every table named, and something left for the next", s)
	}
}

// A NODE THAT FREEZES IN THE MIDDLE OF A LARGE ANSWER keeps nobody from the table for
// long. The server cannot send, and none of its other limits runs while it tries. The
// limit for that is shorter here than in service.
func TestANodeThatFreezesInTheMiddleOfAnAnswerHoldsNoTable(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_large (words text)`)
	// 80 MB, so that no buffer on the way takes them all.
	i.exec(`INSERT INTO app_large SELECT repeat('words and words ', 500000) FROM generate_series(1, 10)`)
	line, thaws, told := newLine(t, i.dsn), make(chan bool), 0
	t.Cleanup(func() { close(thaws) })
	line.listen(nil, func(answer []byte) {
		if told += len(answer); told > 1<<20 {
			<-thaws
		}
	})
	s, err := openSession(i.ctx, i.openSession(line.dsn), 10*time.Second, strings.Replace(readerSettings, "tcp_user_timeout = '60s'", "tcp_user_timeout = '2s'", 1))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(i.ctx)
	defer stop()
	go func() {
		_ = s.step(ctx, time.Minute, func(ctx context.Context, conn *sql.Conn) error {
			_, err := conn.ExecContext(ctx, `SELECT words FROM app_large`)
			return err
		})
	}()
	held := func() (is bool) {
		i.ask(`SELECT EXISTS (SELECT FROM pg_locks WHERE relation = 'app_large'::regclass AND pid <> pg_backend_pid())`, nil, &is)
		return is
	}
	waitFor(t, "the read does not begin", 10*time.Second, held)
	waitFor(t, "the server still holds the table for a node that has frozen", 20*time.Second, func() bool { return !held() })
}

// A SERVER THAT DOES NOT TAKE THAT LIMIT does the work without it, and has nothing to
// complain of in its log. Here it does not know the setting's name.
func TestAServerThatDoesNotTakeTheLimitForAnAnswer(t *testing.T) {
	worksWithout(t, "tcp_user_timeout", nil)
}

// THE SERVER ASKS AFTER A NODE THAT SAYS NOTHING, in both sessions of a pass, and gives
// its connection up when no answer comes. Whatever stands between this test and its
// server would answer in the place of a node that is gone. So this asks each session at
// its end what the server has been told to do.
func TestTheServerAsksAfterANodeThatSaysNothing(t *testing.T) {
	i := newInstance(t)
	i.begin()
	s, told := i.service(), []string{}
	open := s.OpenSession
	s.OpenSession = func(ctx context.Context) (*sql.Conn, func(), error) {
		conn, done, err := open(ctx)
		if err != nil {
			return nil, nil, err
		}
		return conn, func() {
			defer done()
			var is string
			if conn.QueryRowContext(i.ctx, `SELECT format('read only %s: after %s s, every %s s, %s times', current_setting('default_transaction_read_only'),
				current_setting('tcp_keepalives_idle'), current_setting('tcp_keepalives_interval'), current_setting('tcp_keepalives_count'))`).Scan(&is) == nil {
				told = append(told, is) // one that was cut has nothing to say, and another came in its place
			}
		}, nil
	}
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	i.look(r)
	slices.Sort(told)
	if want := []string{"read only off: after 30 s, every 10 s, 3 times", "read only on: after 30 s, every 10 s, 3 times"}; !slices.Equal(slices.Compact(told), want) {
		t.Errorf("the sessions say %q, want %q", told, want)
	}
}

// A SERVER THAT CANNOT BE TOLD TO does the work all the same, and has nothing to
// complain of either.
func TestAServerThatDoesNotAskAfterANodeThatSaysNothing(t *testing.T) {
	for _, name := range []string{"tcp_keepalives_idle", "tcp_keepalives_interval", "tcp_keepalives_count"} {
		t.Run(name, func(t *testing.T) { worksWithout(t, name, nil) })
	}
}

// worksWithout has a pass work at a server that does not know the name of a setting. first
// is done before that.
func worksWithout(t *testing.T, name string, first func(*instance)) {
	t.Helper()
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "a token"), 1)})
	i.begin()
	if first != nil {
		first(i)
	}
	line, mu, unknown := newLine(t, i.dsn), sync.Mutex{}, 0
	line.listen(func(question []byte) {
		if n := bytes.Index(question, []byte(name)); n >= 0 {
			mu.Lock()
			defer mu.Unlock()
			question[n], unknown = 'x', unknown+1
		}
	}, nil)
	s := i.service()
	s.OpenSession = i.openSession(line.dsn)
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	i.look(r)
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	mu.Lock()
	defer mu.Unlock()
	if _, errors := line.counted(); unknown == 0 || errors > 0 {
		t.Errorf("the server was given a name that it does not know %d times, and answered with an error %d times; want it once at least, and no error", unknown, errors)
	}
}
