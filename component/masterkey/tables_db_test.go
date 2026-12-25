package masterkey

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// AN APP'S OWN TABLE IS SEALED AGAIN, whatever type its text has, and the Engine
// is told of no table. One has a key, an index that allows each envelope once,
// and a column computed from it; the other has no key, and names that need
// quoting.
func TestAnAppsOwnTableIsSealedAgain(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE DOMAIN app_sealed AS text CHECK (length(VALUE) < 1000)`)
	i.exec(`CREATE TABLE app_letters (
		id int PRIMARY KEY, state text NOT NULL, envelope text NOT NULL UNIQUE,
		length int GENERATED ALWAYS AS (length(envelope)) STORED, copy text GENERATED ALWAYS AS (envelope || '!') STORED,
		details jsonb, lines text[], raw json, short varchar(200), fixed char(150), pages jsonb[], shorts varchar(200)[], own app_sealed, owns app_sealed[],
		version bigint NOT NULL DEFAULT 1, sent timestamptz NOT NULL DEFAULT now(), picture bytea)`)
	i.exec(`CREATE TABLE "app's ""odd"" Table" ("the $1 'words'" varchar(300), "?" int)`)
	values := 0
	old := func(words string) string {
		values++
		return i.sealed(i.old, words)
	}
	for n := range 3 {
		i.exec(`INSERT INTO app_letters (id, state, envelope, details, lines, raw, short, fixed, pages, shorts, own, owns, picture)
			VALUES (?, 'waiting', ?, ?::jsonb, ARRAY['a, {b} "c"', ?, NULL, ''], ?::json, ?, ?, ARRAY[?::jsonb, NULL], ARRAY[?], ?, ARRAY[?], '\x00ff')`,
			n, old("the envelope"), `{"b": 1.0, "a": ["`+old("in the details")+`"]}`, old("in a line"),
			`{ "b" :1, "b": "`+old("in the raw one")+`" }`, old("the short one"), old("the fixed one"),
			`{"page": "`+old("on a page")+`"}`, old("in the shorts"), old("its own"), old("one of its own"))
		i.exec(`INSERT INTO "app's ""odd"" Table" VALUES (?, ?)`, old("without a key"), n)
	}
	i.exec(`INSERT INTO app_letters (id, state, envelope) VALUES (10, 'sent', ''), (11, 'waiting', ?)`, i.sealed(i.new, "sealed with the new key"))
	i.exec(`INSERT INTO "app's ""odd"" Table" VALUES (NULL, 10), ('plain words', 11)`)

	letters := []string{"state", "envelope", "length", "copy", "details", "lines", "raw", "short", "fixed", "pages", "shorts", "own", "owns", "version", "sent", "picture"}
	const odd, words, number = `"app's ""odd"" Table"`, `"the $1 'words'"`, `"?"`
	before, oddBefore := i.rows("app_letters", "id", letters...), i.oddRows(odd, words, number)
	i.countUpdates("app_letters")
	i.begin()
	i.look(i.runner(nil))

	i.onlySealedAgain("app_letters", before, i.rows("app_letters", "id", letters...))
	i.onlySealedAgain(odd, oddBefore, i.oddRows(odd, words, number))
	updates := i.updates()
	if want := map[string]int{"0": 1, "1": 1, "2": 1}; fmt.Sprint(updates) != fmt.Sprint(want) {
		t.Errorf("rows written: %v, want each of the three that held an old value once", updates)
	}
	if s := i.state(); s.Found != int64(values) || s.Sealed != int64(values) || s.Pass != 1 || s.Place != "" || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want %d values found and sealed again", s, values)
	}
	want := []string{`"app's ""odd"" Table" (0,1)`, `"app's ""odd"" Table" (0,2)`, `"app's ""odd"" Table" (0,3)`,
		"app_letters 0", "app_letters 1", "app_letters 2"}
	if got := i.named(); !slices.Equal(got, want) {
		t.Errorf("the names kept are %q, want %q", got, want)
	}
	if len(i.invalidated) != 0 {
		t.Errorf("Invalidate was called for %q, and no record was written", i.invalidated)
	}
}

// oddRows reads a table whose names hold what would be a placeholder elsewhere.
func (i *instance) oddRows(table, words, number string) map[string]map[string]string {
	i.t.Helper()
	db, err := sql.Open("pg", i.dsn)
	if err != nil {
		i.t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.QueryContext(i.ctx, `SELECT `+number+`::text, coalesce(`+words+`, 'NULL') FROM `+table)
	if err != nil {
		i.t.Fatal(said(err))
	}
	defer rows.Close()
	out := map[string]map[string]string{}
	for rows.Next() {
		var n, text string
		if err := rows.Scan(&n, &text); err != nil {
			i.t.Fatal(err)
		}
		out[n] = map[string]string{"words": text}
	}
	return out
}

// A PRIMARY KEY CAN HOLD A SEALED VALUE. The row is found all the same, and the
// name that is kept of it is the one it has now: no old value is kept anywhere.
func TestAPrimaryKeyThatIsASealedValue(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_tokens (place int, token text, PRIMARY KEY (token, place))`)
	i.exec(`INSERT INTO app_tokens VALUES (1, ?), (2, 'plain')`, i.sealed(i.old, "a token"))
	before := i.rows("app_tokens", "place", "token")
	i.begin()
	i.look(i.runner(nil))
	after := i.rows("app_tokens", "place", "token")
	i.onlySealedAgain("app_tokens", before, after)
	if got := i.named(); len(got) != 1 || got[0] != "app_tokens "+after["1"]["token"]+"/1" {
		t.Errorf("%d names are kept, want one, by the row's key as it is now", len(got))
	}
}

// A NAME CAN BE LONGER THAN AN INDEX TAKES, with a long key and a long name of
// its table. The row is sealed again like any other, and what is kept of its
// name is the beginning.
func TestAVeryLongPrimaryKey(t *testing.T) {
	i := newInstance(t)
	table := "app_" + strings.Repeat("long_", 11) + "name"
	key := ""
	for n := range 41 {
		key += fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(n))))
	}
	i.exec(`CREATE TABLE ` + table + ` (key text PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO `+table+` VALUES (?, ?)`, key, i.sealed(i.old, "a letter"))
	i.begin()
	i.look(i.runner(nil))
	i.nothingLeft(table, "left(key, 8)", "envelope")
	if s := i.state(); s.Sealed != 1 || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want one value sealed again, and nothing held against the table", s)
	}
	if want := []string{table + " " + key[:300]}; !slices.Equal(i.named(), want) {
		t.Errorf("the names kept are %q, want %q", i.named(), want)
	}
}

// A TABLE THAT IS SLOW TO WRITE holds its rows no longer than another. The
// transaction ends with the row it is at, and the next one takes the others.
func TestASlowTableIsWrittenInShortTransactions(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`CREATE FUNCTION takes_long() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.7); RETURN NEW; END $$`)
	i.exec(`CREATE TRIGGER slow BEFORE UPDATE ON app_letters FOR EACH ROW EXECUTE FUNCTION takes_long()`)
	for n := range 5 {
		i.exec(`INSERT INTO app_letters VALUES (?, ?)`, n, i.sealed(i.old, fmt.Sprint(n)))
	}
	i.begin()
	transactions := 0
	i.look(i.runner(func(step, _, _ string) {
		if step == "commit" {
			transactions++
		}
	}))
	i.nothingLeft("app_letters", "id", "envelope")
	if s := i.state(); s.Sealed != 5 || s.Found != 5 || transactions != 2 {
		t.Errorf("after %d transactions the pass says %+v, want five values sealed again in two", transactions, s)
	}
}

// SOMEBODY CHANGES A ROW between its read and its write. One is sent, and its
// envelope emptied; one gets another number of attempts, and its envelope stays.
// Neither is overwritten, and the one that still holds an old value is sealed
// again by the next pass. A writer that goes by a version of its own finds its
// version as it left it.
func TestARowOfATableChangedMeanwhileIsNotOverwritten(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, state text NOT NULL, envelope text NOT NULL, version bigint NOT NULL DEFAULT 1)`)
	for n := range 4 {
		i.exec(`INSERT INTO app_letters VALUES (?, 'waiting', ?)`, n, i.sealed(i.old, fmt.Sprint(n)))
	}
	i.begin()
	i.look(i.runner(func(step, _, _ string) {
		if step == "write" && i.state().Sealed == 0 {
			i.exec(`UPDATE app_letters SET state = 'sent', envelope = '', version = version + 1 WHERE id = 1`)
			i.exec(`UPDATE app_letters SET version = version + 1 WHERE id = 2`)
			i.exec(`DELETE FROM app_letters WHERE id = 3`)
		}
	}))
	left := i.rows("app_letters", "id", "state", "envelope", "version")
	if len(left) != 3 || left["1"]["state"] != "sent" || left["1"]["envelope"] != "" || left["1"]["version"] != "2" || left["2"]["version"] != "2" {
		t.Error("what somebody changed was overwritten")
	}
	if i.holds(left["0"]["envelope"]) != 0 || i.holds(left["2"]["envelope"]) != 1 {
		t.Error("want the untouched row sealed again, and the changed one left as it was read")
	}
	if s := i.state(); s.Found != 4 || s.Sealed != 1 || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want 4 found and 1 sealed again", s)
	}
	i.wake()
	i.look(i.runner(nil))
	i.onlySealedAgain("app_letters", left, i.rows("app_letters", "id", "state", "envelope", "version"))
}

// A TABLE THAT REFUSES THE WRITE STOPS NOTHING. It can refuse in many ways: with
// an error that quotes the row, however long; by throwing the write away without
// a word; by putting something else into the row. Each is left as it was and
// named once, and the tables after it are sealed again.
func TestATableThatRefusesTheWriteStopsNothing(t *testing.T) {
	i := newInstance(t)
	refusals := map[string]string{
		"app_b_raises":  `RAISE EXCEPTION 'a letter is never changed: %', OLD;`,
		"app_c_shouts":  `RAISE EXCEPTION 'a letter is never changed: %', repeat(OLD.envelope, 100);`,
		"app_d_ignores": `RETURN NULL;`,
		"app_e_undoes":  `NEW.envelope := OLD.envelope; RETURN NEW;`,
		"app_f_lowers":  `NEW.envelope := lower(NEW.envelope); RETURN NEW;`,
		"app_g_empties": `NEW.envelope := NULL; RETURN NEW;`,
	}
	plain := []string{"app_a", "app_h_not_all", "app_i_ruled", "app_z"}
	for table, body := range refusals {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
		i.exec(`CREATE FUNCTION ` + table + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`)
		i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION ` + table + `()`)
	}
	for _, table := range plain {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
	}
	i.exec(`CREATE RULE ruled AS ON UPDATE TO app_i_ruled DO INSTEAD NOTHING`)
	i.exec(`CREATE FUNCTION not_the_first() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.id = 0 THEN RAISE EXCEPTION 'not this one'; END IF; RETURN NEW; END $$`)
	i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON app_h_not_all FOR EACH ROW EXECUTE FUNCTION not_the_first()`)
	before := map[string]map[string]map[string]string{}
	for _, table := range slices.Concat(slices.Sorted(maps.Keys(refusals)), plain) {
		for n := range 3 {
			i.exec(`INSERT INTO `+table+` VALUES (?, ?)`, n, i.sealed(i.old, table))
		}
		before[table] = i.rows(table, "id", "envelope")
	}
	i.begin()
	r := i.runner(nil)
	// The table whose message is too long for the driver costs the connection each
	// time, so the work stops there, and goes on from there, until it is left.
	for tries := 0; i.state().Pass == 0 || i.state().Place != ""; i.wake() {
		err := r.look(i.ctx)
		if tries++; tries > 5 {
			t.Fatalf("the pass has no end; at last it stopped with: %v", err)
		}
	}

	for _, table := range []string{"app_a", "app_z"} {
		i.onlySealedAgain(table, before[table], i.rows(table, "id", "envelope"))
	}
	left := append(slices.Collect(maps.Keys(refusals)), "app_i_ruled")
	for _, table := range left {
		if got := i.rows(table, "id", "envelope"); fmt.Sprint(got) != fmt.Sprint(before[table]) {
			t.Errorf("%s refuses the write, and a row of it is not what it was", table)
		}
	}
	notAll := i.rows("app_h_not_all", "id", "envelope")
	if notAll["0"]["envelope"] != before["app_h_not_all"]["0"]["envelope"] || i.holds(notAll["1"]["envelope"])+i.holds(notAll["2"]["envelope"]) != 0 {
		t.Error("app_h_not_all refuses one row: want that one as it was, and the others sealed again")
	}
	left = append(left, "app_h_not_all")
	slices.Sort(left)
	s := i.state()
	if got := strings.Split(s.HeldBy, "\n"); !slices.Equal(got, left) {
		t.Errorf("the tables named are %q, want %q", got, left)
	}
	if s.Sealed != 8 || s.Found < s.Sealed+int64(len(left)) || s.Pass != 1 {
		t.Errorf("the pass says %+v, want 8 values sealed again and every table it left counted as found", s)
	}
	for _, table := range left {
		if n := strings.Count(i.log.String(), table); n != 1 {
			t.Errorf("the log names %s %d times, want once", table, n)
		}
	}
}

// NO WAY A WRITE CAN FAIL ENDS IN "FOUND NOTHING". Whatever the server answers,
// for one row of a table or for each, the pass counts what it leaves, and so does
// every pass after it. A trigger can bring any answer about: also the one for a
// table that is not there, of which its own table knows nothing.
func TestWhateverAWriteIsAnsweredWhatIsLeftIsCounted(t *testing.T) {
	i := newInstance(t)
	answers := map[error][]string{
		errLater:   {"55P03", "55006", "40001", "40P01", "42703", "42704", "42804"},
		errGone:    {"42P01"},
		errRefused: {"53400", "42501", "23514", "P0001", "22P02"},
		errServer:  {"08006", "25006", "53100", "57014", "58030", "XX000"},
	}
	i.exec(`CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF TG_ARGV[1] = 'all' OR OLD.id = 1 THEN RAISE EXCEPTION 'no' USING ERRCODE = TG_ARGV[0]; END IF;
		RETURN NEW; END $$`)
	i.exec(`CREATE FUNCTION fails_by_itself() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF OLD.id = 1 THEN INSERT INTO app_a_table_that_is_gone VALUES (OLD.id); END IF; RETURN NEW; END $$`)
	// What each table answers, and how many of its three rows can be sealed again.
	kind, writable := map[string]error{}, map[string]int{}
	table := func(name, trigger string, is error, rows int) {
		i.exec(`CREATE TABLE ` + name + ` (id int PRIMARY KEY, envelope text)`)
		for n := range 3 {
			i.exec(`INSERT INTO `+name+` VALUES (?, ?)`, n, i.sealed(i.old, name))
		}
		i.exec(`CREATE TRIGGER fails BEFORE UPDATE ON ` + name + ` FOR EACH ROW EXECUTE FUNCTION ` + trigger)
		kind[name], writable[name] = is, rows
	}
	for is, codes := range answers {
		for _, code := range codes {
			one := 2
			if is == errServer {
				one = 0 // the work stops, and in the end it goes on without the table
			}
			table("app_"+strings.ToLower(code)+"_one", `fails('`+code+`', 'one')`, is, one)
			table("app_"+strings.ToLower(code)+"_all", `fails('`+code+`', 'all')`, is, 0)
		}
	}
	table("app_names_a_table", `fails_by_itself()`, errGone, 2)
	i.begin()
	for pass := 1; pass <= 2; pass++ {
		counted, before := map[string]int64{}, int64(0)
		r := i.runner(func(step, table, _ string) {
			if step == "through" {
				now := i.state().Found
				counted[table], before = now-before, now
			}
		})
		for tries := 0; i.state().Pass < pass || i.state().Place != ""; {
			i.wake()
			err := r.look(i.ctx)
			if tries++; tries > 100 {
				t.Fatalf("pass %d has no end; at last it stopped with: %v", pass, err)
			}
		}
		named := strings.Split(i.state().HeldBy, "\n")
		for table, is := range kind {
			left := int64(0)
			for _, texts := range i.rows(table, "id", "envelope") {
				left += int64(i.holds(texts["envelope"]))
			}
			if left != int64(3-writable[table]) {
				t.Errorf("pass %d left %d rows of %s, want %d", pass, left, table, 3-writable[table])
			}
			if counted[table] < 1 || is != errServer && counted[table] < left {
				t.Errorf("pass %d left %d values in %s, and counted %d there", pass, left, table, counted[table])
			}
			// The second pass seals nothing again, so it names what it leaves for later.
			if want := is != errLater || pass == 2; slices.Contains(named, table) != want {
				t.Errorf("pass %d names %s: %v, want %v", pass, table, !want, want)
			}
		}
	}
}

// A TABLE THAT IS GONE when the pass wants to write what it has read of it can be
// there under another name. So the rows in its hands count as found, and the next
// pass goes through the table as it is called by then, whether that comes before
// the old name or after it.
func TestATableRenamedMeanwhileIsFoundByTheNextPass(t *testing.T) {
	for _, to := range []string{"app_a", "app_z"} {
		t.Run(to, func(t *testing.T) {
			i := newInstance(t)
			i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
			for n := range 60 {
				i.exec(`INSERT INTO app_letters VALUES (?, ?)`, n, i.sealed(i.old, fmt.Sprint(n)))
			}
			i.begin()
			var counted int64
			i.look(i.runner(func(step, table, _ string) {
				if step == "write" && table == "app_letters" {
					i.exec(`ALTER TABLE app_letters RENAME TO ` + to)
				}
				if step == "through" && table == "app_letters" {
					counted = i.state().Found
				}
			}))
			if s := i.state(); counted != 50 || s.Found != 60 || s.Sealed != 0 || s.HeldBy != "" || s.Place != "" {
				t.Errorf("the pass has counted %d values and says %+v, want the fifty rows it had in its hands, all sixty after the look, and no table named", counted, s)
			}
			i.wake()
			i.look(i.runner(nil))
			i.nothingLeft(to, "id", "envelope")
			if s := i.state(); s.Sealed != 60 {
				t.Errorf("the next pass says %+v, want all sixty sealed again", s)
			}
		})
	}
}

// The same in the middle of its rows. One of them stands in the way of the
// others, so each goes alone, and somebody who has waited for the table gives it
// another name after the first. That one is sealed again, and the two that are
// left count as found.
func TestATableRenamedAmongItsRowsIsFoundByTheNextPass(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`CREATE FUNCTION not_the_last() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.id = 3 THEN RAISE EXCEPTION 'not this one'; END IF; RETURN NEW; END $$`)
	i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON app_letters FOR EACH ROW EXECUTE FUNCTION not_the_last()`)
	for n := range 3 {
		i.exec(`INSERT INTO app_letters VALUES (?, ?)`, n+1, i.sealed(i.old, fmt.Sprint(n)))
	}
	i.begin()
	renamed := make(chan error, 1)
	i.look(i.runner(func(step, table, _ string) {
		if step != "commit" || table != "app_letters" {
			return
		}
		go func() {
			_, err := i.db.ExecContext(i.ctx, `ALTER TABLE app_letters RENAME TO app_z`)
			renamed <- err
		}()
		waitFor(t, "nobody waits for the table", 10*time.Second, func() bool { return i.waiting() > 0 })
	}))
	if err := arrives(t, "the new name", renamed); err != nil {
		t.Fatal(said(err))
	}
	if s := i.state(); s.Found != 3 || s.Sealed != 1 || s.HeldBy != "" || s.Place != "" {
		t.Errorf("the pass says %+v, want one value sealed again, and the two it had in its hands counted", s)
	}
}

// A CHUNK THAT IS DROPPED before its rows are written, as a table that keeps its
// rows for some days does with its oldest. Its rows count as found, and those of
// the other chunks are sealed again. What is gone is not asked for as if it could
// become free.
func TestAChunkDroppedMeanwhileStopsNothing(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_events ("at" timestamptz NOT NULL, envelope text)`)
	i.exec(`SELECT create_hypertable('app_events', 'at', chunk_time_interval => interval '1 day')`)
	for day := range 3 {
		i.exec(`INSERT INTO app_events VALUES (?, ?)`, i.day(2-day, 0), i.sealed(i.old, fmt.Sprint(day)))
	}
	i.begin()
	writes, dropped, took := 0, time.Time{}, time.Duration(0)
	i.look(i.runner(func(step, table, _ string) {
		switch {
		case table != "app_events":
		case step == "write":
			if writes++; writes == 3 { // the read is over by then
				i.exec(`SELECT drop_chunks('app_events', newer_than => ?::timestamptz)`, i.day(0, 0))
				dropped = time.Now()
			}
		case step == "through":
			took = time.Since(dropped)
		}
	}))
	if s := i.state(); writes != 3 || s.Found != 3 || s.Sealed != 2 || s.HeldBy != "" || s.Place != "" {
		t.Errorf("after %d writes the pass says %+v, want one for each chunk, all three rows counted, and two sealed again", writes, s)
	}
	if took > 1500*time.Millisecond {
		t.Errorf("the pass went on %v after the chunk was gone, want at once", took)
	}
	i.wake()
	i.look(i.runner(nil))
	i.nothingLeft("app_events", `"at"`, "envelope")
	if s := i.state(); s.Found != 0 || s.Sealed != 2 {
		t.Errorf("the next pass says %+v, want nothing found", s)
	}
}

// ONE CHUNK IN USE KEEPS NONE OF THE OTHERS, in a table of an app's as little as
// among the records: its rows are left for the next pass, and all the others are
// sealed again. The same when it is not the chunk that somebody has in their
// hands, but every row in it. And no transaction holds more than one chunk, so
// whoever waits for one does not wait for the work in another.
func TestAChunkInUseKeepsNoneOfTheOthersOfItsTable(t *testing.T) {
	for who, statement := range map[string]string{
		"somebody writes into it":         `INSERT INTO app_events VALUES ('%[1]s'::timestamptz + interval '1 hour', 'theirs', '')`,
		"somebody holds each of its rows": `SELECT FROM app_events WHERE "at" >= '%[1]s' AND "at" < '%[1]s'::timestamptz + interval '1 day' FOR UPDATE`,
	} {
		t.Run(who, func(t *testing.T) {
			i := newInstance(t)
			i.exec(`CREATE TABLE app_events ("at" timestamptz NOT NULL, id text, envelope text)`)
			i.exec(`SELECT create_hypertable('app_events', 'at', chunk_time_interval => interval '1 day')`)
			for day := range 5 {
				for n := range 2 {
					i.exec(`INSERT INTO app_events VALUES (?, ?, ?)`, i.day(day, time.Duration(n)*time.Second), fmt.Sprint(day, " ", n), i.sealed(i.old, fmt.Sprint(day, n)))
				}
			}
			release := i.hands(fmt.Sprintf(statement, i.dayText(2)))
			i.begin()
			i.look(i.runner(func(step, _, _ string) {
				if step == "commit" {
					var chunks int
					if i.ask(`SELECT count(*) FROM (`+chunksInHand+`) AS chunks`, nil, &chunks); chunks != 1 {
						t.Errorf("a transaction of the pass holds %d chunks, want one", chunks)
					}
				}
			}))
			var left []string
			for id, texts := range i.rows("app_events", "id", "envelope") {
				if i.holds(texts["envelope"]) > 0 {
					left = append(left, id)
				}
			}
			if slices.Sort(left); !slices.Equal(left, []string{"2 0", "2 1"}) {
				t.Errorf("the pass has left the rows %q, want those of the chunk that is in use", left)
			}
			if s := i.state(); s.Found != 10 || s.Sealed != 8 || s.Place != "" || s.HeldBy != "" {
				t.Errorf("the pass says %+v, want ten values found, and eight sealed again", s)
			}
			release()
			i.wake()
			i.look(i.runner(nil))
			i.nothingLeft("app_events", "id", "envelope")
		})
	}
}

// ODD ROWS THAT ARE ALONE IN THEIR CHUNK are not taken for their table: the
// chunks after it are sealed again, and the table is named. One that has refused
// fifty rows in a row is not tried any further in this pass, whichever chunks
// they were in, one of them in each or ten.
func TestOddRowsAloneInTheirChunkKeepNoneOfTheOthers(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'an event is never changed'; END $$`)
	for table, when := range map[string]string{"app_events": "OLD.is_odd", "app_history": "true", "app_minutes": "true"} {
		i.exec(`CREATE TABLE ` + table + ` ("at" timestamptz NOT NULL, is_odd bool, envelope text)`)
		i.exec(`SELECT create_hypertable('` + table + `', 'at', chunk_time_interval => interval '1 day')`)
		i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON ` + table + ` FOR EACH ROW WHEN (` + when + `) EXECUTE FUNCTION refuses()`)
	}
	// In every other chunk are thirty odd rows, in the others one that goes.
	for day := range 4 {
		is, rows := day%2 == 0, map[bool]int{true: 30, false: 1}[day%2 == 0]
		i.exec(`INSERT INTO app_events SELECT ?::timestamptz + n * interval '1 second', ?, ? FROM generate_series(1, ?) n`, i.day(4-day, 0), is, i.sealed(i.old, fmt.Sprint(day)), rows)
	}
	i.exec(`INSERT INTO app_history SELECT ?::timestamptz - n * interval '1 day', false, ? FROM generate_series(1, 60) n`, i.day(0, 0), i.sealed(i.old, "history"))
	i.exec(`INSERT INTO app_minutes SELECT ?::timestamptz - day * interval '1 day' + n * interval '1 minute', false, ? FROM generate_series(1, 8) day, generate_series(1, 10) n`, i.day(0, 0), i.sealed(i.old, "minutes"))
	i.begin()
	tries := map[string]int{}
	i.look(i.runner(func(step, table, _ string) {
		if step == "write" {
			tries[table]++
		}
	}))
	left := map[string]int{}
	for row, texts := range i.rows("app_events", `"at"`, "is_odd::text", "envelope") {
		if i.holds(texts["envelope"]) > 0 {
			left[texts["is_odd::text"]]++
		} else if texts["is_odd::text"] == "true" {
			t.Errorf("the row of %s is changed", row)
		}
	}
	if !maps.Equal(left, map[string]int{"true": 60}) {
		t.Errorf("the pass has left %v of the rows that are odd and that are not, want the sixty odd ones", left)
	}
	if s := i.state(); s.Sealed != 2 || s.Found != 162 || s.HeldBy != "app_events\napp_history\napp_minutes" || s.Place != "" {
		t.Errorf("the pass says %+v, want two values sealed again, those of sixty odd rows and twice fifty others left, and the three tables named", s)
	}
	if delete(tries, "app_events"); !maps.Equal(tries, map[string]int{"app_history": 50, "app_minutes": 5}) {
		t.Errorf("the pass tried so many chunks of the tables that take no row: %v; want fifty with a row in each, and five with ten", tries)
	}
}

// TWO ROWS THAT ARE EQUAL, of the same time and with the same text, can be in two
// chunks when a table is divided by a second column as well. Each is written when
// its own chunk is locked, and not along with the other: whoever changes that one
// meanwhile does not wait for the pass, and their change is there afterwards.
func TestAnEqualRowInAnotherChunkIsLeftAlone(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_events ("at" timestamptz NOT NULL, device int NOT NULL, n int, envelope text)`)
	i.exec(`SELECT create_hypertable('app_events', 'at', partitioning_column => 'device', number_partitions => 2, chunk_time_interval => interval '1 day')`)
	value := i.sealed(i.old, "the same in all")
	for device := range 8 {
		i.exec(`INSERT INTO app_events VALUES (?, ?, 0, ?)`, i.day(1, 0), device, value)
	}
	i.begin()
	var device int
	change := sync.OnceFunc(func() {
		i.ask(`SELECT coalesce(min(device), -1) FROM app_events WHERE tableoid NOT IN (`+chunksInHand+`)`, nil, &device)
		tx, err := i.db.BeginTx(i.ctx, nil)
		if err != nil {
			t.Fatal(said(err))
		}
		defer func() { _ = tx.Rollback() }()
		for _, statement := range []string{`SET LOCAL lock_timeout = '1s'`, `UPDATE app_events SET n = 100 WHERE device = ` + fmt.Sprint(device), `COMMIT`} {
			if _, err := tx.ExecContext(i.ctx, statement); err != nil {
				t.Fatalf("somebody changes a row in the chunk that the pass has not locked, and is told that %v", said(err))
			}
		}
	})
	i.look(i.runner(func(step, _, _ string) {
		if step == "commit" {
			change()
		}
	}))
	i.nothingLeft("app_events", "device", "envelope")
	if rows := i.rows("app_events", "device", "n"); device < 0 || len(rows) != 8 || rows[fmt.Sprint(device)]["n"] != "100" {
		t.Errorf("the rows are %v, want eight, and the change of number %d", rows, device)
	}
	if s := i.state(); s.Found != 8 || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want all eight found, and nothing held against the table", s)
	}
}

// SOMEBODY CHANGES NO MORE THAN THE CASE OF A LETTER, in a column to whose
// collation both are the same. It is a change like any other. The table is a
// hypertable, because there a row is found again by its time, and by nothing else
// than its text.
func TestAChangeOfCaseAloneIsNotOverwritten(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE COLLATION no_case (provider = icu, locale = 'und-u-ks-level2', deterministic = false)`)
	i.exec(`CREATE TABLE app_notes ("at" timestamptz NOT NULL, note text COLLATE no_case)`)
	i.exec(`SELECT create_hypertable('app_notes', 'at', chunk_time_interval => interval '1 day')`)
	i.exec(`INSERT INTO app_notes VALUES (?, ?)`, i.day(1, 0), "A NOTE: "+i.sealed(i.old, "one"))
	i.begin()
	i.look(i.runner(func(step, _, _ string) {
		if step == "write" {
			i.exec(`UPDATE app_notes SET note = 'a note: ' || substr(note, 9)`)
		}
	}))
	if s := i.state(); s.Found != 1 || s.Sealed != 0 || s.HeldBy != "app_notes" {
		t.Errorf("the pass says %+v, want one value found, and left as somebody has changed its row", s)
	}
	i.wake()
	i.look(i.runner(nil))
	i.nothingLeft("app_notes", `"at"`, "note")
	for _, row := range i.rows("app_notes", `"at"`, "note") {
		if !strings.HasPrefix(row["note"], "a note: ") {
			t.Error("what somebody has changed was overwritten")
		}
	}
}

// A RIGHT THE NODE DOES NOT HAVE is a refusal too: to change a table, to read
// it, or to see all of its rows. A pass that is shown fewer rows than there are
// must not say that it found nothing.
func TestATableTheNodeHasNoRightToIsLeft(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_a", "app_b_unchangeable", "app_c_unreadable", "app_d_hides_rows", "app_z"} {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
		i.exec(`INSERT INTO `+table+` VALUES (1, ?)`, i.sealed(i.old, table))
	}
	role := i.role()
	i.exec(`GRANT ALL ON ALL TABLES IN SCHEMA public TO ` + role)
	i.exec(`REVOKE UPDATE ON app_b_unchangeable FROM ` + role)
	i.exec(`REVOKE ALL ON app_c_unreadable FROM ` + role)
	i.exec(`ALTER TABLE app_d_hides_rows ENABLE ROW LEVEL SECURITY`)
	i.begin()
	s := i.service()
	s.OpenSession = i.as(role)
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	i.look(r)
	i.nothingLeft("app_a", "id", "envelope")
	i.nothingLeft("app_z", "id", "envelope")
	if s := i.state(); s.HeldBy != "app_b_unchangeable\napp_c_unreadable\napp_d_hides_rows" || s.Found != 5 || s.Sealed != 2 {
		t.Errorf("the pass says %+v, want the three tables named and counted as found", s)
	}
}

// A TABLE THAT COMES OR GOES while a pass runs is no error. One that is gone is
// passed over; one that somebody holds is left for the next pass.
func TestATableThatComesOrGoesStopsNothing(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_a", "app_b", "app_c", "app_d"} {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
		i.exec(`INSERT INTO `+table+` VALUES (1, ?)`, i.sealed(i.old, table))
	}
	i.begin()
	var release func()
	i.look(i.runner(func(step, table, _ string) {
		if step == "read" && table == "app_a" {
			i.exec(`DROP TABLE app_b`)
			i.exec(`CREATE TABLE app_e (id int PRIMARY KEY, envelope text)`)
			i.exec(`INSERT INTO app_e VALUES (1, ?)`, i.sealed(i.old, "app_e"))
			release = i.hands(`LOCK TABLE app_c`)
		}
	}))
	if s := i.state(); s.Sealed != 2 || s.Found != 3 || s.HeldBy != "" || s.Place != "" {
		t.Errorf("the pass says %+v, want two tables sealed again, the one somebody holds counted as found, and none held against", s)
	}
	if release == nil {
		t.Fatal("the pass has not read app_a")
	}
	release()
	i.wake()
	i.look(i.runner(nil))
	for _, table := range []string{"app_a", "app_c", "app_d", "app_e"} {
		i.nothingLeft(table, "id", "envelope")
	}
}

// A HYPERTABLE OF AN APP'S has its rows in chunks, which are no tables of the
// app's, and the chunks can be compressed. It is read whole and written like any
// other.
func TestAnAppsOwnHypertableIsSealedAgain(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_events ("at" timestamptz NOT NULL, who text NOT NULL, envelope text, n int)`)
	i.exec(`SELECT create_hypertable('app_events', 'at', chunk_time_interval => interval '1 day')`)
	i.exec(`ALTER TABLE app_events SET (timescaledb.compress, timescaledb.compress_segmentby = 'who')`)
	for day := range 3 {
		for n := range 3 {
			i.exec(`INSERT INTO app_events VALUES (?, 'somebody', ?, ?)`, i.day(day, time.Duration(n/2)*time.Second), i.sealed(i.old, fmt.Sprint(day, n)), day*10+n)
		}
	}
	i.compress("app_events", i.day(1, 0))
	i.compress("app_events", i.day(2, 0))
	before := i.rows("app_events", "n", `"at"`, "who", "envelope")
	i.begin()
	i.look(i.runner(nil))
	i.onlySealedAgain("app_events", before, i.rows("app_events", "n", `"at"`, "who", "envelope"))
	if s := i.state(); s.Sealed != 9 || s.Found != 9 || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want nine values sealed again", s)
	}
}

// The list of tables is the instance's own: none of the server's and none of
// TimescaleDB's, the two tables of records first, and the others by name. A
// table that others are made from is read for its own rows, and each of the
// others for theirs.
func TestTheTablesOfAPass(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE SCHEMA app`)
	i.exec(`CREATE TABLE app."Letters" (a text, b int, c text)`)
	i.exec(`CREATE TABLE app.numbers (a int)`)
	i.exec(`CREATE TABLE app.divided (a int, b text) PARTITION BY RANGE (a)`)
	i.exec(`CREATE TABLE app.divided_1 PARTITION OF app.divided FOR VALUES FROM (0) TO (10)`)
	i.exec(`INSERT INTO app.divided VALUES (1, ?)`, i.sealed(i.old, "in a part of a divided table"))
	i.exec(`CREATE TABLE app.a_parent (a int PRIMARY KEY, b text)`)
	i.exec(`CREATE TABLE app.child (PRIMARY KEY (a)) INHERITS (app.a_parent)`)
	i.exec(`INSERT INTO app.a_parent VALUES (1, ?)`, i.sealed(i.old, "in a parent"))
	i.exec(`INSERT INTO app.child VALUES (2, ?)`, i.sealed(i.old, "in a child"))
	i.exec(`CREATE VIEW app.a_view AS SELECT * FROM app."Letters"`)
	conn, done, err := i.openSession(i.dsn)(i.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	tables, err := allTables(i.ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, table := range tables {
		names = append(names, table.name)
	}
	if want := []string{`"MemoryNodes"`, `"SecretMemoryNodes"`, "account_assignment_conflict"}; len(names) < 20 || !slices.Equal(names[:3], want) {
		t.Errorf("the pass begins with %q, want %q", names[:min(3, len(names))], want)
	}
	if !slices.IsSorted(names[min(2, len(names)):]) {
		t.Errorf("the tables after the two are not in the order of their names: %q", names)
	}
	var app []string
	for _, name := range names {
		if strings.HasPrefix(name, "app.") {
			app = append(app, name)
		}
	}
	if want := []string{`app."Letters"`, "app.a_parent", "app.child", "app.divided_1", "app.numbers"}; !slices.Equal(app, want) {
		t.Errorf("of the app's schema the pass goes through %q, want %q", app, want)
	}
	for _, name := range names {
		if strings.HasPrefix(name, "pg_") || strings.HasPrefix(name, "information_schema") || strings.Contains(name, "timescaledb") {
			t.Errorf("the pass goes through %s", name)
		}
	}
	i.begin()
	i.look(i.runner(nil))
	i.nothingLeft("app.divided", "a", "b")
	i.nothingLeft("app.a_parent", "a", "b")
	if want := []string{"app.a_parent 1", "app.child 2", "app.divided_1 (0,1)"}; !slices.Equal(i.named(), want) {
		t.Errorf("the names kept are %q, want %q", i.named(), want)
	}
}
