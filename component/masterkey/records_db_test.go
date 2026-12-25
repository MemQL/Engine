package masterkey

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"
)

// EVERY VERSION OF EVERY RECORD IS SEALED AGAIN, and nothing else about it
// changes. Three records with four versions each, over three chunks, the middle
// one compressed, in both tables: values in each of the three columns, deep in
// one, and in JSON that is kept as text. Beside them stands what a pass has to
// leave alone: a value of the new key, one of a key nobody holds, a digest, and
// every kind of character JSON escapes.
func TestEveryVersionIsSealedAgain(t *testing.T) {
	i := newInstance(t)
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("a file")))
	values := 0
	for _, table := range []string{"MemoryNodes", "SecretMemoryNodes"} {
		for record := range 3 {
			for v := range 4 {
				old := func(where string) string {
					values++
					return i.sealed(i.old, fmt.Sprintf("%s of version %d of record %d in %s", where, v, record, table))
				}
				i.store(version{
					table: table, id: fmt.Sprintf("v1:test:kept:%d", record), at: i.day(3-(v+1)/2, time.Duration(v)*time.Hour+123456*time.Microsecond),
					payload: `{"token": "` + old("the token") + `", "nested": {"list": [1.50, {"deep": "` + old("the deep one") + `"}, null]},
						"kept": "{\"inner\": \"` + old("the one in a text") + `\", \"n\": 1}", "digest": "` + digest + `",
						"newer": "` + i.sealed(i.new, "sealed with the new key") + `", "stranger": "` + i.sealed(i.other, "sealed with a key nobody holds") + `",
						"words": "quote \" backslash \\ line\nü 漢 \u2028 <&>"}`,
					metadata:   `{"note": "` + old("the note") + `", "empty": ""}`,
					provenance: `{"kind": "user", "via": ["` + old("the first way") + `", "` + old("the second way") + `"]}`,
				})
			}
		}
	}
	i.compress("MemoryNodes", i.day(2, 0))

	before := map[string]map[string]map[string]string{}
	for _, table := range []string{`"MemoryNodes"`, `"SecretMemoryNodes"`} {
		before[table] = i.rows(table, recordKey, recordColumns...)
	}
	i.begin()
	i.look(i.runner(nil))

	for table, was := range before {
		i.onlySealedAgain(table, was, i.rows(table, recordKey, recordColumns...))
	}
	if s := i.state(); s.Pass != 1 || s.Found != int64(values) || s.Sealed != int64(values) || s.Place != "" || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want pass 1 with %d values found and sealed again, and nothing left", s, values)
	}
	if want := []string{"v1:test:kept v1:test:kept:0", "v1:test:kept v1:test:kept:1", "v1:test:kept v1:test:kept:2"}; !slices.Equal(i.named(), want) {
		t.Errorf("the names kept are %q, want %q", i.named(), want)
	}
	if slices.Sort(i.invalidated); !slices.Equal(slices.Compact(i.invalidated), []string{"v1:test:kept"}) {
		t.Errorf("Invalidate was called for %q, want the one kind there is", i.invalidated)
	}

	// The next pass finds nothing, writes nothing, and leaves the replacement
	// open.
	i.countUpdates(`"MemoryNodes"`)
	i.wake()
	i.look(i.runner(nil))
	if s := i.state(); s.Pass != 2 || s.Found != 0 || s.Sealed != int64(values) {
		t.Errorf("the second pass says %+v, want pass 2 with nothing found", s)
	}
	if n := i.updates(); len(n) != 0 {
		t.Errorf("the second pass wrote %v", n)
	}
}

// A record that holds nothing of the old key is not touched: the row is the very
// one it was, whatever it holds that looks like a sealed value.
func TestARecordWithoutASealedValueIsNotTouched(t *testing.T) {
	i := newInstance(t)
	for id, payload := range map[string]string{
		"plain":    `{"words": "nothing sealed"}`,
		"digest":   `{"digest": "` + fmt.Sprintf("%x", sha256.Sum256(nil)) + `"}`,
		"picture":  `{"picture": "` + strings.Repeat("iVBORw0KGgoAAAANSUhEUgAA", 400) + `"}`,
		"newer":    `{"value": "` + i.sealed(i.new, "sealed with the new key") + `"}`,
		"stranger": `{"value": "` + i.sealed(i.other, "sealed with a key nobody holds") + `"}`,
		"sealed":   record(i.sealed(i.old, "beside them"), 1),
	} {
		i.store(version{id: id, at: i.day(1, 0), payload: payload})
	}
	row := func() map[string]map[string]string { return i.rows(`"MemoryNodes"`, "id", "xmin", "ctid", "payload") }
	before := row()
	i.begin()
	i.look(i.runner(nil))
	after := row()
	for id, was := range before {
		if changed := after[id]["xmin"] != was["xmin"] || after[id]["ctid"] != was["ctid"]; changed != (id == "sealed") {
			t.Errorf("%s: written: %v", id, changed)
		}
	}
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
}

// The read of one chunk's time range is one scan of that chunk and of no other,
// compressed or not.
func TestAChunkIsReadOnce(t *testing.T) {
	i := newInstance(t)
	for day := range 4 {
		for n := range 20 {
			i.store(version{id: fmt.Sprintf("v1:test:kept:%d", n), at: i.day(day, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, "one"), n)})
		}
	}
	i.exec(`ANALYZE "MemoryNodes"`)
	i.compress("MemoryNodes", i.day(2, 0))
	for what, day := range map[string]int{"a compressed chunk": 2, "an open chunk": 1} {
		p := recordPart(`"MemoryNodes"`, i.day(day, 0).Format(time.RFC3339), i.day(day-1, 0).Format(time.RFC3339))
		var plan []string
		if err := i.db.NewRaw("EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) "+p.read()).Scan(i.ctx, &plan); err != nil {
			t.Fatal(said(err))
		}
		text := strings.Join(plan, "\n")
		t.Logf("the read of %s:\n%s", what, text)
		chunk := strings.TrimPrefix(i.chunk("MemoryNodes", i.day(day, 0)), "_timescaledb_internal.")
		if n := strings.Count(text, " on "+chunk); n != 1+strings.Count(text, " on "+chunk+"_compressed") {
			t.Errorf("%s is scanned %d times, want once", what, n)
		}
		for other := range 4 {
			if other != day && strings.Contains(text, " on "+strings.TrimPrefix(i.chunk("MemoryNodes", i.day(other, 0)), "_timescaledb_internal.")) {
				t.Errorf("the read of %s scans the chunk of another day too", what)
			}
		}
	}
}

// SOMEBODY CHANGES A RECORD IN PLACE between its read and its write, beside the
// value under the old key or in another of the three columns. Their change
// stays, the value with it, and the next pass seals it again.
func TestARecordChangedMeanwhileIsNotOverwritten(t *testing.T) {
	i := newInstance(t)
	for n := range 3 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	i.begin()
	i.look(i.runner(func(step, table, _ string) {
		if step == "write" && i.state().Sealed == 0 {
			i.exec(`UPDATE "MemoryNodes" SET payload = payload || '{"n": 100}' WHERE id = '1'`)
			i.exec(`UPDATE "MemoryNodes" SET metadata = '{"note": "theirs"}' WHERE id = '2'`)
		}
	}))
	left := i.rows(`"MemoryNodes"`, "id", "payload->>'n'", "metadata->>'note'", "payload")
	if left["1"]["payload->>'n'"] != "100" || left["2"]["metadata->>'note'"] != "theirs" {
		t.Error("the change somebody made was overwritten")
	}
	for id, want := range map[string]int{"0": 0, "1": 1, "2": 1} {
		if n := i.holds(left[id]["payload"]); n != want {
			t.Errorf("record %s holds %d values of the old key, want %d", id, n, want)
		}
	}
	if s := i.state(); s.Found != 3 || s.Sealed != 1 || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want 3 found and 1 sealed again: what it left has to be found again", s)
	}

	i.wake()
	i.look(i.runner(nil))
	after := i.rows(`"MemoryNodes"`, "id", "payload->>'n'", "metadata->>'note'", "payload")
	i.onlySealedAgain(`"MemoryNodes"`, left, after)
	if s := i.state(); s.Found != 2 || s.Sealed != 3 {
		t.Errorf("the second pass says %+v, want the two that were left", s)
	}
}

// SOMEBODY WRITES AN OLD VALUE AGAIN, behind the place where the pass is: they
// read it before it was sealed again, and copy it into another record and into a
// table. The pass cannot know, and says what it found. The next one goes through
// everything from the beginning, and finds both.
func TestACopyOfAnOldValueIsFoundByTheNextPass(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_copies (id int PRIMARY KEY, envelope text)`)
	value := i.sealed(i.old, "words")
	i.store(version{id: "1", at: i.day(2, 0), payload: record(value, 1)})
	i.store(version{id: "2", at: i.day(1, 0), payload: record(i.sealed(i.old, "other words"), 2)})
	i.begin()
	i.look(i.runner(func(step, table, _ string) {
		if step == "through" && table == "app_copies" {
			i.exec(`INSERT INTO app_copies VALUES (1, ?)`, value)
			i.store(version{id: "3", at: i.day(2, time.Hour), payload: record(value, 3)})
		}
	}))
	if s := i.state(); s.Pass != 1 || s.Found != 2 || s.Sealed != 2 {
		t.Errorf("the pass says %+v, want the two values that were there", s)
	}

	i.wake()
	i.look(i.runner(nil))
	i.nothingLeft(`"MemoryNodes"`, "id", "payload")
	i.nothingLeft("app_copies", "id", "envelope")
	if s := i.state(); s.Pass != 2 || s.Found != 2 || s.Sealed != 4 {
		t.Errorf("the second pass says %+v, want the two copies", s)
	}
}

// A record deleted between its read and its write stops nothing.
func TestARecordDeletedMeanwhileStopsNothing(t *testing.T) {
	i := newInstance(t)
	for n := range 3 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	i.begin()
	i.look(i.runner(func(step, table, _ string) {
		if step == "write" {
			i.exec(`DELETE FROM "MemoryNodes" WHERE id = '1'`)
		}
	}))
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	var deleted int
	i.ask(`SELECT count(*) FROM "MemoryNodes" WHERE id = '1'`, nil, &deleted)
	if s := i.state(); deleted != 0 || s.Pass != 1 || s.Place != "" || s.Sealed != 2 || s.HeldBy != "" {
		t.Errorf("the pass says %+v, and %d versions of the deleted record are there", s, deleted)
	}
}

// Ten megabytes in one record, with a value at each end.
func TestAVeryLargeRecord(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "large", at: i.day(1, 0), payload: `{"a": "` + i.sealed(i.old, "at the beginning") + `", "blob": "` +
		strings.Repeat("ten megabytes of words. ", 10<<20/24) + `", "z": "` + i.sealed(i.old, "at the end") + `"}`})
	i.store(version{id: "small", at: i.day(1, 0), payload: record(i.sealed(i.old, "beside it"), 1)})
	before := i.rows(`"MemoryNodes"`, recordKey, recordColumns...)
	i.begin()
	start := time.Now()
	i.look(i.runner(nil))
	t.Logf("a pass with a record of 10 MB took %v", time.Since(start).Round(time.Millisecond))
	i.onlySealedAgain(`"MemoryNodes"`, before, i.rows(`"MemoryNodes"`, recordKey, recordColumns...))
	if s := i.state(); s.Sealed != 3 {
		t.Errorf("the pass says %+v, want 3 values sealed again", s)
	}
}

// FIFTY RECORDS OF A COMPRESSED CHUNK go in one transaction. An UPDATE there
// unpacks the batch of up to a thousand rows that its row is in, also in a chunk
// compressed before TimescaleDB noted which ids a batch can hold, and may unpack
// a hundred thousand. Where the server's settings allow less than a batch, the
// table is named, and once they allow it the next pass does the work.
func TestRecordsOfACompressedChunkStayBelowItsLimit(t *testing.T) {
	i := newInstance(t)
	i.exec(`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload)
		SELECT 'filler:' || n, ?::timestamptz + n * interval '1 second', 'somebody', 'v1:test:kept', 'object', '{"$id": "a-schema"}', '{"n": 1}' FROM generate_series(1, 60000) n`, i.day(1, 0))
	for n := range 50 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, time.Duration(n*1190+600)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	i.exec(`BEGIN; SET LOCAL timescaledb.auto_sparse_indexes = off; SELECT compress_chunk(?); COMMIT`, i.chunk("MemoryNodes", i.day(1, 0)))
	set := func(what string) {
		i.exec(`DO $$ BEGIN EXECUTE format('ALTER DATABASE %I ` + what + `', current_database()); END $$`)
	}

	set(`SET timescaledb.max_tuples_decompressed_per_dml_transaction = 500`)
	i.begin()
	i.look(i.runner(nil))
	if s := i.state(); s.Found != 50 || s.Sealed != 0 || s.HeldBy != `"MemoryNodes"` || s.Place != "" {
		t.Errorf("where a batch may not be unpacked the pass says %+v, want 50 values found, and the table named", s)
	}

	set(`RESET ALL`)
	i.wake()
	transactions := 0
	i.look(i.runner(func(step, _, _ string) {
		if step == "commit" {
			transactions++
		}
	}))
	i.nothingLeft(`"MemoryNodes" WHERE id NOT LIKE 'filler:%'`, recordKey, "payload")
	if s := i.state(); s.Found != 50 || s.Sealed != 50 || s.HeldBy != "" || transactions != 1 {
		t.Errorf("the next pass says %+v after %d transactions, want 50 values sealed again in one", s, transactions)
	}
}

// THE POLICY COMPRESSES A CHUNK between the read of a record and its write. The
// write finds the record where it is now. The read of that chunk has given way
// to the compression, so the pass does not take it for read, and the next one
// reads it again.
func TestAChunkCompressedMeanwhile(t *testing.T) {
	i := newInstance(t)
	for n := range 60 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	i.begin()
	done := false
	i.look(i.runner(func(step, _, _ string) {
		if step == "write" && !done {
			done = true
			i.compress("MemoryNodes", i.day(1, 0))
		}
	}))
	if s := i.state(); s.Sealed != 50 || s.Found <= 50 || s.HeldBy != "" || s.Pass != 1 || s.Place != "" {
		t.Errorf("the pass says %+v, want the fifty it had read sealed again, and more found", s)
	}
	i.wake()
	i.look(i.runner(nil))
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	if s := i.state(); s.Sealed != 60 {
		t.Errorf("the second pass says %+v, want all sixty sealed again", s)
	}
}

// A CHUNK SOMEBODY IS REWRITING, as the nightly compaction does: it holds a lock
// under which nobody can write. The pass does not wait for it, does the rest,
// and comes back.
func TestAChunkBeingRewrittenIsLeftForTheNextPass(t *testing.T) {
	i := newInstance(t)
	for day := range 3 {
		for n := range 3 {
			i.store(version{id: fmt.Sprint(n), at: i.day(day+1, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
		}
	}
	compaction := i.hands(`LOCK TABLE ` + i.chunk("MemoryNodes", i.day(2, 0)) + ` IN EXCLUSIVE MODE`)
	i.begin()
	start := time.Now()
	i.look(i.runner(nil))
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("the pass waited %v", took)
	}
	if s := i.state(); s.Sealed != 6 || s.Found <= 6 || s.Pass != 1 || s.Place != "" || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want the other two chunks sealed again, more found, and nothing held against a table", s)
	}
	compaction()
	i.wake()
	i.look(i.runner(nil))
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	if s := i.state(); s.Sealed != 9 || s.Found != 3 {
		t.Errorf("the second pass says %+v, want the three that were left", s)
	}
}

// ONE ROW IN SOMEBODY ELSE'S HANDS holds up none of the others of its batch.
func TestARowSomebodyHoldsIsLeftForTheNextPass(t *testing.T) {
	i := newInstance(t)
	for n := range 5 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	release := i.hands(`SELECT FROM "MemoryNodes" WHERE id = '3' FOR UPDATE`)
	i.begin()
	i.look(i.runner(nil))
	if s := i.state(); s.Sealed != 4 || s.Found != 5 || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want 5 found and 4 sealed again", s)
	}
	release()
	i.wake()
	i.look(i.runner(nil))
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
}

// hands runs a statement in a transaction of somebody else's, and answers what
// ends it, with nothing changed.
func (i *instance) hands(statement string) (release func()) {
	i.t.Helper()
	_, release = i.begun(statement)
	return release
}

// begun runs a statement in a transaction of somebody else's, and answers what
// commits it and what takes it back.
func (i *instance) begun(statement string) (commit, back func()) {
	i.t.Helper()
	tx, err := i.db.BeginTx(i.ctx, nil)
	if err != nil {
		i.t.Fatal(said(err))
	}
	i.t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.ExecContext(i.ctx, statement); err != nil {
		i.t.Fatalf("%s: %v", statement, said(err))
	}
	return func() {
		if err := tx.Commit(); err != nil {
			i.t.Fatalf("%s: %v", statement, said(err))
		}
	}, func() { _ = tx.Rollback() }
}

// A CHANGE THAT WAITS FOR THE PASS IS THERE AFTERWARDS. Somebody changes a row,
// and deletes another, when the pass has written both and not committed yet. In
// a plain table whoever waited finds the row as it is then. In a chunk of a
// hypertable the server would tell them that there is no such row, without an
// error, and what they did would be gone.
func TestAChangeThatWaitsForThePassIsNotLost(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id text PRIMARY KEY, n int, envelope text)`)
	i.exec(`CREATE TABLE app_events ("at" timestamptz NOT NULL, id text, n int, envelope text)`)
	i.exec(`SELECT create_hypertable('app_events', 'at', chunk_time_interval => interval '1 day')`)
	for _, id := range []string{"changed", "deleted", "left alone"} {
		i.exec(`INSERT INTO app_letters VALUES (?, 0, ?)`, id, i.sealed(i.old, id))
		i.exec(`INSERT INTO app_events VALUES (?, ?, 0, ?)`, i.day(1, 0), id, i.sealed(i.old, id))
		i.store(version{id: id, at: i.day(1, 0), payload: record(i.sealed(i.old, id), 0)})
		i.store(version{id: "packed, " + id, at: i.day(3, 0), payload: record(i.sealed(i.old, id), 0)})
	}
	i.compress("MemoryNodes", i.day(3, 0))
	// What somebody does while the pass is at the first chunk of a table with an
	// old value, at its second, and so on.
	others := map[string][][]string{
		`"MemoryNodes"`: {
			{`UPDATE "MemoryNodes" SET metadata = '{"n": 100}' WHERE id = 'packed, changed'`, `DELETE FROM "MemoryNodes" WHERE id = 'packed, deleted'`},
			{`UPDATE "MemoryNodes" SET metadata = '{"n": 100}' WHERE id = 'changed'`, `DELETE FROM "MemoryNodes" WHERE id = 'deleted'`},
		},
		"app_events":  {{`UPDATE app_events SET n = 100 WHERE id = 'changed'`, `DELETE FROM app_events WHERE id = 'deleted'`}},
		"app_letters": {{`UPDATE app_letters SET n = 100 WHERE id = 'changed'`, `DELETE FROM app_letters WHERE id = 'deleted'`}},
	}
	changed := make(chan string, 8)
	i.begin()
	i.look(i.runner(func(step, table, _ string) {
		if step != "commit" || len(others[table]) == 0 {
			return
		}
		for _, statement := range others[table][0] {
			go func() {
				done, err := i.db.ExecContext(i.ctx, statement)
				if err != nil {
					changed <- fmt.Sprintf("%s: %v", statement, said(err))
					return
				}
				n, _ := done.RowsAffected()
				changed <- fmt.Sprintf("%s: %d", statement, n)
			}()
		}
		others[table] = others[table][1:]
		waitFor(t, "nobody waits for the pass", 10*time.Second, func() bool { return i.waiting() == 2 })
	}))
	for range 8 {
		if got := arrives(t, "a change that waited for the pass", changed); !strings.HasSuffix(got, ": 1") {
			t.Errorf("%s rows, want one", got)
		}
	}
	const records = `"MemoryNodes" WHERE concept = 'v1:test:kept'`
	for table, n := range map[string]string{records: "metadata->>'n'", "app_events": "n", "app_letters": "n"} {
		rows := i.rows(table, "id", n)
		want := map[string]string{"changed": "100", "left alone": "0"}
		if table == records {
			want = map[string]string{"changed": "100", "packed, changed": "100", "left alone": "NULL", "packed, left alone": "NULL"}
		}
		for id, is := range want {
			if rows[id][n] != is {
				t.Errorf("%s: %q says %q, want %q", table, id, rows[id][n], is)
			}
		}
		if len(rows) != len(want) {
			t.Errorf("%s holds %d rows, want %d: somebody has deleted the others", table, len(rows), len(want))
		}
	}
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	i.nothingLeft("app_events", "id", "envelope")
	i.nothingLeft("app_letters", "id", "envelope")
}

// A CHUNK THAT OTHERS WRITE INTO IS ASKED FOR, and nobody waits behind the pass
// while it asks: everybody else who wants to write there would. Whoever writes for
// longer than two seconds loses nothing. The pass waits for them once, for a tenth
// of a second, leaves the rows of that chunk for the next pass, and goes on with
// the others. The same for whoever keeps writers out, and lets others do the same
// beside him.
func TestAChunkSomebodyWritesIntoIsAskedFor(t *testing.T) {
	for _, who := range []string{"a writer", "somebody who builds an index"} {
		t.Run(who, func(t *testing.T) {
			i := newInstance(t)
			for n := range 120 {
				i.store(version{id: fmt.Sprint(n), at: i.day(2, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
			}
			i.store(version{id: "theirs", at: i.day(2, 0)})
			for n := range 5 {
				i.store(version{id: fmt.Sprint(n), at: i.day(1, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
			}
			statement := `UPDATE "MemoryNodes" SET metadata = '{"n": 100}' WHERE id = 'theirs' AND "createdAt" = '` + i.dayText(2) + `'`
			if who != "a writer" {
				statement = `LOCK TABLE ONLY ` + i.chunk("MemoryNodes", i.day(2, 0)) + ` IN SHARE MODE`
			}
			commit, _ := i.begun(statement)
			i.begin()
			tries, began, took := 0, time.Time{}, time.Duration(0)
			// How often the pass is seen waiting for the chunk, of all the times
			// somebody looks while it wants it.
			asked, over, looks, waits := make(chan struct{}), make(chan struct{}), 0, 0
			go func() {
				defer close(over)
				for {
					select {
					case <-asked:
						return
					case <-time.After(10 * time.Millisecond):
					}
					var waiting bool
					if i.db.NewRaw(`SELECT EXISTS (SELECT FROM (`+chunksWanted+`) AS wanted)`).Scan(i.ctx, &waiting) != nil {
						return
					}
					if looks++; waiting {
						waits++
					}
				}
			}()
			i.look(i.runner(func(step, _, until string) {
				switch {
				case !strings.HasPrefix(until, i.day(1, 0).Format(time.DateOnly)): // the end of that chunk's time
				case step == "write":
					tries, began = tries+1, time.Now()
				case step == "through":
					took = time.Since(began)
					close(asked)
				}
			}))
			<-over
			if tries != 1 || took < 2*time.Second || took > 10*time.Second {
				t.Errorf("the pass tried %d times to write into that chunk, and left it after %v: want one try, of a little more than two seconds", tries, took)
			}
			if looks < 10 || waits > looks/3 {
				t.Errorf("while it asked for the chunk the pass was seen waiting for it %d times out of %d, and everybody else behind it: want hardly ever", waits, looks)
			}
			if s := i.state(); s.Sealed != 5 || s.Found != 125 || s.Pass != 1 || s.Place != "" || s.HeldBy != "" {
				t.Errorf("the pass says %+v, want the other chunk sealed again, all of them found, and nothing held against a table", s)
			}
			commit()
			i.wake()
			i.look(i.runner(nil))
			i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
			if s := i.state(); s.Sealed != 125 {
				t.Errorf("the second pass says %+v, want all of them sealed again", s)
			}
			if who == "a writer" && i.rows(`"MemoryNodes"`, recordKey, "metadata->>'n'")["theirs "+i.dayText(2)]["metadata->>'n'"] != "100" {
				t.Error("what they wrote is gone")
			}
		})
	}
}

// THE CHUNK OF TODAY IS IN USE MOST OF THE TIME, because everybody stores their
// new records there. The pass gets a moment in which it is free for each of its
// transactions. So one pass seals everything in it, and nobody loses what they
// store.
func TestAChunkEverybodyWritesIntoIsSealedInOnePass(t *testing.T) {
	const values = 1000
	i := newInstance(t)
	i.exec(`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload)
		SELECT 'r' || n, ?::timestamptz + n * interval '1 second', 'somebody', 'v1:test:kept', 'object', '{}', jsonb_build_object('value', ?::text) FROM generate_series(1, ?) n`, i.day(1, 0), i.sealed(i.old, "words"), values)
	i.begin()
	over, stored := make(chan struct{}), make(chan int, 1)
	go func() {
		n, failed := 0, false
		for going := true; going; n++ {
			_, err := i.db.ExecContext(i.ctx, fmt.Sprintf(`BEGIN; INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload)
				VALUES ('%d', '%s', 'somebody', 'v1:test:new', 'object', '{}', '{}'); SELECT pg_sleep(0.3); COMMIT`, n, i.day(1, 20*time.Hour).Format(time.RFC3339)))
			failed = failed || err != nil
			select {
			case <-over:
				going = false
			case <-time.After(300 * time.Millisecond):
			}
		}
		if failed {
			n = -1
		}
		stored <- n
	}()
	waitFor(t, "nobody stores anything", 10*time.Second, func() (is bool) {
		i.ask(`SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep')`, nil, &is)
		return is
	})
	i.look(i.runner(nil))
	close(over)
	if s := i.state(); s.Pass != 1 || s.Sealed != values || s.Found != values {
		t.Errorf("the pass says %+v, want all %d values sealed again", s, values)
	}
	n := arrives(t, "the end of what they store", stored)
	var there int
	if i.ask(`SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:test:new'`, nil, &there); there != n {
		t.Errorf("somebody has stored %d records (-1: not all could be), and %d are there", n, there)
	}
}

// A CHUNK IS NEVER FREE when somebody always begins before the last one has ended.
// Whoever only asks for it never gets it. So the pass waits for its turn in the
// end, and gets it when those who were there before it are done. Here somebody is
// done as soon as the pass waits for them, and not before.
func TestAChunkThatIsNeverFreeIsWaitedFor(t *testing.T) {
	i := newInstance(t)
	for n := range 5 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	tx, err := i.db.BeginTx(i.ctx, nil)
	if err != nil {
		t.Fatal(said(err))
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(i.ctx, `UPDATE "MemoryNodes" SET metadata = '{"n": 100}' WHERE id = '3'`); err != nil {
		t.Fatal(said(err))
	}
	i.begin()
	over, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for waited := false; !waited; time.Sleep(5 * time.Millisecond) {
			select {
			case <-over:
				done <- nil
				return
			default:
			}
			if err := i.db.NewRaw(`SELECT EXISTS (SELECT FROM (`+chunksWanted+`) AS wanted)`).Scan(i.ctx, &waited); err != nil {
				done <- said(err)
				return
			}
		}
		done <- tx.Commit()
	}()
	// This machine may be too busy to end their transaction while a pass waits.
	for s := i.state(); s.Sealed < 5 && s.Pass < 4; s = i.state() {
		i.wake()
		i.look(i.runner(nil))
	}
	close(over)
	if err := arrives(t, "the end of their transaction", done); err != nil {
		t.Fatal(err)
	}
	if s := i.state(); s.Sealed != 5 {
		t.Errorf("after some passes it says %+v, want all five values sealed again", s)
	}
	if n := i.rows(`"MemoryNodes"`, "id", "metadata->>'n'")["3"]["metadata->>'n'"]; n != "100" {
		t.Errorf("what they wrote is %q, want it there", n)
	}
}

// A NODE THAT IS TOLD TO STOP while it asks for a chunk stops at once, and gives
// back the lease.
func TestANodeThatAsksForAChunkStopsAtOnce(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	defer i.hands(`LOCK TABLE ` + i.chunk("MemoryNodes", i.day(1, 0)) + ` IN SHARE MODE`)()
	i.begin()
	ctx, cancel := context.WithCancel(i.ctx)
	defer cancel()
	var told time.Time
	if err := i.runner(func(step, _, _ string) {
		if step == "write" {
			time.AfterFunc(200*time.Millisecond, func() {
				told = time.Now()
				cancel()
			})
		}
	}).look(ctx); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(told); took > time.Second {
		t.Errorf("it took the node %v to stop, want no more than a moment", took)
	}
	if s := i.state(); s.Pass != 1 || s.Place == "" || !s.Free {
		t.Errorf("the state is %+v, want the place it was at, and the lease given back", s)
	}
}

// A NODE THAT FREEZES WITH A CHUNK IN ITS HANDS, because its machine is moved or
// its network is gone, keeps everybody from storing anything there. The server
// waits for it for a second, and then takes back what it had not committed. Its
// work goes on from its place, like after any other stop.
func TestANodeThatFreezesWithAChunkInItsHands(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.begin()
	r, err := i.service().NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	var waited time.Duration
	freezes := sync.OnceFunc(func() {
		start := time.Now()
		i.store(version{id: "2", at: i.day(1, time.Hour)}) // the node stands still until somebody has stored it
		waited = time.Since(start)
	})
	r.seen = func(step, _, _ string) {
		if step == "commit" {
			freezes()
		}
	}
	if err := r.look(i.ctx); err == nil {
		t.Error("the node goes on as if it still had the chunk")
	}
	if waited < 100*time.Millisecond || waited > 5*time.Second {
		t.Errorf("somebody who stores a record there waited %v, want about a second", waited)
	}
	if s := i.state(); s.Sealed != 0 {
		t.Errorf("the pass says %+v, want nothing sealed again yet", s)
	}
	i.wake()
	i.look(r)
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	if s := i.state(); s.Sealed != 1 || s.Pass != 1 {
		t.Errorf("the pass says %+v, want that it went on, and sealed the value again", s)
	}
}

// ONE CHUNK IN SOMEBODY'S HANDS KEEPS NONE OF THE OTHERS. However many rows of
// its own chunk a transaction writes, it asks for no other.
func TestAChunkSomebodyHoldsKeepsNoneOfTheOthers(t *testing.T) {
	i := newInstance(t)
	for day := range 4 {
		for n := range 60 {
			i.store(version{id: fmt.Sprint(n), at: i.day(day+1, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
		}
	}
	release := i.hands(`LOCK TABLE ` + i.chunk("MemoryNodes", i.day(2, 0)) + ` IN ACCESS EXCLUSIVE MODE`)
	i.begin()
	transactions := map[string]int{}
	i.look(i.runner(func(step, _, until string) {
		if step == "commit" {
			transactions[until[:len(time.DateOnly)]]++
		}
	}))
	want := map[string]int{}
	for _, day := range []int{4, 3, 1} {
		want[i.day(day-1, 0).Format(time.DateOnly)] = 2
	}
	if fmt.Sprint(transactions) != fmt.Sprint(want) {
		t.Errorf("sixty rows of each chunk that nobody holds went in %v transactions, by the end of the chunk's time: want %v", transactions, want)
	}
	if s := i.state(); s.Sealed != 180 || s.Found <= 180 {
		t.Errorf("the pass says %+v, want the three other chunks sealed again, and more found", s)
	}
	release()
}

// A TRANSACTION THAT HOLDS A CHUNK IS SHORTER THAN ONE THAT HOLDS ITS ROWS
// ALONE, because whoever stores anything new in the chunk waits for its end. A
// row takes twenty milliseconds here, so no transaction has more than three.
func TestAChunkIsHeldForAMomentOnly(t *testing.T) {
	i := newInstance(t)
	for n := range 12 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	i.exec(`CREATE FUNCTION takes_a_while() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.02); RETURN NEW; END $$`)
	i.exec(`CREATE TRIGGER slow BEFORE UPDATE ON "MemoryNodes" FOR EACH ROW EXECUTE FUNCTION takes_a_while()`)
	i.begin()
	r, err := i.service().NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	transactions := 0
	r.seen = func(step, _, _ string) {
		if step == "commit" {
			transactions++
		}
	}
	i.look(r)
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	if s := i.state(); s.Sealed != 12 || s.Found != 12 || transactions < 4 {
		t.Errorf("after %d transactions the pass says %+v, want twelve values sealed again in at least four", transactions, s)
	}
}

// A TRANSACTION TAKES ONE ROW AT LEAST, however late it comes to it. Otherwise a
// node that is slow to work would take none, or take a row for written that it
// has not touched. The same when one row stands in the way, and each goes alone.
func TestATransactionTakesOneRowAtLeast(t *testing.T) {
	i := newInstance(t)
	for n := range 5 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	release := i.hands(`SELECT FROM "MemoryNodes" WHERE id = '3' FOR UPDATE`)
	i.begin()
	r := i.runner(nil)
	r.chunkTime = 0 // it is over before the first row
	i.look(r)
	if s := i.state(); s.Sealed != 4 || s.Found != 5 {
		t.Errorf("the pass says %+v, want five values found, and all sealed again but the one in somebody's hands", s)
	}
	release()
	i.wake()
	i.look(r)
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
}

// A pass over a kind of a thousand records writes each once, and in
// transactions of at most fifty.
func TestAThousandRecordsInShortTransactions(t *testing.T) {
	i := newInstance(t)
	value := i.sealed(i.old, "the same in all")
	i.exec(`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload)
		SELECT 'r' || n, ?::timestamptz + n * interval '1 second', 'somebody', 'v1:test:kept', 'object', '{"$id": "a-schema"}', jsonb_build_object('value', ?::text) FROM generate_series(1, 1030) n`,
		i.day(1, 0), value)
	i.countUpdates(`"MemoryNodes"`)
	i.begin()
	transactions := 0
	i.look(i.runner(func(step, _, _ string) {
		if step == "commit" {
			transactions++
		}
	}))
	if s := i.state(); s.Found != 1030 || s.Sealed != 1030 || transactions != 21 {
		t.Errorf("the pass says %+v after %d transactions, want 1030 values in 21", s, transactions)
	}
	updates := i.updates()
	if len(updates) != 1030 {
		t.Errorf("%d rows were written, want 1030", len(updates))
	}
	for row, n := range updates {
		if n != 1 {
			t.Errorf("row %s was written %d times", row, n)
		}
	}
	// One old value has become one new one, in all of them.
	var distinct int
	i.ask(`SELECT count(DISTINCT payload->>'value') FROM ? WHERE id LIKE 'r%'`, []any{bun.Ident("MemoryNodes")}, &distinct)
	if distinct != 1 {
		t.Errorf("one old value has become %d new ones", distinct)
	}
}

// LARGE ROWS ARE TAKEN A FEW AT A TIME. The server lays aside what a FETCH asks
// for before it sends the first row, on its disk when it is much, and this
// process holds what it is about to write. Here are 120 MB in thirty rows.
func TestLargeRowsAreTakenAFewAtATime(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_pictures (id int PRIMARY KEY, content jsonb)`)
	for n := range 30 {
		i.exec(`INSERT INTO app_pictures VALUES (?, jsonb_build_object('picture', repeat('a picture in words. ', 200000), 'note', ?::text))`, n, i.sealed(i.old, fmt.Sprint(n)))
	}
	i.begin()
	transactions, aside := 0, int64(0)
	i.look(i.runner(func(step, _, _ string) {
		switch step {
		case "write":
			var now int64
			i.ask(`SELECT coalesce(sum(size), 0)::bigint FROM pg_ls_tmpdir()`, nil, &now)
			aside = max(aside, now)
		case "commit":
			transactions++
		}
	}))
	i.nothingLeft("app_pictures", "id", "content->>'note'")
	t.Logf("%d transactions, at most %d MB aside", transactions, aside>>20)
	if transactions < 6 || aside == 0 || aside > 60<<20 {
		t.Errorf("30 rows of 4 MB went in %d transactions, with up to %d MB aside: want no more than 16 MB in one, and never all of it aside", transactions, aside>>20)
	}
}
