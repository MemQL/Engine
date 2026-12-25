package masterkey

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uptrace/bun/driver/pgdriver"
)

// A STOPPED PASS GOES ON WHERE IT WAS. The node stops after the second chunk;
// it gives its lease back, so another node goes on at once, from the third.
func TestAStoppedPassGoesOnWhereItWas(t *testing.T) {
	i := newInstance(t)
	for day := range 4 {
		i.store(version{id: fmt.Sprint(day), at: i.day(day+1, 0), payload: record(i.sealed(i.old, fmt.Sprint(day)), day)})
	}
	i.begin()
	ctx, stop := context.WithCancel(i.ctx)
	var first, second []string
	r := i.runner(func(step, table, until string) {
		if step == "read" {
			if first = append(first, table+until); len(first) == 3 {
				stop()
			}
		}
	})
	if err := r.look(ctx); err != nil {
		t.Errorf("a node that stops says %v", err)
	}
	if s := i.state(); s.Pass != 1 || s.Place == "" || !s.Free {
		t.Errorf("after the stop it says %+v, want its place, and the lease given back", s)
	}
	i.look(i.runner(func(step, table, until string) {
		if step == "read" {
			second = append(second, table+until)
		}
	}))
	if len(second) == 0 || second[0] != first[2] || slices.Contains(second, first[0]) || slices.Contains(second, first[1]) {
		t.Errorf("the first node read %q, and the second %q: want it to begin with the third", first, second)
	}
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	if s := i.state(); s.Pass != 1 || s.Found != 4 || s.Sealed != 4 {
		t.Errorf("the pass of two nodes says %+v, want one pass with four values", s)
	}
}

// The same among the other tables: the second node begins with the one the
// first was stopped at.
func TestAPassStoppedAmongTheTablesGoesOnWhereItWas(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_a", "app_b", "app_c"} {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
		i.exec(`INSERT INTO `+table+` VALUES (1, ?)`, i.sealed(i.old, table))
	}
	i.begin()
	ctx, stop := context.WithCancel(i.ctx)
	r := i.runner(func(step, table, _ string) {
		if step == "read" && table == "app_b" {
			stop()
		}
	})
	if err := r.look(ctx); err != nil {
		t.Errorf("a node that stops says %v", err)
	}
	if s := i.state(); s.Place != "app_a" {
		t.Errorf("the place is %q, want the table it was through with", s.Place)
	}
	var read []string
	i.look(i.runner(func(step, table, _ string) {
		if step == "read" {
			read = append(read, table)
		}
	}))
	if len(read) < 2 || !slices.Equal(read[:2], []string{"app_b", "app_c"}) {
		t.Errorf("the second node read %q, want it to begin with app_b", read)
	}
}

// ONE NODE WORKS AT A TIME. Two nodes run as they do in a program, and every row
// is written once.
func TestOnlyOneNodeWorksAtATime(t *testing.T) {
	i := newInstance(t)
	const records = 400
	for n := range records {
		i.store(version{id: fmt.Sprint(n), at: i.day(1+n%3, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	i.countUpdates(`"MemoryNodes"`)
	i.begin()
	var nodes [2]*Runner
	for n := range nodes {
		nodes[n] = i.runner(nil)
		nodes[n].lookEvery = 5 * time.Millisecond
	}
	for _, r := range nodes {
		r.Start(i.ctx)
	}
	waitFor(t, "the two nodes made no pass", time.Minute, func() bool { s := i.state(); return s.Pass >= 1 && s.Place == "" })
	for _, r := range nodes {
		r.Stop(i.ctx)
	}
	updates := i.updates()
	if len(updates) != records {
		t.Errorf("%d rows were written, want %d", len(updates), records)
	}
	for row, n := range updates {
		if n != 1 {
			t.Errorf("row %s was written %d times", row, n)
		}
	}
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
}

// A NODE THAT SLEPT THROUGH ITS LEASE WRITES NOTHING. It has read its rows and
// sealed them when the machine it runs on stands still. Its lease runs out,
// another node does the work, and when the first wakes up, with its rows in its
// hands, it is refused.
func TestANodeThatWakesUpAfterItsLeaseWritesNothing(t *testing.T) {
	i := newInstance(t)
	for n := range 3 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	i.begin()
	other := i.runner(nil)
	asleep, awake := make(chan struct{}), make(chan struct{})
	first := i.runner(func(step, _, _ string) {
		if step == "write" {
			close(asleep)
			<-awake
		}
	})
	first.watchEvery = time.Hour // its keeper sleeps too
	result := make(chan error, 1)
	go func() { result <- first.look(i.ctx) }()
	arrives(t, "the first node to have its rows in its hands", asleep)

	// While the lease lasts, nobody else takes the work.
	i.look(other)
	if s := i.state(); s.Generation != 1 || s.Sealed != 0 || s.Free {
		t.Fatalf("another node went to work beside the one that holds the lease: %+v", s)
	}
	i.wake()
	i.look(other)
	done, rows := i.state(), i.rows(`"MemoryNodes"`, "id", "xmin", "payload")
	if done.Sealed != 3 || done.Generation != 2 {
		t.Fatalf("the other node did not do the work: %+v", done)
	}

	close(awake)
	if err := arrives(t, "the first node to end", result); !errors.Is(err, errLeaseLost) {
		t.Errorf("the first node says %v, want that it lost the lease", err)
	}
	if after := i.rows(`"MemoryNodes"`, "id", "xmin", "payload"); fmt.Sprint(after) != fmt.Sprint(rows) {
		t.Error("the first node wrote after another had taken over")
	}
	if s := i.state(); s != done {
		t.Errorf("the first node changed the state from %+v to %+v", done, s)
	}
}

// The lease lasts a minute, and is renewed while the work goes on, also when a
// single step of it takes long.
func TestTheLeaseIsKeptThroughALongStep(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.begin()
	left := func() (seconds float64) {
		i.ask(`SELECT extract(epoch FROM lease_until - clock_timestamp()) FROM master_key_replacement`, nil, &seconds)
		return seconds
	}
	reached := false
	r := i.runner(func(step, _, _ string) {
		if step != "write" {
			return
		}
		reached = true
		if s := left(); s > 60 || s < 50 {
			t.Errorf("the lease lasts another %.1f seconds, want a minute from when it was taken", s)
		}
		i.exec(`UPDATE master_key_replacement SET lease_until = clock_timestamp() + interval '2 seconds'`)
		waitFor(t, "the lease was not renewed during a long step", 10*time.Second, func() bool { return left() > 50 })
	})
	r.renewEvery = 100 * time.Millisecond
	i.look(r)
	if !reached {
		t.Error("no step was reached")
	}
}

// A NODE WHOSE LEASE IS TAKEN STOPS AT ONCE. Two nodes that read are one too
// many, so its keeper, who finds out first, does not let it begin the next read.
// And with rows in its hands it does not even try to write them: a table's own
// triggers are not called, and nobody has to wait for a row.
func TestANodeWhoseLeaseIsTakenStops(t *testing.T) {
	for at, want := range map[string][]string{
		"read":  {"read", "write", "commit", "through", "read"},
		"write": {"read", "write", "commit", "through", "read", "write"},
	} {
		t.Run(at, func(t *testing.T) {
			i := newInstance(t)
			for day := range 3 {
				i.store(version{id: fmt.Sprint(day), at: i.day(day+1, 0), payload: record(i.sealed(i.old, fmt.Sprint(day)), day)})
			}
			// A sequence keeps what a transaction that is taken back has done to it.
			i.exec(`CREATE SEQUENCE tries`)
			i.exec(`CREATE FUNCTION tried() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM nextval('tries'); RETURN NEW; END $$`)
			i.exec(`CREATE TRIGGER tried BEFORE UPDATE ON "MemoryNodes" FOR EACH ROW EXECUTE FUNCTION tried()`)
			i.begin()
			var steps []string
			r := i.runner(func(step, _, until string) {
				if until < "2000" {
					return // the Engine's own first rows, in a chunk before those of this test
				}
				if steps = append(steps, step); step != at || len(steps) < 4 {
					return
				}
				i.exec(`UPDATE master_key_replacement SET generation = generation + 1, lease_until = clock_timestamp() + interval '1 minute'`)
				if at == "read" {
					time.Sleep(500 * time.Millisecond) // for its keeper to find out
				}
			})
			r.renewEvery = 50 * time.Millisecond
			if at == "write" {
				r.renewEvery = time.Hour // its keeper has not found out yet
			}
			if err := r.look(i.ctx); !errors.Is(err, errLeaseLost) {
				t.Errorf("the node says %v, want that it lost the lease", err)
			}
			if !slices.Equal(steps, want) {
				t.Errorf("the node went through %q, want %q", steps, want)
			}
			var tries int
			if i.ask(`SELECT last_value FROM tries`, nil, &tries); tries != 1 {
				t.Errorf("%d rows were to be written, want the one from before the lease was taken", tries)
			}
			if s := i.state(); s.Generation != 2 || s.Free || s.Sealed != 1 {
				t.Errorf("the state is %+v, want the other node's lease, and one value sealed again", s)
			}
		})
	}
}

// A NODE WITH OTHER KEYS LEAVES THE WORK ALONE: it could open nothing, and would
// say that it found nothing.
func TestANodeWithOtherKeysLeavesTheWorkAlone(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.begin()
	before := i.state()
	for what, keys := range map[string][2]string{
		"the keys the other way round": {i.old, i.new},
		"another new key":              {i.other, i.old},
		"another old key":              {i.new, i.other},
	} {
		i.hold(keys[0], keys[1])
		r := i.runner(nil)
		i.hold(i.new, i.old)
		i.look(r)
		if after := i.state(); after != before {
			t.Errorf("a node with %s changed the state to %+v", what, after)
		}
	}
	i.look(i.runner(nil))
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)

	i.hold(i.new, "")
	if r, err := i.service().NewRunner(); err == nil || r != nil {
		t.Error("a node with one key has a runner")
	}
}

// THE PROCESS IS KILLED, with nothing run on its way out: with rows read and
// sealed in its hands, and with rows written in a transaction it never ends.
// Every row is what it was, or sealed again and counted. Nobody goes on while
// the dead one's lease lasts, and once it has run out another does.
func TestAKilledProcessLosesNothing(t *testing.T) {
	if spec := os.Getenv(killedProcessEnv); spec != "" {
		workUntilKilled(t, spec)
		return
	}
	for _, step := range []string{"write", "commit"} {
		t.Run(step, func(t *testing.T) {
			i := newInstance(t)
			for n := range 120 {
				i.store(version{id: fmt.Sprint(n), at: i.day(1, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
			}
			before := i.rows(`"MemoryNodes"`, recordKey, recordColumns...)
			i.begin()

			cmd := exec.Command(os.Args[0], "-test.run=^TestAKilledProcessLosesNothing$", "-test.count=1", "-test.timeout=2m")
			cmd.Env = append(os.Environ(), killedProcessEnv+"="+step+" "+i.dsn)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			for lines := bufio.NewScanner(out); ; {
				if !lines.Scan() {
					t.Fatal("the process ended before it got to its second transaction")
				}
				if lines.Text() == inTheMiddle {
					break
				}
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()

			// Another node looks for work all the time. It finds none while the dead
			// one's lease lasts, here a second more, and then goes on.
			other := i.runner(nil)
			other.lookEvery = 20 * time.Millisecond
			i.exec(`UPDATE master_key_replacement SET lease_until = clock_timestamp() + interval '1 second'`)
			killed := time.Now()
			other.Start(i.ctx)
			waitFor(t, "nobody goes on", 30*time.Second, func() bool {
				s := i.state()
				if s.Generation == 1 && s.Sealed != 50 {
					t.Fatalf("after the kill it says %+v, want the first fifty", s)
				}
				if s.Generation > 1 && time.Since(killed) < 900*time.Millisecond {
					t.Fatal("another node went on while the lease of the dead one lasted")
				}
				return s.Pass == 1 && s.Place == ""
			})
			other.Stop(i.ctx)
			i.onlySealedAgain(`"MemoryNodes"`, before, i.rows(`"MemoryNodes"`, recordKey, recordColumns...))
			if s := i.state(); s.Pass != 1 || s.Found != 120 || s.Sealed != 120 || s.Place != "" {
				t.Errorf("the pass says %+v, want one pass with 120 values, each counted once", s)
			}
		})
	}
}

// killedProcessEnv has a process of this test binary work on an instance until
// it is killed: the step it stands still at, and the instance.
const killedProcessEnv = "MEMQL_TEST_MASTER_KEY_KILLED"

const inTheMiddle = "in the middle of the second transaction"

func workUntilKilled(t *testing.T, spec string) {
	step, dsn, _ := strings.Cut(spec, " ")
	i := &instance{t: t, ctx: t.Context(), dsn: dsn, log: &lockedBuffer{}}
	i.db = openPool(dsn)
	n := 0
	r := i.runner(func(at, _, _ string) {
		if at != step {
			return
		}
		if n++; n == 2 {
			fmt.Println(inTheMiddle)
			select {}
		}
	})
	_ = r.look(i.ctx)
}

// THE CONNECTION IS GONE, at each step of the work. The node says so, loses
// nothing, and goes on when its lease has run out.
func TestALostConnectionLosesNothing(t *testing.T) {
	for _, step := range []string{"read", "write", "commit"} {
		t.Run(step, func(t *testing.T) {
			i := newInstance(t)
			for n := range 120 {
				i.store(version{id: fmt.Sprint(n), at: i.day(1, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
			}
			before := i.rows(`"MemoryNodes"`, recordKey, recordColumns...)
			i.begin()
			n := 0
			r := i.runner(func(at, table, _ string) {
				if at == step {
					if n++; n == 2 && i.cutSessions() == 0 {
						t.Error("there was no connection to cut")
					}
				}
			})
			if err := r.look(i.ctx); err == nil {
				t.Error("a node that lost its connection says nothing of it")
			}
			for tries := 0; i.state().Pass == 0 || i.state().Place != ""; tries++ {
				if tries == 3 {
					t.Fatal("the work does not go on")
				}
				i.wake()
				i.look(r)
			}
			i.onlySealedAgain(`"MemoryNodes"`, before, i.rows(`"MemoryNodes"`, recordKey, recordColumns...))
			if s := i.state(); s.Pass != 1 || s.Found != 120 || s.Sealed != 120 || s.HeldBy != "" {
				t.Errorf("the pass says %+v, want one pass with 120 values, each counted once", s)
			}
		})
	}
}

// THE DATABASE STOPS ANSWERING and keeps the connection: no error comes, and
// nothing else. No wait is without a limit, so the node stops, wherever it is,
// and the work goes on when there is an answer again.
//
// One case is a node that is gone without a word: the server still has its
// transaction, waits for the next statement, and takes it back by itself after
// some seconds. In another the server has done what it was asked, and only its
// answer is lost.
func TestADatabaseThatStopsAnsweringIsNotWaitedFor(t *testing.T) {
	const nothing, everything = 0, math.MaxInt
	for what, silence := range map[string]struct {
		at                 string
		questions, answers int // how many bytes still get through
	}{
		"before a read":                  {"read", nothing, nothing},
		"in the middle of an answer":     {"read", everything, 200_000},
		"before a write":                 {"write", nothing, nothing},
		"before a commit":                {"commit", nothing, nothing},
		"after a commit, with no answer": {"commit", everything, nothing},
	} {
		t.Run(what, func(t *testing.T) {
			i := newInstance(t)
			for n := range 120 {
				payload := fmt.Sprintf(`{"value": %q, "n": %d, "words": %q}`, i.sealed(i.old, fmt.Sprint(n)), n, strings.Repeat("words, ", 1500))
				i.store(version{concept: fmt.Sprint("v1:test:kind", n/50), id: fmt.Sprint(n), at: i.day(1, time.Duration(n)*time.Second), payload: payload})
			}
			before := i.rows(`"MemoryNodes"`, recordKey, recordColumns...)
			i.begin()
			line := newLine(t, i.dsn)
			s := i.service()
			s.OpenSession = i.openSession(line.dsn)
			r, err := s.NewRunner()
			if err != nil {
				t.Fatal(err)
			}
			r.watchEvery, r.smallLimit, r.writeLimit, r.chunkTime = 50*time.Millisecond, 3*time.Second, 6*time.Second, time.Minute
			n := 0
			r.seen = func(at, _, _ string) {
				if at == silence.at {
					if n++; n == 2 {
						line.letThrough(silence.questions, silence.answers)
					}
				}
			}
			start, result := time.Now(), make(chan error, 1)
			go func() { result <- r.look(i.ctx) }()
			if err := arrives(t, "the node to give up", result); err == nil {
				t.Error("the node says nothing of it")
			}
			if took := time.Since(start); took > 30*time.Second {
				t.Errorf("the node waited %v", took)
			}
			sealed := map[string]int64{"write": 50, "commit": 50}[silence.at]
			if silence.at == "commit" && silence.questions > 0 {
				sealed = 100
				if !slices.Contains(i.invalidated, "v1:test:kind1") {
					t.Errorf("Invalidate was called for %q, want also the kind whose commit got no answer", slices.Compact(i.invalidated))
				}
			}
			if s := i.state(); s.Sealed != sealed || s.Found != sealed || s.Pass != 1 {
				t.Errorf("the state is %+v, want %d values sealed again", s, sealed)
			}

			if silence.at == "commit" {
				waitFor(t, "the transaction of a node that is gone still holds its rows", 20*time.Second, func() bool {
					var free int
					i.ask(`SELECT count(*) FROM (SELECT FROM master_key_replacement FOR UPDATE SKIP LOCKED) AS free`, nil, &free)
					return free == 1
				})
			} else {
				i.cutSessions()
			}
			i.wake()
			i.look(i.runner(nil))
			i.onlySealedAgain(`"MemoryNodes"`, before, i.rows(`"MemoryNodes"`, recordKey, recordColumns...))
			if s := i.state(); s.Sealed != 120 || s.Found != 120 || s.Pass != 1 || s.Place != "" || s.HeldBy != "" {
				t.Errorf("at last the state is %+v, want one pass with 120 values, each counted once", s)
			}
		})
	}
}

// line is a connection to the server that can go silent: what does not get
// through is lost, and nobody is told.
type line struct {
	dsn string
	mu  sync.Mutex
	// How many bytes still get through, in each direction.
	questions, answers int
	// How many more questions there are until the node is gone (goneAfter), and the
	// ends of its connections.
	until int
	ends  []net.Conn
	// How long each megabyte of the questions takes.
	each time.Duration
	// How often a chunk was asked for, and how often the server has answered with
	// an error. And whether a transaction was taken back since goneAfter.
	asked, errors int
	takenBack     bool
	// Who hears what a node asks, and what it is told (listen).
	asks, tells func([]byte)
}

func newLine(t *testing.T, dsn string) *line {
	t.Helper()
	to, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	server := to.Host
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	to.Host = listener.Addr().String()
	l := &line{dsn: to.String(), questions: math.MaxInt, answers: math.MaxInt}
	carry := func(to io.Writer, from io.Reader, left *int, sees func([]byte)) {
		buf := make([]byte, 256<<10)
		for {
			n, err := from.Read(buf)
			if err != nil {
				return
			}
			l.mu.Lock()
			n = min(n, *left)
			*left -= n
			sees(buf[:n])
			takes, last, hears := time.Duration(0), []net.Conn(nil), l.tells
			if left == &l.questions {
				hears = l.asks
				takes = l.each * time.Duration(n) / (1 << 20)
				if l.until--; l.until == 0 {
					l.questions, l.answers, last = 0, 0, l.ends
				}
			}
			l.mu.Unlock()
			if hears != nil {
				hears(buf[:n])
			}
			time.Sleep(takes)
			if _, err := to.Write(buf[:n]); err != nil {
				return
			}
			for _, end := range last {
				_ = end.Close()
			}
		}
	}
	go func() {
		for {
			here, err := listener.Accept()
			if err != nil {
				return
			}
			there, err := net.Dial("tcp", server)
			if err != nil {
				_ = here.Close()
				return
			}
			t.Cleanup(func() { _ = here.Close(); _ = there.Close() })
			l.mu.Lock()
			l.ends = append(l.ends, here)
			l.mu.Unlock()
			go carry(there, here, &l.questions, func(b []byte) {
				l.asked += bytes.Count(b, []byte("NOWAIT"))
				l.takenBack = l.takenBack || bytes.Contains(b, []byte("ROLLBACK"))
			})
			go carry(here, there, &l.answers, l.errorsIn())
		}
	}()
	return l
}

// errorsIn counts the errors in what a server says. Each of its messages is a
// letter, the length of what follows in four bytes, those included, and that.
func (l *line) errorsIn() func([]byte) {
	var head []byte
	rest := 0
	return func(b []byte) {
		for len(b) > 0 {
			if rest > 0 {
				n := min(rest, len(b))
				rest, b = rest-n, b[n:]
				continue
			}
			if head, b = append(head, b[0]), b[1:]; len(head) == 5 {
				if head[0] == 'E' {
					l.errors++
				}
				rest, head = int(binary.BigEndian.Uint32(head[1:]))-4, nil
			}
		}
	}
}

func (l *line) counted() (asked, errors int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.asked, l.errors
}

// listen has somebody hear what a node asks, and what it is told, before that goes on.
// They can change it, or hold it back.
func (l *line) listen(asks, tells func([]byte)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asks, l.tells = asks, tells
}

func (l *line) letThrough(questions, answers int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.questions, l.answers = questions, answers
}

// goneAfter has the node gone after so many more questions: the last one gets
// through, and its answer is lost. The server is told nothing of it.
func (l *line) goneAfter(questions int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.until, l.takenBack = questions, false
}

func (l *line) isTakenBack() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.takenBack
}

// AFTER WHICHEVER QUESTION A NODE IS GONE that has a chunk in its hands, the server
// takes the chunk back within moments. Its limit for a transaction that stands
// still runs from an answer that says it is ready for the next statement, and not
// every answer says so. The node is gone here after each question of one
// transaction in turn, from the one for the chunk on.
func TestANodeThatIsGoneAfterAnyQuestionHoldsNoChunk(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_events ("at" timestamptz NOT NULL, envelope text)`)
	i.exec(`SELECT create_hypertable('app_events', 'at', chunk_time_interval => interval '1 day')`)
	i.exec(`CREATE FUNCTION throws_away() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$`)
	i.exec(`CREATE TRIGGER throws_away BEFORE UPDATE ON app_events FOR EACH ROW EXECUTE FUNCTION throws_away()`)
	i.exec(`INSERT INTO app_events VALUES (?, ?)`, i.day(1, 0), i.sealed(i.old, "an event"))
	i.begin()
	for questions, over := 3, false; !over; questions++ {
		line := newLine(t, i.dsn)
		s := i.service()
		s.OpenSession = i.openSession(line.dsn)
		r, err := s.NewRunner()
		if err != nil {
			t.Fatal(err)
		}
		r.watchEvery, r.renewEvery, r.chunkIdle = time.Hour, time.Hour, 200*time.Millisecond // and its keeper asks nothing
		r.seen = func(step, table, _ string) {
			if step == "write" && table == "app_events" {
				line.goneAfter(questions)
			}
		}
		if err := r.look(i.ctx); err == nil {
			t.Fatal("the node says nothing of it")
		}
		waitFor(t, fmt.Sprintf("the node is gone after %d questions, and the server has not taken the chunk back", questions), 10*time.Second, func() bool {
			var held int
			i.ask(`SELECT count(*) FROM (`+chunksInHand+`) AS held`, nil, &held)
			return held == 0
		})
		over = line.isTakenBack() // its last question, because the table refuses the row
		i.wake()
	}
}

// NO STATEMENT STAYS BEHIND ITS TRANSACTION, whether that was committed or taken
// back. The session lasts as long as the pass, and the server would keep the
// statements of every transaction of a large table until then.
func TestNoStatementStaysBehindItsTransaction(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_ledger", "app_letters"} {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
		i.exec(`INSERT INTO `+table+` SELECT n, ? FROM generate_series(1, 3) AS n`, i.sealed(i.old, "words"))
	}
	i.exec(`CREATE FUNCTION throws_away() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$`)
	i.exec(`CREATE TRIGGER throws_away BEFORE UPDATE ON app_ledger FOR EACH ROW EXECUTE FUNCTION throws_away()`)
	i.begin()
	s := i.service()
	open := s.OpenSession
	var writer *sql.Conn // the first one that a pass opens
	s.OpenSession = func(ctx context.Context) (*sql.Conn, func(), error) {
		conn, done, err := open(ctx)
		if writer == nil {
			writer = conn
		}
		return conn, done, err
	}
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	r.watchEvery, r.renewEvery = time.Hour, time.Hour // its keeper leaves the session alone
	left := map[string]int{}
	r.seen = func(step, table, _ string) {
		if step == "through" && strings.HasPrefix(table, "app_") {
			var n int
			if err := writer.QueryRowContext(i.ctx, `SELECT count(*) FROM pg_prepared_statements`).Scan(&n); err != nil {
				t.Error(err)
			}
			left[table] = n
		}
	}
	i.look(r)
	if s := i.state(); s.Sealed != 3 || s.Found != 6 {
		t.Errorf("the pass says %+v, want one table sealed again, and one that refuses", s)
	}
	if !maps.Equal(left, map[string]int{"app_ledger": 0, "app_letters": 0}) {
		t.Errorf("after the transactions of each table the session has so many statements left: %v, want none", left)
	}
}

// A CHUNK IS ASKED FOR A HUNDRED TIMES AND MORE while others write into it, and
// the server's log says nothing of it. A test cannot read that log on every server.
// But whatever the server ends with an error it writes there, and tells the same to
// whoever asked. So this counts the errors that it tells the pass. In the end one is
// made on purpose, which shows that the count works.
func TestAskingForAChunkLeavesNothingInTheServersLog(t *testing.T) {
	i := newInstance(t)
	for n := range 2 {
		i.store(version{id: fmt.Sprint(n), at: i.day(n, 0), payload: record(i.sealed(i.old, "words"), n)})
	}
	defer i.hands(`LOCK TABLE ` + i.chunk("MemoryNodes", i.day(1, 0)) + ` IN SHARE MODE`)()
	i.begin()
	line := newLine(t, i.dsn)
	s := i.service()
	s.OpenSession = i.openSession(line.dsn)
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	i.look(r)
	if s := i.state(); s.Found != 2 || s.Sealed != 1 {
		t.Errorf("the pass says %+v, want one value sealed again, and the one in the other chunk left", s)
	}
	if asked, failed := line.counted(); asked < 10 || failed > 0 {
		t.Errorf("the pass has asked for that chunk %d times, and the server has answered %d times with an error: want many times, and none", asked, failed)
	}

	conn, done, err := s.OpenSession(i.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	_, before := line.counted()
	if _, err := conn.ExecContext(i.ctx, `SELECT 1/0`); err == nil {
		t.Error("the server has divided by zero")
	}
	if _, after := line.counted(); after != before+1 {
		t.Errorf("%d errors are counted after one more than %d", after, before)
	}
}

// A LARGE ROW COMES TO THE SERVER OVER A SLOW LINE, as it was and as it is to be.
// That takes two seconds here, and while a node has a chunk the server waits for
// only one of those that says nothing. This one is not taken for frozen.
func TestALargeRowComesOverASlowLine(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "large", at: i.day(1, 0), payload: fmt.Sprintf(`{"value": %q, "words": %q}`, i.sealed(i.old, "one"), strings.Repeat("words, ", 1<<20))})
	i.begin()
	line := newLine(t, i.dsn)
	s := i.service()
	s.OpenSession = i.openSession(line.dsn)
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	line.each, r.writeLimit = 150*time.Millisecond, 20*time.Second
	i.look(r)
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)

	// The largest row counts, and there is an end to it: the driver gives up a write
	// after five seconds, and the Engine a statement of somebody else's after eight.
	for _, c := range []struct {
		sizes []int
		is    time.Duration
	}{{[]int{0, 0}, time.Second}, {[]int{10, 3_000_000, 500}, 4 * time.Second}, {[]int{5_900_000}, 6900 * time.Millisecond}, {[]int{40_000_000}, 7 * time.Second}} {
		var rows []row
		for _, size := range c.sizes {
			rows = append(rows, row{size: size})
		}
		if is := r.idle(rows); is.Round(time.Millisecond) != c.is {
			t.Errorf("with rows of %v bytes the server waits %v, want %v", c.sizes, is, c.is)
		}
	}
}

// THE SHORT LIMIT IS THAT OF A TRANSACTION WHICH HOLDS A CHUNK, and ends with it. The
// next one that writes into a plain table has the longer one again. Otherwise no
// large row of such a table would come over a slow line any more. The chunk's is as
// long as it ever is here, so that a busy machine does not end the work.
func TestAChunksShortLimitEndsWithItsTransaction(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters VALUES (1, ?)`, i.sealed(i.old, "a letter"))
	i.exec(`CREATE TABLE limits (n int GENERATED ALWAYS AS IDENTITY, wrote text, waits text)`)
	i.exec(`CREATE FUNCTION notes() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		INSERT INTO limits (wrote, waits) VALUES (TG_ARGV[0], current_setting('idle_in_transaction_session_timeout')); RETURN NEW; END $$`)
	i.exec(`CREATE TRIGGER notes BEFORE UPDATE ON "MemoryNodes" FOR EACH ROW EXECUTE FUNCTION notes('a chunk')`)
	i.exec(`CREATE TRIGGER notes BEFORE UPDATE ON app_letters FOR EACH ROW EXECUTE FUNCTION notes('a table')`)
	i.begin()
	i.look(i.runner(nil))
	var limits string
	i.ask(`SELECT string_agg(wrote || ' ' || waits, ', ' ORDER BY n) FROM limits`, nil, &limits)
	if want := "a chunk 7s, a table 10s"; limits != want {
		t.Errorf("the server waits for a node that has written into %s; want %s", limits, want)
	}
}

// A LONG READ ENDS AT ONCE, on the server as well, when somebody waits for the
// table, and when the node is told to stop. The connection is cut, and the
// server looks every second whether anybody is still there.
func TestALongReadEndsAtOnce(t *testing.T) {
	for _, why := range []string{"somebody waits for the table", "the node stops"} {
		t.Run(why, func(t *testing.T) {
			i := newInstance(t)
			// A text of 16 MB that takes little room, four hundred times: the server
			// searches them for half a minute, and there is nothing to find.
			i.exec(`CREATE TABLE app_long (id int PRIMARY KEY, words text)`)
			i.exec(`INSERT INTO app_long VALUES (0, repeat('words and words ', 1 << 20))`)
			i.exec(`INSERT INTO app_long SELECT n, words FROM app_long, generate_series(1, 400) AS n`)
			// And a value to seal again, so that no look reads them all after the pass.
			i.exec(`CREATE TABLE app_first (id int PRIMARY KEY, envelope text)`)
			i.exec(`INSERT INTO app_first VALUES (1, ?)`, i.sealed(i.old, "one"))
			i.begin()
			isRead := func() (is bool) {
				i.ask(`SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_stat_activity a USING (pid)
					WHERE l.relation = 'app_long'::regclass AND l.granted AND a.state = 'active' AND a.query LIKE 'FETCH%')`, nil, &is)
				return is
			}
			ctx, stop := context.WithCancel(i.ctx)
			defer stop()
			r, result := i.runner(nil), make(chan error, 1)
			go func() { result <- r.look(ctx) }()
			waitFor(t, "the pass does not get to the long read", 30*time.Second, isRead)

			start := time.Now()
			if why == "the node stops" {
				stop()
			} else {
				i.hands(`LOCK TABLE app_long IN ACCESS EXCLUSIVE MODE`)()
			}
			if err := arrives(t, "the node to end", result); err != nil {
				t.Errorf("the node says %v, and nothing went wrong", err)
			}
			waitFor(t, "the server still reads for nobody", 5*time.Second, func() bool { return !isRead() })
			if took := time.Since(start); took > 6*time.Second {
				t.Errorf("it took %v", took)
			}
			s := i.state()
			if why == "the node stops" && (s.Pass != 1 || s.Place == "" || !s.Free) {
				t.Errorf("the state is %+v, want the place it was at, and the lease given back", s)
			}
			if why != "the node stops" && (s.Pass != 1 || s.Place != "" || s.Found != 2 || s.Sealed != 1 || s.HeldBy != "") {
				t.Errorf("the state is %+v, want the pass at its end, and something left for the next", s)
			}
		})
	}
}

// A READ THAT BREAKS OFF IS NOT THE END OF THE TABLE. The server ends the
// reading session while rows of one step are still on their way. What has come is
// not all there is: the work stops, and goes on there.
func TestAReadThatBreaksOffIsNotTheEndOfATable(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_large (id int PRIMARY KEY, words text, envelope text)`)
	const rows = 160 // of 150 kB, so that no buffer on the way takes them all
	for n := range rows {
		i.exec(`INSERT INTO app_large VALUES (?, repeat('words ', 25000), ?)`, n, i.sealed(i.old, fmt.Sprint(n)))
	}
	i.begin()
	ended := false
	r := i.runner(func(step, table, _ string) {
		if step == "write" && table == "app_large" && !ended {
			i.ask(`SELECT coalesce(bool_or(pg_terminate_backend(pid)), false) FROM pg_stat_activity
				WHERE datname = current_database() AND query LIKE 'FETCH%' AND pid <> pg_backend_pid()`, nil, &ended)
		}
	})
	err := r.look(i.ctx)
	if !ended {
		t.Fatal("no session was reading, and this shows nothing")
	}
	if s := i.state(); err == nil || s.Place == "" || s.Place == "app_large" || s.Sealed == rows {
		t.Errorf("the work says %v and %+v, want that it stopped before the end of the table", err, s)
	}
	i.look(r)
	i.nothingLeft("app_large", "id", "envelope")
	if s := i.state(); s.Pass != 1 || s.Place != "" || s.Sealed != rows || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want it at its end with all %d sealed again", s, rows)
	}
}

// THE READ GIVES WAY. Somebody wants a chunk to himself, as a compression or a
// change of the table does, while a pass reads it. Everybody who reads that
// chunk would wait behind him for as long as the pass does. So the pass lets go,
// even in the middle of a step, does the rest, and comes back.
func TestAReadGivesWayToWhoeverWaitsForIt(t *testing.T) {
	i := newInstance(t)
	for day := range 2 {
		for n := range 60 {
			i.store(version{id: fmt.Sprint(n), at: i.day(day+1, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
		}
	}
	chunk := i.chunk("MemoryNodes", i.day(2, 0))
	i.begin()
	waited := time.Duration(0)
	i.look(i.runner(func(step, _, until string) {
		if step == "write" && waited == 0 {
			start := time.Now()
			release := i.hands(`LOCK TABLE ` + chunk + ` IN ACCESS EXCLUSIVE MODE`)
			waited = time.Since(start)
			release()
		}
	}))
	if waited == 0 || waited > 5*time.Second {
		t.Errorf("whoever wanted the chunk waited %v for the read", waited)
	}
	if s := i.state(); s.Sealed != 110 || s.Found <= 110 || s.Pass != 1 || s.Place != "" || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want what it had in its hands and the other chunk sealed again, and more found", s)
	}
	i.wake()
	i.look(i.runner(nil))
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
}

// NOR DO THEY WAIT WHILE THE PASS ASKS FOR THE CHUNK that they need to themselves.
// They are in the way of its question, and it is in theirs with what it reads, for
// two seconds if nobody lets go. The nightly compaction gives up after one. So the
// pass looks between two questions whether anybody waits for its read. Here its
// keeper, which looks now and then, does not help them. They come when the pass has
// begun to ask, and whoever writes into the chunk is done when they wait.
func TestAReadGivesWayWhileThePassAsksForAChunk(t *testing.T) {
	i := newInstance(t)
	for n := range batchRows + 10 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	chunk := i.chunk("MemoryNodes", i.day(1, 0))
	theirs := i.hands(`LOCK TABLE ` + chunk + ` IN ROW EXCLUSIVE MODE`) // as whoever writes into it
	i.begin()
	var after time.Duration
	had := make(chan error, 1)
	comes := sync.OnceFunc(func() {
		asked := time.Now()
		time.AfterFunc(100*time.Millisecond, func() {
			_, err := i.db.ExecContext(i.ctx, `BEGIN; LOCK TABLE `+chunk+` IN ACCESS EXCLUSIVE MODE; COMMIT`)
			after = time.Since(asked)
			had <- said(err)
		})
		go func() {
			defer theirs()
			for waits := false; !waits; time.Sleep(5 * time.Millisecond) {
				if i.db.NewRaw(`SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND mode = 'AccessExclusiveLock' AND relation = ?::regclass)`, chunk).Scan(i.ctx, &waits) != nil {
					return
				}
			}
		}()
	})
	r := i.runner(func(step, _, _ string) {
		if step == "write" {
			comes()
		}
	})
	r.watchEvery = time.Hour
	i.look(r)
	if err := arrives(t, "whoever needs the chunk to themselves", had); err != nil || after > askFor {
		t.Errorf("whoever needed the chunk to themselves had it %v after the pass began to ask for it (%v), want them to have it while the pass still asks", after, err)
	}
	if s := i.state(); s.Sealed != batchRows || s.Found <= batchRows || s.Pass != 1 || s.Place != "" || s.HeldBy != "" {
		t.Errorf("the pass says %+v, want what it had in its hands sealed again after them, and more found", s)
	}
	i.wake()
	i.look(i.runner(nil))
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
}

// THE RUNNER BY ITSELF: it looks for the work, does it, makes another pass, and
// stops at once when it is told to, in the middle of the work and with its lease
// given back.
func TestTheRunnerGoesOnByItself(t *testing.T) {
	i := newInstance(t)
	for n := range 60 {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, time.Duration(n)*time.Second), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	r := i.runner(nil)
	r.lookEvery = 10 * time.Millisecond
	r.Start(i.ctx)
	select {
	case <-r.Ready():
	case <-time.After(10 * time.Second):
		t.Fatal("the runner is not ready, with no work there is")
	}
	time.Sleep(100 * time.Millisecond)
	i.begin()
	waitFor(t, "the second pass did not follow the first", time.Minute, func() bool {
		s := i.state()
		if s.Pass == 1 && s.Place == "" {
			i.wake()
		}
		return s.Pass >= 2 && s.Place == ""
	})
	r.Stop(i.ctx)
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)

	i.exec(`UPDATE "MemoryNodes" SET payload = jsonb_build_object('value', ?::text)`, i.sealed(i.old, "again"))
	i.wake()
	there, once := make(chan struct{}), sync.Once{}
	r = i.runner(func(step, _, _ string) {
		if step == "write" {
			once.Do(func() { close(there) })
			time.Sleep(100 * time.Millisecond)
		}
	})
	r.lookEvery = 10 * time.Millisecond
	r.Start(i.ctx)
	arrives(t, "the runner to be in the middle of the work", there)
	start := time.Now()
	r.Stop(i.ctx)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the runner took %v to stop", took)
	}
	if s := i.state(); !s.Free || s.Place == "" {
		t.Errorf("the runner stopped in the middle, and the state is %+v", s)
	}
	if log := i.log.String(); strings.Contains(log, "level=WARN") {
		t.Errorf("a stop is no trouble, and the log has a warning:\n%s", log)
	}
}

// A node that has no database, or cannot reach it, says so at most once a
// minute, and looks again.
func TestAnUnreachableDatabaseIsWarnedOfOnceAMinute(t *testing.T) {
	i := newInstance(t)
	i.begin()
	s := i.service()
	var tries atomic.Int64
	open := i.openSession("postgres://nobody:nothing@127.0.0.1:1/none?sslmode=disable")
	s.OpenSession = func(ctx context.Context) (*sql.Conn, func(), error) { tries.Add(1); return open(ctx) }
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	r.lookEvery = 5 * time.Millisecond
	r.Start(i.ctx)
	waitFor(t, "the runner did not look again", 30*time.Second, func() bool { return tries.Load() >= 5 })
	r.Stop(i.ctx)
	if warnings := strings.Count(i.log.String(), "level=WARN"); warnings != 1 {
		t.Errorf("%d warnings for %d tries within a minute, want one", warnings, tries.Load())
	}
}

// A NODE WHOSE MAINTENANCE SESSIONS LEAD TO ANOTHER PLACE does nothing there, also
// when a replacement by the same two keys is open in it. The node's log says so,
// once a minute at most and without either address, and the work is done as soon as
// a node has the right one.
func TestANodeWhoseSessionsLeadElsewhere(t *testing.T) {
	other, i := newInstance(t), newInstance(t)
	for _, at := range []*instance{i, other} {
		at.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
		at.exec(`INSERT INTO app_letters VALUES (1, ?)`, i.sealed(i.old, "a letter"))
		at.begin()
	}
	s := i.service()
	var tries atomic.Int64
	open := i.openSession(other.dsn)
	s.OpenSession = func(ctx context.Context) (*sql.Conn, func(), error) { tries.Add(1); return open(ctx) }
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	r.lookEvery = 5 * time.Millisecond
	r.Start(i.ctx)
	waitFor(t, "the node did not look again", 30*time.Second, func() bool { return tries.Load() >= 5 })
	r.Stop(i.ctx)
	log := i.log.String()
	if warnings := strings.Count(log, "level=WARN"); warnings != 1 || !namesBothSettings(log) || showsAddress(t, log, other.dsn, i.dsn) {
		t.Errorf("%d warnings for %d tries within a minute, want one that names the two settings alone:\n%s", warnings, tries.Load(), log)
	}
	if s := other.state(); s != (state{Free: true}) || i.holds(other.rows("app_letters", "id", "envelope")["1"]["envelope"]) != 1 {
		t.Errorf("the node has worked at the other place: %+v", s)
	}
	i.look(i.runner(nil))
	i.nothingLeft("app_letters", "id", "envelope")
}

// WHAT COUNTS AS GETTING ON: a value sealed again, a part gone through by a pass or
// by the look after it, and the end of a pass. That a node has taken the work does
// not, nor what it only reads, nor a look at what one after the same pass has gone
// through before. That one would go on for ever where no pass can end.
func TestWhatCountsAsGettingOn(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters SELECT n, ? FROM generate_series(1, ?) AS n`, i.sealed(i.old, "a letter"), batchRows+1)
	i.exec(`CREATE TABLE app_others (id int PRIMARY KEY, words text)`)
	i.nodes("one")
	i.start()
	quiet := func() bool { return i.stands().QuietSince != nil }
	anHourLater := func() {
		i.exec(`UPDATE master_key_replacement SET got_on_at = got_on_at - interval '1 hour'`)
	}
	anHourLater()
	var steps []string
	i.look(i.runner(func(step, table, _ string) {
		if step == "commit" {
			return // the work has the replacement's row in its hands
		}
		if table == "app_letters" || table == "app_others" {
			steps = append(steps, fmt.Sprintf("%s %s %v", step, table, quiet()))
		}
		anHourLater()
	}))
	if want := []string{
		"read app_letters true", "write app_letters true", "write app_letters false", "through app_letters false",
		"read app_others true", "through app_others false",
	}; !slices.Equal(steps, want) {
		t.Errorf("at its steps in two tables the work is quiet: %q; want %q", steps, want)
	}
	if quiet() {
		t.Error("a pass has ended, and the work has not got on")
	}

	looks := func(again bool) error {
		n := 0
		r := i.runner(func(step, _, _ string) {
			if step != "look" {
				return
			}
			if n++; n > 1 && !again {
				waitFor(t, "a look has gone through a part, and has not got on", 10*time.Second, func() bool { return !quiet() })
			}
			anHourLater()
			if n < 5 && (n == 1 || again) {
				time.Sleep(200 * time.Millisecond)
				if !quiet() {
					t.Errorf("at part %d of a look the work has got on, and nothing new was gone through (once more: %v)", n, again)
				}
			}
		})
		r.renewEvery = 20 * time.Millisecond
		return r.look(i.ctx)
	}
	i.exec(`CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no pass ends here'; END $$`)
	i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON master_key_replacement FOR EACH ROW WHEN (OLD.position_table IS NOT NULL AND NEW.position_table IS NULL) EXECUTE FUNCTION refuses()`)
	i.later(time.Minute)
	if err := looks(false); err == nil {
		t.Error("the pass has ended, and the test keeps it from that")
	}
	i.exec(`DROP TRIGGER refuses ON master_key_replacement`)
	for _, again := range []bool{true, false} { // the same look once more, and the one after the next pass
		if err := looks(again); err != nil {
			t.Error(err)
		}
		if quiet() {
			t.Error("a pass has ended after its look, and the work has not got on")
		}
		if !again {
			break
		}
		i.later(time.Minute)
	}
}

// TO GIVE A PLACE UP IS NOT TO GET ON, in a pass as little as in the look after it.
// Where nothing can be read at all one place after the other is given up, each after
// a few tries, and an owner would read for hours that nothing has to be done.
func TestGivingUpAPlaceIsNotGettingOn(t *testing.T) {
	i := newInstance(t)
	defer func() { i.t = t }()
	i.nodes("one")
	for what, step := range map[string]string{"a pass can read nothing": "read", "the look after it can read nothing": "look"} {
		t.Run(what, func(t *testing.T) {
			i.t = t
			i.exec(`DELETE FROM master_key_replacement`)
			i.start()
			tried := map[string]int{}
			r := i.runner(func(at, table, until string) {
				if at == step {
					tried[table+until]++
					time.Sleep(100 * time.Millisecond) // the node says how far it is
					panic("nothing can be read")
				}
			})
			r.renewEvery = 10 * time.Millisecond
			for range 3*triesAtOnePlace - 1 {
				i.later(2 * time.Minute)
				if err := r.look(i.ctx); err == nil {
					t.Fatal("the work says nothing of its trouble")
				}
			}
			if len(tried) < 3 {
				t.Fatalf("the work has come to %d places, and this shows something when it has given up two", len(tried))
			}
			if s := i.stands(); s.QuietSince == nil || s.Next != whenQuiet {
				t.Errorf("it has given up two places in a quarter of an hour, and says %q, quiet since %v", s.Next, s.QuietSince)
			}
		})
	}
}

// ONE LONG READ IS A REASON AS WELL, and no error comes of it. When the work has made
// no progress for more than ten minutes the log says at which table it is, once a
// minute at most.
func TestALongReadIsInTheLog(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.begin()
	r := i.runner(func(step, table, _ string) {
		if step != "read" || table != "app_letters" {
			return
		}
		time.Sleep(200 * time.Millisecond)
		if strings.Contains(i.log.String(), "app_letters") {
			t.Error("the log tells of the table after a moment")
		}
		i.exec(`UPDATE master_key_replacement SET got_on_at = got_on_at - interval '11 minutes'`)
		waitFor(t, "the log does not say where the work is", 10*time.Second, func() bool {
			return strings.Contains(i.log.String(), `the work has made no progress for more than ten minutes, and is at this table" table=app_letters`)
		})
		time.Sleep(200 * time.Millisecond)
	})
	r.renewEvery = 20 * time.Millisecond
	i.look(r)
	if n := strings.Count(i.log.String(), "level=WARN"); n != 1 {
		t.Errorf("the log says it %d times within a second, want once", n)
	}
}

// THE REPLACEMENT'S OWN ROW IN SOMEBODY'S HANDS for a moment: whoever let the lease
// run out can still be ending a transaction. The node waits that out, and does the
// work.
func TestANodeWaitsForTheReplacementsRow(t *testing.T) {
	i := newInstance(t)
	i.begin()
	release := i.hands(`SELECT FROM master_key_replacement FOR UPDATE`)
	time.AfterFunc(time.Second, release)
	r := i.runner(nil)
	r.lookPause = 2 * time.Second
	i.look(r)
	if s := i.state(); s.Pass != 1 {
		t.Errorf("the state is %+v, want one pass", s)
	}
}

// A FAULT OF THE PROGRAM'S OWN at one odd row ends neither the node nor the work.
// The node says where it was, and not what stood there, tries again, and then
// goes on without that table.
func TestAFaultAtOneRowEndsNeitherTheNodeNorTheWork(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_a", "app_b_odd", "app_c"} {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
		i.exec(`INSERT INTO `+table+` VALUES (1, ?)`, i.sealed(i.old, table))
	}
	for what, step := range map[string]string{"with rows in its hands": "write", "in a transaction": "commit"} {
		i.exec(`UPDATE master_key_replacement SET finished_at = now()`)
		i.exec(`UPDATE app_a SET envelope = ?`, i.sealed(i.old, "again"))
		i.begin()
		faults := 0
		r := i.runner(func(at, table, _ string) {
			if at == step && table == "app_b_odd" {
				faults++
				panic(secretWords)
			}
		})
		for tries := 0; i.state().Pass == 0 || i.state().Place != ""; i.wake() {
			err := r.look(i.ctx)
			if tries++; tries > 5 {
				t.Fatalf("%s: the pass has no end; at last it stopped with: %v", what, err)
			}
			if err != nil && (!strings.Contains(err.Error(), "app_b_odd") || strings.Contains(err.Error(), secretWords)) {
				t.Errorf("%s: want an error that names the table and shows nothing of what stood there", what)
			}
		}
		i.nothingLeft("app_a", "id", "envelope")
		i.nothingLeft("app_c", "id", "envelope")
		if s := i.state(); faults != 3 || s.HeldBy != "app_b_odd" || s.Pass != 1 {
			t.Errorf("%s: after %d faults the pass says %+v, want it to go on without that table after three", what, faults, s)
		}
	}
	if i.holds(i.rows("app_b_odd", "id", "envelope")["1"]["envelope"]) != 1 {
		t.Error("the odd row was written")
	}
}

// THE SERVER ENDS THE READ of a table that is so slow to write that the read
// stands still for longer than a transaction may. That is no refusal of the
// table's: the work stops and goes on there, as often as it takes, because it
// gets on each time.
func TestATableThatIsVerySlowToWrite(t *testing.T) {
	t.Setenv("MEMQL_DB_IDLE_IN_TX_TIMEOUT_MS", "300")
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters SELECT n, ?::text FROM generate_series(1, 430) AS n`, i.sealed(i.old, "a letter"))
	i.exec(`CREATE FUNCTION takes_long() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.008); RETURN NEW; END $$`)
	i.exec(`CREATE TRIGGER slow BEFORE UPDATE ON app_letters FOR EACH ROW EXECUTE FUNCTION takes_long()`)
	i.begin()
	r, stops := i.runner(nil), 0
	for i.state().Pass == 0 || i.state().Place != "" {
		if err := r.look(i.ctx); err != nil {
			if stops++; stops > 10 {
				t.Fatalf("the pass has no end; at last it stopped with: %v", err)
			}
		}
	}
	if stops <= triesAtOnePlace {
		t.Errorf("the read was ended %d times, and this shows something from %d times on", stops, triesAtOnePlace+1)
	}
	i.nothingLeft("app_letters", "id", "envelope")
	if s := i.state(); s.Pass != 1 || s.Sealed != 430 || s.Found != 430 || s.HeldBy != "" {
		t.Errorf("after %d stops the pass says %+v, want every value sealed again, and nothing held against the table", stops, s)
	}
}

// A SESSION THAT CANNOT BE OPENED says nothing about the table the pass is at,
// whatever the reason. The work stops there, and no table is named.
func TestASessionThatCannotBeOpened(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.begin()
	elsewhere, err := url.Parse(i.dsn)
	if err != nil {
		t.Fatal(err)
	}
	elsewhere.Path = "/nothing_is_here"
	s, opened := i.service(), 0
	s.OpenSession = func(ctx context.Context) (*sql.Conn, func(), error) {
		if opened++; opened == 2 {
			return i.openSession(elsewhere.String())(ctx)
		}
		return i.openSession(i.dsn)(ctx)
	}
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.look(i.ctx); !errors.Is(err, errServer) {
		t.Errorf("the work stopped with %v, want that the database could not do it", err)
	}
	if s := i.state(); s.HeldBy != "" || s.Found != 0 || s.Place != recordTables[0] || !s.Free {
		t.Errorf("the state is %+v, want nothing held against a table, and the lease given back", s)
	}
	i.look(r)
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
}

// WHAT THE SERVER SAYS STAYS WITH THE SERVER. Its message can quote the row, so
// an error of this package holds its code and none of its words.
func TestTheServersWordsAreInNoError(t *testing.T) {
	i := newInstance(t)
	value := i.sealed(i.old, "one")
	i.exec(`CREATE TABLE app_letters (envelope text UNIQUE)`)
	i.exec(`INSERT INTO app_letters VALUES (?)`, value)
	_, err := i.db.ExecContext(i.ctx, `INSERT INTO app_letters VALUES (?)`, value)
	var server pgdriver.Error
	if !errors.As(err, &server) {
		t.Fatal("the server did not refuse the second one")
	}
	got := said(fmt.Errorf("in a wrapper: %w", err))
	if !errors.Is(got, errRefused) || !strings.Contains(got.Error(), "23505") {
		t.Errorf("a refusal is said to be %v", got)
	}
	if errors.As(got, &server) || strings.Contains(got.Error(), "duplicate") || looksSealed.MatchString(got.Error()) {
		t.Error("the error still holds what the server said")
	}
}

// What a code of the server's means for the work.
func TestWhatAnAnswerMeans(t *testing.T) {
	for want, codes := range map[error][]string{
		errLater:   {"55P03", "40P01", "40001", "42703"},
		errGone:    {"42P01"},
		errRefused: {"42501", "P0001", "23514", "0A000", "22001", "53400"},
		errServer:  {"", "57P01", "57014", "53100", "58030", "XX000", "08006", "25006", "25P03"},
	} {
		for _, code := range codes {
			if got := meaning(code); got != want {
				t.Errorf("%q is taken for %v, want %v", code, got, want)
			}
		}
	}
}

// The rest between two passes is as long as the pass was, at least two minutes
// and at most five.
func TestTheRestBetweenTwoPasses(t *testing.T) {
	for took, want := range map[time.Duration]time.Duration{time.Second: 2 * time.Minute, 3 * time.Minute: 3 * time.Minute, time.Hour: 5 * time.Minute} {
		if got := rest(took); got != want {
			t.Errorf("after a pass of %v it rests %v, want %v", took, got, want)
		}
	}
	i := newInstance(t)
	i.begin()
	i.look(i.runner(nil))
	var seconds float64
	i.ask(`SELECT extract(epoch FROM lease_until - clock_timestamp()) FROM master_key_replacement`, nil, &seconds)
	if s := i.state(); s.Pass != 1 || s.Place != "" || seconds < 100 || seconds > 120 {
		t.Errorf("after a short pass the next one may begin in %.0f seconds, want two minutes; it says %+v", seconds, s)
	}
	i.look(i.runner(nil))
	if s := i.state(); s.Pass != 1 {
		t.Errorf("another pass began within the rest: %+v", s)
	}
}
