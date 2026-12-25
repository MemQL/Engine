package masterkey

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/secret"
)

// next lets time go by, has the runner make the next pass, and answers where the
// replacement stands then.
func (i *instance) next(r *Runner, d time.Duration) Status {
	i.t.Helper()
	i.later(d)
	i.look(r)
	return i.stands()
}

// stands is where the replacement stands, as an owner is told.
func (i *instance) stands() Status {
	i.t.Helper()
	s, err := i.service().Status(i.ctx)
	if err != nil {
		i.t.Fatalf("where it stands: %v", err)
	}
	return s
}

// is fails unless the replacement stands as it should: its state, and what holds
// it. Only one that is done has ended. Whenever a test asks this, the work has just
// got on.
func (i *instance) is(when, state string, heldBy ...string) {
	i.t.Helper()
	s := i.stands()
	if s.State != state || !slices.Equal(s.HeldBy, heldBy) {
		i.t.Errorf("%s it is %q, held by %q; want %q, held by %q", when, s.State, s.HeldBy, state, heldBy)
	}
	if s.QuietSince != nil {
		i.t.Errorf("%s it says that the work has not got on", when)
	}
	if ended := !i.ended().IsZero(); ended != (state == "done") {
		i.t.Errorf("%s the replacement has ended: %v", when, ended)
	}
}

// nothingFound fails when a look finds anything under the old key.
func (i *instance) nothingFound(when string) {
	i.t.Helper()
	if places, err := i.service().Look(i.ctx); err != nil || len(places) > 0 {
		i.t.Errorf("%s a look says %+v, %v; want that the old key opens nothing", when, places, err)
	}
}

// IT ENDS ONLY WHEN NOTHING IS LEFT, and not at once: for two minutes a value of
// the old key can still be on its way, in a request or in what a node remembers
// of a read. So the pass that ends it finds nothing, and began two minutes after
// the start and after the last value that was found. A few seconds less, and it
// does not end. After the end nobody works any more.
func TestItEndsOnlyWhenNothingIsLeft(t *testing.T) {
	for what, values := range map[string]int{"some values were stored": 3, "none was stored": 0} {
		t.Run(what, func(t *testing.T) {
			i := newInstance(t)
			for n := range values {
				i.store(version{id: fmt.Sprint(n), at: i.day(n, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
			}
			i.nodes("one", "two")
			i.start()
			r := i.runner(nil)
			i.look(r)
			i.is("after the pass that sealed everything again", "running")
			i.later(105 * time.Second)
			i.look(r)
			i.is("after a pass that found nothing, a few seconds too early", "running")
			i.later(15 * time.Second)
			i.look(r)
			i.is("after a pass that found nothing, two minutes later", "done")

			s := i.stands()
			if s.Pass != 3 || s.SealedAgain != int64(values) || s.FinishedAt == nil || !s.FinishedAt.Equal(i.ended()) || time.Since(i.ended()).Abs() > time.Minute {
				t.Errorf("it says %+v, want its end now, after three passes", s)
			}
			i.nothingFound("after the end")
			if n := strings.Count(i.log.String(), "the old key opens nothing here any more"); n != 1 {
				t.Errorf("the log says %d times that it has ended, want once", n)
			}
			if s := i.next(r, time.Hour); s.Pass != 3 || s.State != "done" {
				t.Errorf("an hour after the end it says %+v, want no other pass", s)
			}
		})
	}
}

// THE END IS TOLD ONCE, by the node that wrote it, and only when everybody can read
// it. No pass before the last one is told of, no node that looks for work later,
// and no replacement that a start the other way has given up.
func TestTheEndIsToldOnce(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	var told []string
	node := func(name string) *Runner {
		r := i.runner(nil)
		r.s.Finished = func(_ context.Context, from, to string) {
			if i.ended().IsZero() {
				t.Errorf("node %s tells of an end that nobody else can read yet", name)
			}
			told = append(told, name+": "+from+", "+to)
		}
		return r
	}
	i.nodes("one", "two")
	i.start()
	one, two := node("one"), node("two")
	i.look(one)
	if len(told) > 0 {
		t.Errorf("after the first pass %q is told, want nothing", told)
	}
	for _, r := range []*Runner{two, one, two} {
		i.next(r, 3*time.Minute)
	}
	for range 2 {
		i.old, i.new = i.new, i.old
		i.hold(i.new, i.old)
		i.nodes("one", "two")
		if err := node("one").s.Start(i.ctx, "somebody"); err != nil {
			t.Fatalf("the start says %v", err)
		}
	}
	if want := []string{"two: " + old + ", " + new}; !slices.Equal(told, want) {
		t.Errorf("told is %q, want the end alone, by the node that wrote it: %q", told, want)
	}
}

// AN OLD VALUE THAT IS CARRIED OVER. An app has read it before it was sealed
// again, and writes it into another record between two passes. The next pass finds
// it, and one more has to find nothing.
func TestAValueCarriedOverIsFound(t *testing.T) {
	i := newInstance(t)
	value := i.sealed(i.old, "a token")
	i.store(version{id: "1", at: i.day(1, 0), payload: record(value, 1)})
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r)
	i.store(version{id: "2", at: i.day(0, 0), payload: record(value, 2)})
	i.later(3 * time.Minute)
	i.look(r)
	i.is("after the pass that found the copy", "running")
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	i.later(3 * time.Minute)
	i.look(r)
	i.is("after one more", "done")
	if s := i.stands(); s.Pass != 3 || s.SealedAgain != 2 {
		t.Errorf("it says %+v, want three passes, and two values sealed again", s)
	}
}

// THE LOOK IS WHAT ENDS IT, AND NOT THE PASS BEFORE. A copy that lands behind the
// place of a pass that finds nothing is seen by the look after it. It holds
// nothing up for good: a pass comes for it.
func TestACopyBehindTheLastPassIsSeenByTheLook(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	value := i.sealed(i.old, "a letter")
	i.exec(`INSERT INTO app_letters VALUES (1, ?)`, value)
	i.nodes("one")
	i.start()
	i.look(i.runner(nil))
	i.later(3 * time.Minute)
	copied := sync.OnceFunc(func() { i.exec(`INSERT INTO app_letters VALUES (2, ?)`, value) })
	i.look(i.runner(func(step, _, _ string) {
		if step == "look" {
			copied()
		}
	}))
	i.is("after a look that has seen the copy", "running")
	if s := i.state(); s.Pass != 2 || s.Found != 1 || s.Sealed != 1 {
		t.Errorf("the pass says %+v, want what the look has seen counted as found", s)
	}
	i.later(3 * time.Minute)
	i.look(i.runner(nil))
	i.is("after the pass that came for it", "running")
	i.nothingLeft("app_letters", "id", "envelope")
	i.later(3 * time.Minute)
	i.look(i.runner(nil))
	i.is("after one more", "done")
}

// A NODE WITH THE OLD KEY FIRST HOLDS THE END. It comes into service while the
// last pass runs, put back to its former settings: whatever it seals is under the
// old key. The owner reads its name. When it has stopped, a pass has to begin two
// minutes later before the work ends, and until then the name stays.
func TestANodeWithTheOldKeyFirstHoldsTheEnd(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r)
	i.later(3 * time.Minute)
	putBack := node{id: "put-back", kind: "bff", health: "healthy", keys: &[2]string{old, new}}
	comes := sync.OnceFunc(func() { i.heartbeat(putBack) })
	i.look(i.runner(func(step, table, _ string) {
		if step == "read" && table == recordTables[0] {
			comes()
		}
	}))
	i.is("with a node that has the old key first", "held", "put-back")
	i.later(5 * time.Minute)
	i.look(r)
	i.is("while it is there", "held", "put-back")

	putBack.health = "stopped"
	i.heartbeat(putBack)
	i.is("when it has stopped", "held", "put-back")
	i.later(time.Minute)
	i.look(r)
	i.is("after a pass that began a minute later", "held", "put-back")
	i.later(2 * time.Minute)
	i.look(r)
	i.is("after one that began two minutes later", "done")
}

// A NODE THAT CAME AND WENT while a pass ran has sealed under the old key all the
// same, and is not there any more when the pass ends. It can have come between two
// questions, and what it said of itself can be gone by then: the instance keeps
// that for an hour, and a pass may take longer. The owner reads its name, because
// nobody would find it among the nodes.
func TestANodeThatCameAndWentHoldsTheEnd(t *testing.T) {
	for what, forgotten := range map[string]bool{"between two questions": false, "and nobody knows of it any more": true} {
		t.Run(what, func(t *testing.T) {
			i := newInstance(t)
			old, _ := i.marks()
			i.nodes("one")
			i.start()
			i.look(i.runner(nil))
			i.later(3 * time.Minute)
			found := func() (at time.Time) {
				i.ask(`SELECT coalesce(last_found_at, '0001-01-01 00:00:00+00') FROM master_key_replacement`, nil, &at)
				return at
			}
			comes := sync.OnceFunc(func() {
				visitor := node{id: "visitor", kind: "bff", health: "healthy", keys: &[2]string{old, ""}}
				before := found()
				i.heartbeat(visitor)
				if forgotten {
					waitFor(t, "nobody asks for the nodes while the pass runs", 10*time.Second, func() bool { return !found().Equal(before) })
				}
				visitor.health = "stopped"
				i.heartbeat(visitor)
				if forgotten {
					i.exec(`DELETE FROM "MemoryNodes" WHERE id = 'v1:cluster:node:visitor'`)
					i.said = slices.DeleteFunc(i.said, func(h heard) bool { return h.id == "visitor" })
				}
			})
			r := i.runner(func(step, _, _ string) {
				if step == "look" {
					comes()
				}
			})
			r.renewEvery = time.Hour
			if forgotten {
				r.renewEvery = 20 * time.Millisecond
			}
			i.look(r)
			i.is("after the pass in which it came", "held", "visitor")
			if n := strings.Count(i.log.String(), "something still needs the old key"); n != 1 || strings.Count(i.log.String(), "heldBy=visitor") != 1 {
				t.Errorf("%d passes say in the log that something needs the old key, want one, and that it is the visitor", n)
			}
			i.later(3 * time.Minute)
			i.look(i.runner(nil))
			i.is("after the next", "done")
		})
	}
}

// A NODE THAT CAME AND WENT JUST BEFORE A PASS is not there while it runs. What it
// has sealed under the old key can still be on its way then, and arrive behind the
// place of the pass. So the pass asks for the two minutes before it as well.
func TestANodeThatWentJustBeforeAPassHoldsTheEnd(t *testing.T) {
	i := newInstance(t)
	old, _ := i.marks()
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r)
	i.later(3 * time.Minute)
	i.heartbeat(says("visitor", old, ""))
	i.heartbeat(node{id: "visitor", kind: "bff", health: "stopped"})
	i.later(time.Minute)
	i.look(r)
	i.is("after a pass that began a minute after it went", "held", "visitor")
	i.later(3 * time.Minute)
	i.look(r)
	i.is("after the next", "done")
}

// A NODE THAT COMES AGAIN AND AGAIN, for seconds, with the old key first: a job
// with settings of its own. No pass can end the work, because each has one in its
// time, and whoever looks at the nodes sees none. The owner reads its name.
func TestANodeThatComesAgainAndAgainIsNamed(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r)
	for range 2 {
		for _, id := range []string{"job-1", "job-2", "job-1"} {
			i.later(time.Minute)
			job := says(id, old, new)
			i.heartbeat(job)
			job.health = "stopped"
			i.heartbeat(job)
		}
		i.look(r)
		i.is("after a pass with the job in its time", "held", "job-1", "job-2")
	}
	if n := strings.Count(i.log.String(), `heldBy="job-1, job-2"`); n != 2 {
		t.Errorf("the log names the job after %d passes, want both", n)
	}
}

// WHO WENT BEFORE THE START is in nobody's way, and is not named: a node from
// before every one of them held both keys. The start has made sure that none of
// those is left.
func TestANodeThatWentBeforeTheStartIsNotNamed(t *testing.T) {
	i := newInstance(t)
	old, _ := i.marks()
	i.heartbeat(says("from-before", old, ""))
	i.heartbeat(node{id: "from-before", kind: "bff", health: "stopped"})
	i.nodes("one")
	i.start()
	i.look(i.runner(nil))
	i.is("after a pass that began at once", "running")
}

// A PASS THAT STOOD STILL ends the work only when it is known of every node which
// keys it held in all that time. No node did the work meanwhile, and one that had
// the old key first can have come and gone. After half an hour nobody can tell.
func TestAPassThatStoodStill(t *testing.T) {
	for what, c := range map[string]struct {
		stood   time.Duration
		visitor bool
		state   string
		heldBy  []string
		said    string // by the log, of the pass
	}{
		"for a while": {20 * time.Minute, false, "done", nil, "the old key opens nothing here any more"},
		"while a node with the old key first came and went":    {20 * time.Minute, true, "held", []string{"visitor"}, "heldBy=visitor"},
		"for longer than it is known what the nodes have said": {31 * time.Minute, false, "running", nil, "cannot be told"},
	} {
		t.Run(what, func(t *testing.T) {
			i := newInstance(t)
			old, _ := i.marks()
			i.nodes("one")
			i.start()
			i.look(i.runner(nil))
			i.later(3 * time.Minute)
			ctx, stop := context.WithCancel(i.ctx)
			defer stop()
			if err := i.runner(func(step, _, _ string) {
				if step == "look" {
					stop()
				}
			}).look(ctx); err != nil {
				t.Fatal(err)
			}
			if c.visitor {
				i.heartbeat(says("visitor", old, ""))
				i.heartbeat(node{id: "visitor", kind: "bff", health: "stopped"})
			}
			i.later(c.stood)
			i.look(i.runner(nil))
			i.is("after the pass that stood still", c.state, c.heldBy...)
			if log := i.log.String(); !strings.Contains(log[strings.LastIndex(strings.TrimSpace(log), "\n")+1:], c.said) {
				t.Errorf("the log's last line does not say %q", c.said)
			}
			if s := i.stands(); s.Pass != 2 {
				t.Errorf("it says %+v, want that the same pass went on", s)
			}
			i.later(3 * time.Minute)
			i.look(i.runner(nil))
			i.is("after the next", "done")
		})
	}
}

// THE NODES' OWN RECORDS IN SOMEBODY'S HANDS. Then nobody can tell which keys the
// nodes hold. The work goes on all the same, and does not end with this pass.
func TestTheNodesCannotBeAsked(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_z (id int PRIMARY KEY)`)
	i.nodes("one")
	i.start()
	i.look(i.runner(nil))
	i.later(3 * time.Minute)
	unknown := func() (is bool) {
		i.ask(`SELECT last_found_at IS NOT NULL FROM master_key_replacement`, nil, &is)
		return is
	}
	for _, at := range []string{"while the look runs", "at its end"} {
		var release func()
		r := i.runner(func(step, table, _ string) {
			if step != "look" || table != "app_z" { // the look has read the records by then
				return
			}
			release = i.hands(`LOCK TABLE ` + i.chunk("MemoryNodes", time.Now()) + ` IN ACCESS EXCLUSIVE MODE`)
			if at == "while the look runs" {
				waitFor(t, "nobody asks for the nodes", 10*time.Second, unknown)
				release()
			}
		})
		r.renewEvery = time.Hour
		if at == "while the look runs" {
			r.renewEvery = 50 * time.Millisecond
		}
		if unknown() {
			t.Fatal("a value was found, or a node was not ready, before this pass")
		}
		i.look(r)
		release()
		if !unknown() {
			t.Errorf("%s the nodes could not be asked, and the pass takes them for ready", at)
		}
		i.is("after the pass in which they could not be asked, "+at, "running")
		i.exec(`UPDATE master_key_replacement SET last_found_at = NULL`)
		i.later(3 * time.Minute)
	}
	if n := strings.Count(i.log.String(), "cannot be told"); n != 2 {
		t.Errorf("the log says after %d passes that it cannot be told which keys the nodes held, want both", n)
	}
	i.look(i.runner(nil))
	i.is("after the next", "done")
}

// WHAT CANNOT BE SEALED AGAIN HOLDS THE END: a value in a table that refuses the
// write, and one in a materialized view, whose rows nobody writes. Both are
// named, and the passes go on, one in five minutes. When the values are gone, one
// of them could have been copied until it went. So the pass that misses them does
// not end the work, and the next one does.
func TestWhatCannotBeSealedAgainHoldsTheEnd(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_letters", "app_ledger"} {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
		i.exec(`INSERT INTO `+table+` VALUES (1, ?)`, i.sealed(i.old, table))
	}
	i.exec(`CREATE MATERIALIZED VIEW app_copy AS SELECT * FROM app_letters`)
	i.exec(`CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'an entry is never changed'; END $$`)
	i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON app_ledger FOR EACH ROW EXECUTE FUNCTION refuses()`)
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r)
	i.is("after the first pass", "held", "app_ledger")
	for range 2 {
		i.later(5 * time.Minute)
		i.look(r)
		i.is("after a pass that sealed nothing again", "held", "app_copy", "app_ledger")
		var rest float64
		if i.ask(`SELECT extract(epoch FROM lease_until - clock_timestamp()) FROM master_key_replacement`, nil, &rest); rest < 280 || rest > 300 {
			t.Errorf("the next pass may begin in %.0f seconds, want five minutes", rest)
		}
	}
	i.exec(`DELETE FROM app_ledger`)
	i.exec(`REFRESH MATERIALIZED VIEW app_copy`)
	i.later(5 * time.Minute)
	i.look(r)
	i.is("after the pass that misses the values", "running")
	i.later(3 * time.Minute)
	i.look(r)
	i.is("after one more", "done")
	if s := i.stands(); s.Pass != 5 || s.SealedAgain != 1 {
		t.Errorf("it says %+v, want five passes, and one value sealed again", s)
	}
}

// WHAT IS IN USE AT EVERY PASS GETS A NAME. A row that somebody holds is left for
// the next pass, and nobody is told of it as long as the passes get on. When one
// of them has sealed nothing and had to leave something, the owner reads where.
func TestWhatIsInUseAtEveryPassIsNamed(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_letters", "app_others"} {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
		i.exec(`INSERT INTO `+table+` VALUES (1, ?)`, i.sealed(i.old, table))
	}
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	release := i.hands(`SELECT FROM app_letters WHERE id = 1 FOR UPDATE`)
	i.look(r)
	i.is("after a pass that got on elsewhere", "running")
	for range 2 {
		i.later(5 * time.Minute)
		i.look(r)
		i.is("after a pass that got nowhere", "held", "app_letters")
	}
	i.exec(`INSERT INTO app_others VALUES (2, ?)`, i.sealed(i.old, "another"))
	i.later(5 * time.Minute)
	i.look(r)
	i.is("after a pass that got on elsewhere again", "running")
	release()
	i.later(5 * time.Minute)
	i.look(r)
	i.is("after the pass that got the row", "running")
	i.later(3 * time.Minute)
	i.look(r)
	i.is("after one more", "done")
}

// WHAT IS IN USE FOR THE PASS ALONE IS NAMED AS WELL. Somebody has a table in their
// hands whenever a pass comes to it, and never when the look does: a job that
// fills it anew. The look sees nothing there, and still no pass can end the work,
// because each had to leave the table.
func TestWhatIsInUseForThePassAloneIsNamed(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.nodes("one")
	i.start()
	var release func()
	r := i.runner(func(step, table, _ string) {
		switch {
		case table == "app_letters" && step == "read":
			release = i.hands(`LOCK TABLE app_letters IN ACCESS EXCLUSIVE MODE`)
		case table == "app_letters" && step == "through":
			release()
		}
	})
	for range 2 {
		i.later(5 * time.Minute)
		i.look(r)
		i.is("after a pass that could not read it", "held", "app_letters")
	}
	if n := strings.Count(i.log.String(), "heldBy=app_letters"); n != 2 {
		t.Errorf("the log names the table after %d passes, want both", n)
	}
	i.later(5 * time.Minute)
	i.look(i.runner(nil))
	i.is("after the pass that read it", "running")
	i.later(3 * time.Minute)
	i.look(i.runner(nil))
	i.is("after one more", "done")
}

// WHAT A PASS HAS LEFT IS STILL KNOWN AFTER A STOP: a table that refuses the write,
// and one in which somebody has a row in their hands. Whichever node goes on with
// the pass names both at its end.
func TestWhatAPassHasLeftIsNamedAfterAStop(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_a", "app_b", "app_z"} {
		i.exec(`CREATE TABLE ` + table + ` (id int PRIMARY KEY, envelope text)`)
	}
	for _, table := range []string{"app_a", "app_b"} {
		i.exec(`INSERT INTO `+table+` VALUES (1, ?)`, i.sealed(i.old, table))
	}
	i.exec(`CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'an entry is never changed'; END $$`)
	i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON app_a FOR EACH ROW EXECUTE FUNCTION refuses()`)
	defer i.hands(`SELECT FROM app_b FOR UPDATE`)()
	i.nodes("one")
	i.start()
	ctx, stop := context.WithCancel(i.ctx)
	defer stop()
	if err := i.runner(func(step, table, _ string) {
		if step == "read" && table == "app_z" {
			stop()
		}
	}).look(ctx); err != nil {
		t.Fatal(err)
	}
	i.is("after the stop", "running")
	i.look(i.runner(nil))
	i.is("after the rest of the pass", "held", "app_a", "app_b")
	if s := i.state(); s.Pass != 1 {
		t.Errorf("the state is %+v, want that the same pass went on", s)
	}
}

// A BACKUP FROM BEFORE IS MADE WHOLE AGAIN. The old key has gone from every node,
// and then rows come back that are sealed with it. The old key becomes the second
// one again, and a new start brings everything under the new one.
func TestABackupFromBeforeIsMadeWholeAgain(t *testing.T) {
	i := newInstance(t)
	_, new := i.marks()
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	letter, one := i.sealed(i.old, "a letter"), i.sealed(i.old, "one")
	fromBefore := func() {
		i.exec(`INSERT INTO app_letters VALUES (1, ?) ON CONFLICT (id) DO UPDATE SET envelope = excluded.envelope`, letter)
		i.exec(`DELETE FROM "MemoryNodes" WHERE id = '1'`)
		i.store(version{id: "1", at: i.day(1, 0), payload: record(one, 1)})
	}
	replaced := func(when string) {
		t.Helper()
		i.nodes("one")
		i.start()
		r := i.runner(nil)
		i.look(r)
		i.later(3 * time.Minute)
		i.look(r)
		i.is(when, "done")
		i.nothingFound(when)
		values := []string{i.rows("app_letters", "id", "envelope")["1"]["envelope"], i.rows(`"MemoryNodes" WHERE id = '1'`, "id", "payload->>'value'")["1"]["payload->>'value'"]}
		if !slices.Equal(i.opened(i.new, values), i.opened(i.old, []string{letter, one})) {
			t.Errorf("%s the new key does not open what the old one did", when)
		}
	}
	fromBefore()
	replaced("the first time")

	i.hold(i.new, "")
	i.heartbeat(node{id: "one", kind: "bff", health: "healthy", keys: &[2]string{new, ""}})
	i.later(24 * time.Hour)
	if s := i.stands(); s.State != "one_key" {
		t.Errorf("with the old key gone it is %q, want one_key", s.State)
	}
	fromBefore()
	i.hold(i.new, i.old)
	replaced("after the backup came back")
}

// WHAT A PASS DOES NOT READ, THE LOOK DOES: a value in a record beside its three
// texts, and in a column of a type that no text is written into. Views that keep
// rows of their own are read too, also those that TimescaleDB makes. Each is
// named, with how many values there are, and nothing is changed.
func TestTheLookSeesWhatAPassDoesNotRead(t *testing.T) {
	i := newInstance(t)
	value := func() (value string) {
		for !strings.Contains(value, "/") { // so that JSON can escape one
			value = i.sealed(i.old, "words")
		}
		return value
	}
	for n, column := range []string{"id", `"createdBy"`, "concept", `"type"`} {
		i.store(version{id: fmt.Sprint(n), at: i.day(1, time.Duration(n)*time.Second)})
		i.exec(`UPDATE "MemoryNodes" SET `+column+` = 'x:' || ? WHERE id = ?`, value(), fmt.Sprint(n))
	}
	i.store(version{id: "4", at: i.day(1, time.Minute)})
	i.exec(`UPDATE "MemoryNodes" SET schema = schema || jsonb_build_object('note', ?::text) WHERE id = '4'`, value())
	i.store(version{table: "SecretMemoryNodes", id: "5", at: i.day(1, 0)})
	i.exec(`UPDATE "SecretMemoryNodes" SET "createdBy" = ?`, value())

	i.exec(`CREATE EXTENSION IF NOT EXISTS hstore`)
	i.exec(`CREATE SCHEMA app`)
	i.exec(`CREATE TYPE app_pair AS (a int, b bytea)`)
	i.exec(`CREATE TABLE app."Bytes" (b bytea)`)
	i.exec(`INSERT INTO app."Bytes" VALUES (convert_to(?, 'UTF8'))`, value())
	i.exec(`CREATE TABLE app_pairs (p app_pair)`)
	i.exec(`INSERT INTO app_pairs VALUES (ROW(1, convert_to(?, 'UTF8')))`, value())
	i.exec(`CREATE TABLE app_xml (x xml)`)
	i.exec(`INSERT INTO app_xml VALUES (xmlelement(name a, ?::text))`, value())
	i.exec(`CREATE TABLE app_hstore (h hstore)`)
	i.exec(`INSERT INTO app_hstore VALUES (hstore('a', ?))`, value())
	i.exec(`CREATE TABLE app_json (j json)`)
	i.exec(`INSERT INTO app_json VALUES (?::json)`, `{"a": "`+strings.ReplaceAll(value(), "/", `\/`)+`"}`)
	i.exec(`CREATE MATERIALIZED VIEW app_copy AS SELECT ?::text AS envelope, 'another' AS note`, value())
	i.exec(`CREATE TABLE app_events ("at" timestamptz NOT NULL, envelope text)`)
	i.exec(`SELECT create_hypertable('app_events', 'at', chunk_time_interval => interval '1 day')`)
	i.exec(`INSERT INTO app_events VALUES (?, ?)`, i.day(3, 0), value())
	i.exec(`CREATE MATERIALIZED VIEW app_by_day WITH (timescaledb.continuous) AS SELECT time_bucket('1 day', "at") AS day, min(envelope) AS envelope FROM app_events GROUP BY 1 WITH NO DATA`)
	i.exec(`CALL refresh_continuous_aggregate('app_by_day', NULL, NULL)`)
	i.exec(`DELETE FROM app_events`)
	// One that computes what is new has kept nothing of it yet. The value is where it
	// comes from, and there a pass comes for it.
	i.exec(`CREATE TABLE app_live ("at" timestamptz NOT NULL, envelope text)`)
	i.exec(`SELECT create_hypertable('app_live', 'at', chunk_time_interval => interval '1 day')`)
	i.exec(`INSERT INTO app_live VALUES (?, ?)`, i.day(3, 0), value())
	i.exec(`CREATE MATERIALIZED VIEW app_live_by_day WITH (timescaledb.continuous, timescaledb.materialized_only = false) AS SELECT time_bucket('1 day', "at") AS day, min(envelope) AS envelope FROM app_live GROUP BY 1 WITH NO DATA`)
	// One row holds a value that a pass comes for, and one that it does not see.
	i.exec(`CREATE TABLE app_both (a text, b bytea)`)
	i.exec(`INSERT INTO app_both VALUES (?, convert_to(?, 'UTF8'))`, value(), value())
	// And these are no places of their own.
	i.exec(`CREATE MATERIALIZED VIEW app_not_filled AS SELECT * FROM app_both WITH NO DATA`)
	i.exec(`CREATE VIEW app_view AS SELECT * FROM app_copy`)

	want := []Place{{`"MemoryNodes"`, 5}, {`"SecretMemoryNodes"`, 1}, {`app."Bytes"`, 1}, {"app_both", 2}, {"app_by_day", 1}, {"app_copy", 1},
		{"app_hstore", 1}, {"app_json", 1}, {"app_live", 1}, {"app_pairs", 1}, {"app_xml", 1}}
	if places, err := i.service().Look(i.ctx); err != nil || !slices.Equal(places, want) {
		t.Errorf("the look says\n%+v, %v\nwant\n%+v", places, err, want)
	}

	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r) // it comes for those it can
	i.later(3 * time.Minute)
	i.look(r)
	want = slices.DeleteFunc(want, func(p Place) bool { return p.Table == "app_live" })
	var names []string
	for _, place := range want {
		names = append(names, place.Table)
	}
	i.is("after a pass that sealed nothing again", "held", names...)
	want[3].Values = 1
	if places, err := i.service().Look(i.ctx); err != nil || !slices.Equal(places, want) {
		t.Errorf("after the passes the look says\n%+v, %v\nwant\n%+v", places, err, want)
	}
}

// A RECORD AT THE END OF TIME. The server takes such a time, and puts the record
// into the last chunk there can be, whose end is the same. The pass and the look
// both read it.
func TestARecordAtTheEndOfTimeIsSealedAgain(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.exec(`INSERT INTO "MemoryNodes" SELECT id, 'infinity', "createdBy", schema, ?::jsonb, metadata, type, concept, provenance FROM "MemoryNodes" WHERE id = '1'`,
		record(i.sealed(i.old, "at the end"), 2))
	before := i.rows(`"MemoryNodes"`, recordKey, recordColumns...)
	if places, err := i.service().Look(i.ctx); err != nil || !slices.Equal(places, []Place{{`"MemoryNodes"`, 2}}) {
		t.Errorf("the look says %+v, %v; want both values", places, err)
	}
	i.begin()
	i.look(i.runner(nil))
	i.onlySealedAgain(`"MemoryNodes"`, before, i.rows(`"MemoryNodes"`, recordKey, recordColumns...))
	i.nothingFound("after the pass")
}

// A RECORD THAT COMES BETWEEN TWO CHUNKS, at a time for which there was none when
// the pass began, is read with the next of them: no time is left out.
func TestARecordBetweenTwoChunksIsSealedAgain(t *testing.T) {
	i := newInstance(t)
	stores := func(day int) {
		i.store(version{id: fmt.Sprint(day), at: i.day(day, 0), payload: record(i.sealed(i.old, fmt.Sprint(day)), day)})
	}
	stores(9)
	stores(5)
	i.begin()
	comes := sync.OnceFunc(func() { stores(7) })
	i.look(i.runner(func(step, _, _ string) {
		if step == "read" {
			comes()
		}
	}))
	i.nothingLeft(`"MemoryNodes"`, recordKey, recordColumns...)
	if s := i.state(); s.Pass != 1 || s.Sealed != 3 {
		t.Errorf("the pass says %+v, want all three sealed again", s)
	}
}

// A LOOK NEEDS TWO KEYS to say anything about the second. Without one it answers
// an error, because "nothing was found" would read as "take it away".
func TestALookNeedsTwoKeys(t *testing.T) {
	i := newInstance(t)
	for _, c := range []struct {
		first, second string
		want          error
	}{{i.new, "", secret.ErrNoSecondKey}, {i.new, i.new, secret.ErrSameKey}, {i.new, "no-key-at-all", secret.ErrSecondKeyUnusable}} {
		i.hold(c.first, c.second)
		if places, err := i.service().Look(i.ctx); !errors.Is(err, c.want) || places != nil {
			t.Errorf("the look says %+v, %v; want %v", places, err, c.want)
		}
	}
}

// A LOOK AT ANOTHER PLACE FINDS NOTHING, and that says nothing of this instance.
// The maintenance sessions can have an address of their own, and it can lead to a
// server that was never this instance's, or to the one it was on before. So there
// the look is an error, which names the two settings and neither address. The
// last replacement tells the two places from each other. Where none was ever
// started nobody takes a key away either, and the look only asks for the tables
// that every instance has.
func TestALookElsewhereIsNoLook(t *testing.T) {
	other, i := newInstance(t), newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	looks := func(dsn string) ([]Place, error) {
		s := i.service()
		s.OpenSession = i.openSession(dsn)
		return s.Look(i.ctx)
	}
	elsewhere := func(what, dsn string) {
		t.Helper()
		if places, err := looks(dsn); err == nil || places != nil || !namesBothSettings(err.Error()) || showsAddress(t, err.Error(), dsn, i.dsn) {
			t.Errorf("%s the look says %+v, %v; want an error that names the two settings alone", what, places, err)
		}
	}
	empty := dbtest.EmptyDatabase(t, "another place")
	pool := openPool(empty)
	defer pool.Close()
	for _, c := range []struct{ has, lacks string }{
		{`DROP EXTENSION IF EXISTS timescaledb`, `"MemoryNodes"`},
		{`CREATE EXTENSION timescaledb`, `"MemoryNodes"`},
		{`CREATE TABLE "MemoryNodes" (id text)`, `"SecretMemoryNodes"`},
		{`ALTER TABLE "MemoryNodes" RENAME TO "SecretMemoryNodes"`, `"MemoryNodes"`},
	} {
		if _, err := pool.ExecContext(i.ctx, c.has); err != nil {
			t.Fatal(said(err))
		}
		if places, err := looks(empty); err == nil || places != nil || !strings.Contains(err.Error(), "there is no "+c.lacks) || !namesBothSettings(err.Error()) || showsAddress(t, err.Error(), empty) {
			t.Errorf("where no instance is (%s) the look says %+v, %v; want an error that names what is not there and the two settings alone", c.has, places, err)
		}
	}
	other.begin()
	elsewhere("nothing was started here, and something there:", other.dsn)
	i.begin()
	elsewhere("no instance is there:", empty)
	elsewhere("another one between the same keys is there:", other.dsn)
	// The same one, as a copy from before knows it.
	var started time.Time
	i.ask(`SELECT started_at FROM master_key_replacement`, nil, &started)
	other.exec(`UPDATE master_key_replacement SET started_at = ?`, started)
	i.exec(`UPDATE master_key_replacement SET generation = 7`)
	elsewhere("a copy is there from before the last pass:", other.dsn)
	other.exec(`UPDATE master_key_replacement SET generation = 7, finished_at = now()`)
	elsewhere("a copy is there in which the work has ended:", other.dsn)
	other.exec(`DELETE FROM master_key_replacement`)
	elsewhere("nothing was started there, and something here:", other.dsn)
	other.begin()
	other.exec(`UPDATE master_key_replacement SET generation = 7, started_at = ?`, started)
	elsewhere("the second one is there, and the first here:", other.dsn)
	if places, err := looks(i.dsn); err != nil || !slices.Equal(places, []Place{{`"MemoryNodes"`, 1}}) {
		t.Errorf("at this instance the look says %+v, %v; want the value there is", places, err)
	}
	// A node can go on with the work between the two questions.
	s, asked := i.service(), 0
	s.DB = func() *bun.DB {
		if asked++; asked == 1 {
			return other.db
		}
		return i.db
	}
	if _, err := s.Look(i.ctx); err != nil || asked != 2 {
		t.Errorf("asked %d times, the look says %v; want it to ask a second time, and to look", asked, err)
	}
}

// namesBothSettings is whether a text names the settings of the two addresses.
func namesBothSettings(text string) bool {
	return strings.Contains(text, "MEMQL_DATABASE_DSN") && strings.Contains(text, "MEMORY_NODES_DATABASE_DIRECT_DSN")
}

// showsAddress is whether a text shows any part of an address.
func showsAddress(t *testing.T, text string, addresses ...string) bool {
	t.Helper()
	for _, dsn := range addresses {
		is, err := url.Parse(dsn)
		if err != nil {
			t.Fatal("an address of the test is none")
		}
		password, _ := is.User.Password()
		for _, part := range []string{is.Host, password, strings.TrimPrefix(is.Path, "/")} {
			if strings.Contains(text, part) {
				return true
			}
		}
	}
	return false
}

// THE LOOK CHANGES NOTHING, and needs no more than the right to read. It takes no
// lease, so it can run while a node is in the middle of the work, and in the
// middle of a transaction of it.
func TestTheLookWorksBesideARunner(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters VALUES (1, ?), (2, ?)`, i.sealed(i.old, "one"), i.sealed(i.old, "two"))
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.nodes("one")
	i.start()
	role := i.role()
	i.exec(`GRANT SELECT ON ALL TABLES IN SCHEMA public TO ` + role)
	reads := i.service()
	reads.OpenSession = i.as(role)
	looked := map[string][]Place{}
	i.look(i.runner(func(step, table, _ string) {
		if looked[step+table] != nil || step == "look" || step == "through" {
			return
		}
		was := i.state()
		places, err := reads.Look(i.ctx)
		if is := i.state(); err != nil || is != was {
			t.Errorf("a look at the step %q at %s says %v; the replacement was %+v and is %+v", step, table, err, was, is)
		}
		looked[step+table] = places
	}))
	both, letters := []Place{{`"MemoryNodes"`, 1}, {"app_letters", 2}}, []Place{{"app_letters", 2}}
	for at, want := range map[string][]Place{
		`read"MemoryNodes"`: both, `write"MemoryNodes"`: both, `commit"MemoryNodes"`: both,
		"readapp_letters": letters, "writeapp_letters": letters, "commitapp_letters": letters,
	} {
		if !slices.Equal(looked[at], want) {
			t.Errorf("at %s a look says %+v, want %+v", at, looked[at], want)
		}
	}
	i.nothingFound("after the pass")
}

// THE LOOK GIVES WAY like a pass does, to whoever waits for what it reads, and
// then reads that place again from the beginning. It never says that it found
// nothing where it has not been.
func TestTheLookGivesWayAndReadsAgain(t *testing.T) {
	i := newInstance(t)
	// A table that is slow to read, with a value in its last row.
	i.exec(`CREATE TYPE slow AS ENUM ('a')`)
	i.exec(`CREATE FUNCTION slowly(slow) RETURNS json LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.02); RETURN '1'; END $$`)
	i.exec(`CREATE CAST (slow AS json) WITH FUNCTION slowly(slow)`)
	i.exec(`CREATE TABLE app_letters (id int, slow slow, envelope bytea)`)
	i.exec(`INSERT INTO app_letters SELECT n, 'a', NULL FROM generate_series(1, 200) AS n`)
	i.exec(`INSERT INTO app_letters VALUES (201, 'a', convert_to(?, 'UTF8'))`, i.sealed(i.old, "a letter"))
	i.nodes("one")
	i.start()
	looks, changed := 0, make(chan time.Duration, 1)
	i.look(i.runner(func(step, table, _ string) {
		if step != "look" || table != "app_letters" {
			return
		}
		if looks++; looks == 1 {
			go func() {
				time.Sleep(300 * time.Millisecond) // the read has begun by then
				start := time.Now()
				_, _ = i.db.ExecContext(i.ctx, `ALTER TABLE app_letters ADD COLUMN note text`)
				changed <- time.Since(start)
			}()
		}
	}))
	if waited := arrives(t, "the change of the table", changed); waited > 3*time.Second {
		t.Errorf("whoever wanted the table waited %v for the look", waited)
	}
	if looks != 2 {
		t.Errorf("the look has read the table %d times, want once more after it gave way", looks)
	}
	i.is("after the look", "held", "app_letters")
}

// WHAT THE LOOK CANNOT READ IS NAMED, whatever keeps it from it: a right it does
// not have, somebody who holds the table for longer than it tries, a row that the
// server cannot show as JSON. So nobody takes it for a place in which nothing is.
func TestWhatTheLookCannotReadIsNamed(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_a (id int PRIMARY KEY, envelope text)`)
	i.exec(`CREATE TABLE app_held (id int PRIMARY KEY)`)
	i.exec(`CREATE MATERIALIZED VIEW app_no_right AS SELECT 1 AS id`)
	i.exec(`CREATE TABLE app_odd (id int PRIMARY KEY, j json)`)
	i.exec(`INSERT INTO app_odd VALUES (1, '{"a": "\u0000"}')`)
	role := i.role()
	i.exec(`GRANT ALL ON ALL TABLES IN SCHEMA public TO ` + role)
	i.exec(`REVOKE ALL ON app_no_right FROM ` + role)
	i.exec(`INSERT INTO app_a VALUES (1, ?)`, i.sealed(i.old, "one"))
	s := i.service()
	s.OpenSession = i.as(role)
	places, err := s.Look(i.ctx)
	if !slices.Equal(places, []Place{{"app_a", 1}}) || err == nil || !strings.HasSuffix(err.Error(), ": app_no_right, app_odd") {
		t.Errorf("the look says %+v, %v; want the value it has seen, and an error with the two names", places, err)
	}

	i.nodes("one")
	i.start()
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	r.lookTries, r.lookPause = 2, time.Millisecond
	i.look(r)
	release := i.hands(`LOCK TABLE app_held`)
	i.later(3 * time.Minute)
	i.look(r)
	i.is("after a pass that sealed nothing again", "held", "app_held", "app_no_right", "app_odd")
	release()
	i.later(5 * time.Minute)
	i.look(r)
	i.is("when nobody holds the table any more", "held", "app_no_right", "app_odd")
}

// WHAT COULD NOT BE READ can have held a value until just now, and whoever took it
// out may still write it somewhere else. So the pass after which everything could
// be read does not end the work, and the next one does.
func TestWhatCouldNotBeReadHoldsTheEndOnceMore(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_held (id int PRIMARY KEY)`)
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	r.lookTries = 2
	release := i.hands(`LOCK TABLE app_held`)
	i.look(r)
	i.is("while somebody holds the table", "held", "app_held")
	release()
	i.later(5 * time.Minute)
	i.look(r)
	i.is("after the pass that could read it", "running")
	i.later(3 * time.Minute)
	i.look(r)
	i.is("after one more", "done")
}

// THE TABLES CHANGE WHILE THE LOOK RUNS. One gets another name before the look
// comes to it, one is new, and one takes the name of another that the look has read
// already. The look goes on until it has been to each of them as it is called
// then.
func TestTheLookFollowsATableThatIsRenamed(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_b", "app_c", "app_s", "app_t"} {
		i.exec(`CREATE TABLE ` + table + ` (b bytea)`)
	}
	for _, table := range []string{"app_b", "app_t"} {
		i.exec(`INSERT INTO `+table+` VALUES (convert_to(?, 'UTF8'))`, i.sealed(i.old, table))
	}
	i.nodes("one")
	i.start()
	changes := map[string]func(){
		"app_b": func() {
			i.exec(`ALTER TABLE app_b RENAME TO app_a`)
			i.exec(`CREATE TABLE app_new AS SELECT convert_to(?, 'UTF8') AS b`, i.sealed(i.old, "new"))
		},
		"app_t": func() {
			i.exec(`ALTER TABLE app_s RENAME TO app_was_s`)
			i.exec(`ALTER TABLE app_t RENAME TO app_s`)
		},
	}
	i.look(i.runner(func(step, table, _ string) {
		if change := changes[table]; step == "look" && change != nil {
			delete(changes, table)
			change()
		}
	}))
	i.is("after the look", "held", "app_a", "app_new", "app_s")
}

// WHAT A LOOK HAS SEEN COUNTS, AND ONCE, also when it has to read a table again: here
// somebody makes a new one when the look has just been there. They have moved its rows
// into another table, which the look has been through. So it goes by what it has seen,
// and the next look finds the rows where they are now. And when it could not read the
// table before, nobody has seen what they moved.
func TestWhatALookHasSeenCountsOnce(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_archive", "app_letters", "app_next"} {
		i.exec(`CREATE TABLE ` + table + ` ("at" timestamptz NOT NULL, b bytea)`)
	}
	i.nodes("one")
	i.start()
	i.look(i.runner(nil))
	i.is("after a look that has seen nothing", "running")
	for n := range 3 {
		i.exec(`INSERT INTO app_letters VALUES (?, convert_to(?, 'UTF8'))`, i.day(n, 0), i.sealed(i.old, fmt.Sprint(n)))
	}
	look := func(when string, holds []string, meanwhile ...string) {
		t.Helper()
		does := sync.OnceFunc(func() {
			for _, statement := range meanwhile {
				i.exec(statement)
			}
		})
		i.later(3 * time.Minute)
		i.look(i.runner(func(step, table, _ string) {
			if step == "look" && table == "app_next" {
				does()
			}
		}))
		i.is(when, "held", holds...)
		if s := i.state(); s.Found != 3 {
			t.Errorf("%s it has counted %d values, want 3", when, s.Found)
		}
	}
	look("after a look while the rows were moved", []string{"app_letters"},
		`INSERT INTO app_archive SELECT * FROM app_letters`, `DROP TABLE app_letters`, `CREATE TABLE app_letters ("at" timestamptz NOT NULL, b bytea)`)
	look("after a look while a hypertable was made of the other one", []string{"app_archive"},
		`SELECT create_hypertable('app_archive', 'at', migrate_data => true)`)
	i.exec(`CREATE TABLE app_closed AS SELECT '{"a": "\u0000"}'::json AS j`)
	look("after a look that could not read a table at first", []string{"app_archive", "app_closed"},
		`DROP TABLE app_closed`, `CREATE TABLE app_closed (j json)`)
}

// A LOOK WITH TROUBLE AT MANY PLACES COMES TO ITS END. It begins anew after each
// stop, and what it has given up it does not try again before it is through. Then
// each of those places is named, so that an owner reads what holds the end. The
// next look tries each once more, whichever node has ended the pass before.
func TestALookWithTroubleAtManyPlacesComesToItsEnd(t *testing.T) {
	i := newInstance(t)
	var odd []string
	for n := range 6 {
		odd = append(odd, fmt.Sprintf("app_%d", n))
		i.exec(`CREATE TABLE ` + odd[n] + ` (id int PRIMARY KEY)`)
	}
	i.nodes("one")
	i.start()
	trouble, tries := true, map[string]int{}
	r := i.runner(func(step, table, _ string) {
		if step != "look" || !slices.Contains(odd, table) {
			return
		}
		tries[table]++
		if trouble {
			panic("an odd place")
		}
	})
	turns := func(most int) { // the pass and its look, with as many stops as there may be
		t.Helper()
		for turn := 1; ; turn++ {
			err := r.look(i.ctx)
			if err == nil {
				return
			}
			if turn == most {
				t.Fatalf("after %d turns the look is not through, and stopped with: %v; it has tried %v", turn, err, tries)
			}
			i.wake()
		}
	}
	tried := func(when string, times int) {
		t.Helper()
		for _, table := range odd {
			if tries[table] != times {
				t.Errorf("%s the look has tried %s %d times, want %d", when, table, tries[table], times)
			}
		}
		clear(tries)
	}
	turns(len(odd)*triesAtOnePlace + 1)
	tried("in the first pass", triesAtOnePlace)
	i.is("after the first pass", "held", odd...)
	i.later(5 * time.Minute)
	turns(len(odd) + 1)
	tried("in the next one", 1)
	i.is("after the next one", "held", odd...)

	// Another node, without trouble, ends the pass in which this one gives up a place.
	i.later(5 * time.Minute)
	for range 2 {
		if err := r.look(i.ctx); err == nil {
			t.Fatal("the look is through with trouble at every place")
		}
		i.wake()
	}
	i.look(i.runner(nil))
	i.is("after a pass that another node has ended", "running")
	trouble = false
	clear(tries)
	i.later(5 * time.Minute)
	turns(1)
	tried("without trouble", 1)
	i.is("after a pass without trouble", "done")
}

// A LOOK THAT IS STOPPED BEGINS ANEW, on whichever node goes on: what it has seen
// before the stop says nothing about now. The pass before it is not made again.
func TestAStoppedLookBeginsAnew(t *testing.T) {
	i := newInstance(t)
	for _, table := range []string{"app_a", "app_z"} {
		i.exec(`CREATE TABLE ` + table + ` (b bytea)`)
	}
	i.nodes("one")
	i.start()
	i.look(i.runner(nil))
	i.later(3 * time.Minute)
	ctx, stop := context.WithCancel(i.ctx)
	defer stop()
	if err := i.runner(func(step, table, _ string) {
		if step == "look" && table == "app_z" {
			stop()
		}
	}).look(ctx); err != nil {
		t.Fatal(err)
	}
	if s := i.state(); s.Pass != 2 || s.Place == "" || !s.Free {
		t.Errorf("the state is %+v, want a pass that is not over, and its lease given back", s)
	}
	i.is("after the stop", "running")
	i.exec(`INSERT INTO app_a VALUES (convert_to(?, 'UTF8'))`, i.sealed(i.old, "a"))
	reads := 0
	i.look(i.runner(func(step, _, _ string) {
		if step == "read" {
			reads++
		}
	}))
	i.is("after the look was made anew", "held", "app_a")
	if s := i.state(); s.Pass != 2 || reads != 0 {
		t.Errorf("the state is %+v after %d reads of a pass, want the same pass, and only the look anew", s, reads)
	}
}
