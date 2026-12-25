package masterkey

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/secret"
)

// whatToDo is the sentence for each state.
var whatToDo = map[string]string{
	"one_key":   "This instance holds one key. To replace it, add a new one with the deployment's command first.",
	"not_ready": "Not every node holds both keys in the same order yet.",
	"ready":     "Every node holds both keys. An owner can start the replacement now.",
	"running":   "Stored secrets are being sealed again. Nothing has to be done.",
	"held":      "Something still needs the old key.",
	"done":      "The old key opens nothing here any more. Leave it in place for at least a day, then take it away with the deployment's command.",
}

// whenEachHoldsOne is said in place of the sentence for not_ready when no node holds two
// keys, and they do not all hold the same one. That is no step on the way.
const whenEachHoldsOne = "The nodes hold one key each, and not the same one. What one node seals, another cannot open. Give every node both keys, in the same order."

// whenQuiet is what one that makes no progress says, and one that something holds
// says it after its own. While no node holds both keys nobody works, and so nobody
// writes into a log why.
const (
	whenQuiet       = whenNobodyWorks + " The log of the nodes says why."
	whenNobodyWorks = "The work has made no progress for more than ten minutes."
)

// whenRestoring is what it says while the database is set for a restore, and whenHiding what it
// says behind the names of tables that can have rows that nobody is shown.
const (
	whenRestoring = "The database is still set for a restore, and until that is over it does not show all of its rows. So nothing is sealed again, and the old key has to stay. Whoever restored it ends that with SELECT timescaledb_post_restore() there and then restarts the nodes, because what they store over a connection from the restore is shown to nobody. After that the work goes on by itself."
	whenHiding    = " may have rows that the server shows to nobody. Such rows were stored over a connection that was opened while the database was set for a restore. The Engine's component/masterkey/MASTER_KEY.md says how they come back."
)

// replacement is a row of the table, as the work leaves it. quiet is for how long
// it has made no progress.
type replacement struct {
	from, to, heldBy  string
	finished, givenUp bool
	heldByNodes       string
	quiet             time.Duration
	hiding            string // which of the tables can have rows that nobody is shown
}

// replaced has an instance look back on replacements, the last one last.
func (i *instance) replaced(all ...replacement) {
	i.t.Helper()
	for _, r := range all {
		i.exec(`INSERT INTO master_key_replacement (from_mark, to_mark, started_by, started_at, finished_at, given_up, pass, sealed_again, held_by, held_by_nodes, got_on_at)
			VALUES (?, ?, 'somebody', now() - interval '1 hour', CASE WHEN ? THEN now() END, ?, 4, 9, nullif(?, ''), nullif(?, ''), now() - ? * interval '1 second')`,
			r.from, r.to, r.finished, r.givenUp, r.heldBy, r.heldByNodes, r.quiet.Seconds())
	}
}

// says is a node in service that holds the keys with these marks.
func says(id, seals, opens string) node {
	return node{id: id, kind: "bff", health: "healthy", keys: &[2]string{seals, opens}}
}

// EACH STATE, WITH WHAT IT HAS THE OWNER DO NEXT. It follows from the keys this
// process holds, from what the nodes say of theirs, and from the last
// replacement.
func TestEachStateSaysWhatToDoNext(t *testing.T) {
	i := newInstance(t)
	defer func() { i.t = t }()
	old, new := i.marks()
	i.hold(i.new, i.other)
	other, _ := i.marks()
	i.hold(i.new, i.old)
	forward := replacement{from: old, to: new}
	finished := replacement{from: old, to: new, finished: true}
	for what, c := range map[string]struct {
		first, second string // the keys of this process
		nodes         []node
		last          []replacement
		state         string
		heldBy        []string
	}{
		"one key, and nothing was ever replaced": {i.old, "", []node{says("a", old, "")}, nil, "one_key", nil},
		"the same key twice":                     {i.old, i.old, []node{says("a", old, old)}, nil, "one_key", nil},
		"one key, a node that holds none, and one that does not say": {i.old, "", []node{says("a", old, ""), says("b", "", ""), {id: "c", kind: "bff", health: "healthy"}}, nil,
			"one_key", nil},
		// The key was not replaced, or it is the one that has come since, or neither.
		"one key, and its replacement was given up":  {i.old, "", []node{says("a", old, "")}, []replacement{{from: old, to: new, finished: true, givenUp: true}}, "one_key", nil},
		"one key, and it has come back in its place": {i.old, "", []node{says("a", old, "")}, []replacement{finished, {from: new, to: old, finished: true}}, "one_key", nil},
		"one key, and the last was between others":   {i.other, "", []node{says("a", other, "")}, []replacement{finished}, "one_key", nil},

		"each node has one key, and not the same": {i.old, "", []node{says("a", old, ""), says("b", new, "")}, nil, "not_ready", []string{"a", "b"}},
		"the same, and this is the odd one":       {i.old, "", []node{says("a", new, ""), says("b", new, "")}, nil, "not_ready", []string{"a", "b"}},
		"a node is back with the old key alone":   {i.new, "", []node{says("a", new, ""), says("b", old, ""), says("c", "", "")}, []replacement{finished}, "not_ready", []string{"a", "b"}},
		"the new key has come to one node, and not to this one": {i.old, "", []node{says("a", old, ""), says("b", old, new)}, nil,
			"not_ready", []string{"a"}},
		"one node has the old key alone": {i.new, i.old, []node{says("a", new, old), says("b", old, "")}, nil, "not_ready", []string{"b"}},
		"one node does not say its keys": {i.new, i.old, []node{says("a", new, old), {id: "b", kind: "bff", health: "healthy"}}, nil,
			"not_ready", []string{"b"}},
		"no node is in service":       {i.new, i.old, nil, nil, "not_ready", nil},
		"every node holds both":       {i.new, i.old, []node{says("a", new, old), says("b", new, old)}, nil, "ready", nil},
		"a node that holds no key":    {i.new, i.old, []node{says("a", new, old), says("b", "", "")}, nil, "ready", nil},
		"the last was between others": {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: other, to: old, finished: true}}, "ready", nil},
		"the last went the other way": {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: new, to: old, finished: true}}, "ready", nil},
		"the last was given up":       {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, finished: true, givenUp: true}}, "ready", nil},

		"one is under way":                        {i.new, i.old, []node{says("a", new, old), says("b", "", "")}, []replacement{forward}, "running", nil},
		"one is under way after one was given up": {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: new, to: old, finished: true, givenUp: true}, forward}, "running", nil},
		"a table holds it":                        {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, heldBy: "app_a\napp_b"}}, "held", []string{"app_a", "app_b"}},
		"a node holds it":                         {i.new, i.old, []node{says("a", new, old), says("b", old, new)}, []replacement{forward}, "held", []string{"b"}},
		"a table and a node hold it": {i.new, i.old, []node{says("a", new, old), says("b", old, "")}, []replacement{{from: old, to: new, heldBy: "app_a"}},
			"held", []string{"app_a", "b"}},
		"one of them can have rows that nobody is shown": {i.new, i.old, []node{says("a", new, old), says("b", old, "")},
			[]replacement{{from: old, to: new, heldBy: "app_a (it may have rows that the server shows to nobody)\napp_a_b\napp_b", hiding: "app_a"}}, "held", []string{"app_a", "app_a_b", "app_b", "b"}},
		"two of them can, and it does not get on": {i.new, i.old, []node{says("a", new, old)},
			[]replacement{{from: old, to: new, heldBy: "app_a (it may have rows that the server shows to nobody)\napp_b (it may have rows that the server shows to nobody)", hiding: "app_a, app_b", quiet: time.Hour}}, "held", []string{"app_a", "app_b"}},
		"a node held it that is gone by now": {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, heldByNodes: "gone"}}, "held", []string{"gone"}},
		"a table, a node that is gone, and one that is still there": {i.new, i.old, []node{says("a", new, old), says("b", old, "")},
			[]replacement{{from: old, to: new, heldBy: "app_a\nw", heldByNodes: "b\ngone"}}, "held", []string{"app_a", "w", "b", "gone"}},
		"something holds it, and it makes no progress":     {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, heldBy: "app_a", quiet: time.Hour}}, "held", []string{"app_a"}},
		"a node held it that is gone, and no pass ends":    {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, heldByNodes: "gone", quiet: 6 * time.Hour}}, "held", []string{"gone"}},
		"something holds it, and it goes on":               {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, heldBy: "app_a", quiet: 9 * time.Minute}}, "held", []string{"app_a"}},
		"it has made no progress for a while":              {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, quiet: 9 * time.Minute}}, "running", nil},
		"it has made none for more than ten minutes":       {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, quiet: 11 * time.Minute}}, "running", nil},
		"the old key was taken away before the end":        {i.new, "", []node{says("a", new, ""), says("b", new, "")}, []replacement{forward}, "held", []string{"a", "b"}},
		"no node is in service while one is under way":     {i.new, i.old, nil, []replacement{forward}, "held", nil},
		"one of two nodes does the work, and gets nowhere": {i.new, "", []node{says("a", new, ""), says("b", new, old)}, []replacement{{from: old, to: new, quiet: time.Hour}}, "held", []string{"a"}},
		// No node that could do the work is there, and so no log says why.
		"the old key was taken away, and that is an hour ago": {i.new, "", []node{says("a", new, ""), says("b", new, "")}, []replacement{{from: old, to: new, quiet: time.Hour}}, "held", []string{"a", "b"}},
		"the keys are the other way round since an hour":      {i.new, i.old, []node{says("a", old, new)}, []replacement{{from: old, to: new, quiet: time.Hour}}, "held", []string{"a"}},
		"the last node with both keys says nothing any more": {i.new, i.old, []node{{id: "a", kind: "bff", health: "healthy", seen: 20 * time.Minute, said: 20 * time.Minute, keys: &[2]string{new, old}}},
			[]replacement{{from: old, to: new, quiet: 20 * time.Minute}}, "held", []string{"a"}},
		"no node is in service since an hour": {i.new, i.old, nil, []replacement{{from: old, to: new, quiet: time.Hour}}, "held", nil},

		"it is over":                {i.new, i.old, []node{says("a", new, old), says("b", "", "")}, []replacement{finished}, "done", nil},
		"it is over since long ago": {i.new, i.old, []node{says("a", new, old)}, []replacement{{from: old, to: new, finished: true, quiet: time.Hour}}, "done", nil},
		// Another look would wait for each node that does not hold both.
		"the old key is being taken away, and is gone from here":       {i.new, "", []node{says("a", new, ""), says("b", new, old)}, []replacement{finished}, "done", []string{"a"}},
		"the old key is being taken away, and is gone from the others": {i.new, i.old, []node{says("a", new, old), says("b", new, ""), says("c", "", "")}, []replacement{finished}, "done", []string{"b"}},
		"a node has got a third key as its second":                     {i.new, i.old, []node{says("a", new, old), says("b", new, other)}, []replacement{finished}, "done", []string{"b"}},
		"the old key is gone from everywhere":                          {i.new, "", []node{says("a", new, "")}, []replacement{finished}, "one_key", nil},
		"a node is back with the old key first":                        {i.new, i.old, []node{says("a", new, old), says("b", old, new)}, []replacement{finished}, "not_ready", []string{"b"}},

		// The way back: the start gives up the one that is open.
		"the keys are turned round under way":              {i.old, i.new, []node{says("a", old, new), says("b", old, new)}, []replacement{forward}, "ready", nil},
		"they are, and nobody could go on with it":         {i.old, i.new, []node{says("a", old, new)}, []replacement{{from: old, to: new, quiet: time.Hour}}, "ready", nil},
		"the keys are turned round, but for one node":      {i.old, i.new, []node{says("a", old, new), says("b", new, old)}, []replacement{forward}, "not_ready", []string{"b"}},
		"the keys are turned round, and not here":          {i.new, i.old, []node{says("a", new, old), says("b", old, new)}, []replacement{forward}, "held", []string{"b"}},
		"the keys are turned round after the end":          {i.old, i.new, []node{says("a", old, new)}, []replacement{finished}, "ready", nil},
		"this process holds others than the one under way": {i.other, i.old, []node{says("a", new, old)}, []replacement{forward}, "running", nil},
	} {
		t.Run(what, func(t *testing.T) {
			i.t = t
			i.exec(`DELETE FROM "MemoryNodes"`)
			i.exec(`DELETE FROM master_key_replacement`)
			i.hold(c.first, c.second)
			for _, n := range c.nodes {
				i.heartbeat(n)
			}
			i.replaced(c.last...)
			s, err := i.service().Status(i.ctx)
			if err != nil {
				t.Fatal(err)
			}
			next, quiet := whatToDo[c.state], time.Duration(0)
			holdsTwo := func(n node) bool { return n.keys != nil && n.keys[1] != "" }
			if c.state == "not_ready" && c.second == "" && !slices.ContainsFunc(c.nodes, holdsTwo) {
				next = whenEachHoldsOne
			}
			if open := c.state == "running" || c.state == "held"; open && c.last[len(c.last)-1].quiet > 10*time.Minute {
				said := whenNobodyWorks
				if slices.ContainsFunc(c.nodes, func(n node) bool { return n.said == 0 && n.keys != nil && *n.keys == [2]string{new, old} }) {
					said = whenQuiet
				}
				if quiet = c.last[len(c.last)-1].quiet; c.state == "running" {
					next = said
				} else {
					next += " " + said
				}
			}
			if len(c.last) > 0 && c.last[len(c.last)-1].hiding != "" {
				next += " " + c.last[len(c.last)-1].hiding + whenHiding
			}
			if s.State != c.state || s.Next != next || !slices.Equal(s.HeldBy, c.heldBy) {
				t.Errorf("it says %q, %q, held by %q; want %q, %q, held by %q", s.State, s.Next, s.HeldBy, c.state, next, c.heldBy)
			}
			var gone []string // of all these nodes the one with this name is not in service any more
			if slices.Contains(c.heldBy, "gone") {
				gone = []string{"gone"}
			}
			if !slices.Equal(s.Gone, gone) {
				t.Errorf("of those that hold it, the nodes %q are gone; want %q", s.Gone, gone)
			}
			if (s.QuietSince != nil) != (quiet > 0) || s.QuietSince != nil && time.Since(s.QuietSince.Add(quiet)).Abs() > time.Minute {
				t.Errorf("it says that it is quiet since %v, want for %v", s.QuietSince, quiet)
			}
			if len(s.Nodes) != len(c.nodes) || s.Nodes == nil {
				t.Errorf("it tells of the nodes %+v, want each of the %d", s.Nodes, len(c.nodes))
			}
		})
	}
}

// THE STATE FOLLOWS FROM THE KEYS AND THE LAST REPLACEMENT, and what is told of
// that one belongs to the two keys it tells of. With both keys on every node, one
// that has ended between the same two is done, and one between two others is no
// business of this pair. With one key left, the owner still reads what the last
// one was, and what stood under the key it took away.
func TestTheStateFollowsFromTheKeysAndTheLastReplacement(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters VALUES (1, ?)`, i.sealed(i.old, "a letter"))
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r)
	last := i.next(r, 3*time.Minute)
	if last.State != "done" || last.From != old || last.To != new || last.StartedAt == nil || last.FinishedAt == nil || last.FinishedAt.Sub(*last.StartedAt).Truncate(time.Minute) != 3*time.Minute ||
		last.Pass != 2 || last.SealedAgain != 1 || !slices.Equal(last.Counted, []Counted{{"app_letters", 1}}) {
		t.Errorf("with both keys on every node it says %+v, want that the one between these two is done", last)
	}

	i.hold(i.new, "")
	i.heartbeat(says("one", new, ""))
	s := i.stands()
	if s.State != "one_key" || s.From != old || s.To != new || !s.StartedAt.Equal(*last.StartedAt) || !s.FinishedAt.Equal(*last.FinishedAt) ||
		s.Pass != 2 || s.SealedAgain != 1 || !slices.Equal(s.Counted, last.Counted) {
		t.Errorf("with one key it says %+v, want what the last replacement was", s)
	}

	third := i.other
	i.old, i.new = i.new, third // the next one: the key that was new goes
	i.hold(i.new, i.old)
	i.nodes("one")
	from, to := i.marks()
	s = i.stands()
	if s.State != "ready" || s.From != from || s.To != to || from != new || s.StartedAt != nil || s.FinishedAt != nil || s.Pass != 0 || s.SealedAgain != 0 || s.Counted != nil {
		t.Errorf("with a third key it says %+v, want that it can begin, and nothing of the last one", s)
	}
	i.start()
	if s = i.stands(); s.State != "running" || s.Next != whatToDo["running"] || s.From != from || s.To != to || s.StartedAt == nil || !s.StartedAt.After(*last.FinishedAt) || s.FinishedAt != nil ||
		s.SealedAgain != 0 || s.Counted != nil {
		t.Errorf("once it has begun it says %+v, want the new one, and nothing of the last one", s)
	}
}

// A KEY THAT WAS REPLACED IS BACK, and no node holds another: somebody has deployed
// former settings. Nothing that was stored before opens with it. Whoever then added a
// new key would seal again what this one has sealed since, and nothing else. So the
// owner is told which key has to come back, and in which place: as the second one it
// would seal nothing, and the page would offer to replace it. This one stays beside it
// for what it has sealed meanwhile.
func TestAKeyThatWasReplacedIsBack(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	i.replaced(replacement{from: old, to: new, finished: true})
	i.exec(`UPDATE master_key_replacement SET finished_at = '2026-12-23 23:30:00-08'`)
	i.hold(i.old, "")
	for _, n := range []node{says("one", old, ""), says("two", old, ""), says("three", "", "")} {
		i.heartbeat(n)
	}
	want := "This key was replaced on 24 December 2026, 07:30 UTC. Since then the stored secrets open only with the key " + new +
		". Give every node that one again as its first key, and this one as its second."
	if s := i.stands(); s.State != "one_key" || s.Next != want || s.HeldBy != nil || s.From != old || s.To != new {
		t.Errorf("it says %q, %q, held by %q, from %q to %q; want one_key and %q", s.State, s.Next, s.HeldBy, s.From, s.To, want)
	}

	// They do as they are told. An owner can look again then, for what this key has sealed.
	i.hold(i.new, i.old)
	i.nodes("one", "two")
	if s := i.stands(); s.State != "done" || s.HeldBy != nil {
		t.Errorf("when they have it again it says %+v, want that it is done, and that nothing is in the way of another look", s)
	}
}

// LOOKING AGAIN TAKES NOTHING OFF THE LIST. After a theft an owner changes each of
// these where it comes from, and that can take days. So the list is of all
// replacements between the two keys, and each record is on it once. How many values
// were sealed again is told of all of them too: a look that finds nothing is no
// reason to take the second key for the new one. While it looks again it still says
// when one came to its end, which tells the list from the half one of a first run. The
// list goes when a replacement between other keys begins, and not when the old key does.
func TestALookThatIsMadeAgainTakesNothingOffTheList(t *testing.T) {
	i := newInstance(t)
	i.kinds = kinds(t)
	_, new := i.marks()
	connection := func(id, name string, hour int) {
		i.store(version{concept: "v1:test:connection", id: "v1:test:connection:" + id, at: i.day(1, time.Duration(hour)*time.Hour),
			payload: fmt.Sprintf(`{"label": %q, "token": %q}`, name, i.sealed(i.old, fmt.Sprint(name, hour)))})
	}
	connection("1", "Mail", 1)
	connection("2", "Calendar", 1)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters VALUES (1, ?), (2, ?)`, i.sealed(i.old, "one"), i.sealed(i.old, "two"))
	i.nodes("one")
	r := i.runner(nil)
	looks := func() {
		t.Helper()
		i.look(r)
		i.next(r, 3*time.Minute)
	}
	says := func(when, state string, sealed int64, names ...string) (s Status) {
		t.Helper()
		s = i.stands()
		var told []string
		for _, c := range s.Credentials {
			told = append(told, c.Name)
		}
		if s.State != state || s.Next != whatToDo[state] || s.SealedAgain != sealed || !slices.Equal(told, names) || !slices.Equal(s.Counted, []Counted{{"app_letters", 2}}) {
			t.Errorf("%s it says %q, %q, %d values, %q and %v; want %q, %q, %d values, %q and two letters", when, s.State, s.Next, s.SealedAgain, told, s.Counted, state, whatToDo[state], sealed, names)
		}
		return s
	}
	i.start()
	i.look(r)
	if s := i.stands(); s.State != "running" || s.SealedAgain != 4 || s.FinishedAt != nil {
		t.Errorf("before the first end it says %+v, want no word of an end", s)
	}
	i.next(r, 3*time.Minute)
	first := says("after the end", "done", 4, "Calendar", "Mail")
	i.start()
	if s := says("while it looks again", "running", 4, "Calendar", "Mail"); s.FinishedAt == nil || !s.FinishedAt.Equal(*first.FinishedAt) || !s.StartedAt.After(*first.FinishedAt) {
		t.Errorf("while it looks again it says that it began at %v, and that one ended at %v; want the end at %v, and a beginning after that", s.StartedAt, s.FinishedAt, first.FinishedAt)
	}
	looks()
	if s := says("when it has found nothing more", "done", 4, "Calendar", "Mail"); !s.FinishedAt.After(*first.FinishedAt) {
		t.Errorf("when it has looked again it says that one ended at %v, want the later end", s.FinishedAt)
	}
	// The log tells of one start alone, and so it has another word for that.
	log := i.log.String()
	if ends := regexp.MustCompile(`it is done, .* sealedSinceStart=(4|0) `).FindAllStringSubmatch(log, -1); len(ends) != 2 || ends[0][1] != "4" || ends[1][1] != "0" || strings.Contains(log, "sealedAgain") {
		t.Errorf("of the two ends the log says %q, want 4 values and then none, and not under the name that counts them all: %s", ends, log)
	}

	// A backup brings back a record that nobody has seen here, and two that were here.
	connection("3", "Files", 2)
	connection("1", "Mail", 2)
	i.exec(`UPDATE app_letters SET envelope = ? WHERE id = 2`, i.sealed(i.old, "two"))
	i.start()
	looks()
	says("when it has found what a backup brought back", "done", 7, "Calendar", "Files", "Mail")

	i.hold(i.new, "")
	i.heartbeat(node{id: "one", kind: "bff", health: "healthy", keys: &[2]string{new, ""}})
	says("when the old key is gone", "one_key", 7, "Calendar", "Files", "Mail")

	i.old, i.new = i.new, i.other
	i.hold(i.new, i.old)
	i.nodes("one")
	if n := len(i.named()); n != 5 {
		t.Errorf("before one between other keys begins %d names are kept, want the five", n)
	}
	i.start()
	if names := i.named(); len(names) > 0 {
		t.Errorf("one between other keys has begun, and the names %q are still kept", names)
	}
	if s := i.stands(); s.Credentials != nil || s.Counted != nil || s.SealedAgain != 0 {
		t.Errorf("one between other keys has begun, and it says %+v of the last one", s)
	}
}

// WHAT ONE THAT WAS GIVEN UP HAS DONE IS TOLD AS WELL. The keys are turned round and
// back again before anything was brought back. The one that comes to the end then
// finds nothing, though the old key has sealed what is stored. And what has stood
// under the one key is no list of what has stood under the other.
func TestWhatOneThatWasGivenUpHasDoneIsToldAsWell(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.nodes("one")
	i.start()
	i.look(i.runner(nil))
	turned := func() {
		i.old, i.new = i.new, i.old
		i.hold(i.new, i.old)
		i.nodes("one")
		i.start()
	}
	turned()
	if s := i.stands(); s.State != "running" || s.SealedAgain != 0 || s.Counted != nil || s.FinishedAt != nil {
		t.Errorf("on the way back it says %+v, want nothing of what the way there has done", s)
	}
	turned()
	if s := i.stands(); s.State != "running" || s.SealedAgain != 1 || s.FinishedAt != nil {
		t.Errorf("on the way there once more it says %+v, want the value of the first one, and no word of an end", s)
	}
	r := i.runner(nil)
	i.look(r)
	if s := i.next(r, 3*time.Minute); s.State != "done" || s.Next != whatToDo["done"] || s.SealedAgain != 1 || s.FinishedAt == nil || !slices.Equal(s.Counted, []Counted{{"v1:test:kept", 1}}) {
		t.Errorf("at the end it says %+v, want the value that the first one sealed again", s)
	}
}

// A REPLACEMENT THAT SEALED NOTHING AGAIN is no reason to take the second key
// away without a word: it can be the new one, when the two have not changed
// places before the start.
func TestAReplacementThatSealedNothingSaysSo(t *testing.T) {
	i := newInstance(t)
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r)
	for _, when := range []string{"after the end", "after another look"} {
		s := i.next(r, 3*time.Minute)
		if s.State != "done" || s.SealedAgain != 0 || s.Next == whatToDo["done"] || !strings.Contains(s.Next, "second key has sealed nothing here") {
			t.Errorf("%s it says %+v, want what to do when the second key has sealed nothing", when, s)
		}
		i.start()
		i.look(r)
	}
}

// kinds is a kind of record with a secret of its own and a name, one with a
// secret and no name, one whose secrets are not a text, and one without any.
func kinds(t *testing.T) memorynodes.Registry {
	t.Helper()
	return declared(t, map[string]string{
		"connection":  "@displayCard(primary=\"label\")\nconcept connection {\n  label  string\n  token  string  @secret\n}\n",
		"robot":       "concept robot {\n  token  string  @secret\n}\n",
		"application": "@displayCard(primary=\"who\")\nconcept application {\n  who      string\n  details  object  @secret\n}\n",
		"letter":      "@displayCard(primary=\"title\")\nconcept letter {\n  title  string\n  text   string\n}\n",
	})
}

// declared is the kinds with these names and declarations.
func declared(t *testing.T, texts map[string]string) memorynodes.Registry {
	t.Helper()
	all := map[string]*memorynodes.Concept{}
	for name, text := range texts {
		c, err := memorynodes.ParseConceptMemQL([]byte(text), "v1/test/"+name)
		if err != nil {
			t.Fatal(err)
		}
		c.Name = "v1:test:" + name
		all[c.Name] = c
	}
	return memorynodes.NewRegistry(all)
}

// WHAT WAS UNDER THE OLD KEY, for an owner who has to change it where it comes
// from. A credential is told by its name as it is now, also when it is not sealed
// any more, and everything else by how many records there are. A record of which
// several versions were sealed again is one.
func TestWhatWasUnderTheOldKey(t *testing.T) {
	i := newInstance(t)
	i.kinds = kinds(t)
	stores := func(kind, id string, hour int, payload string) {
		i.store(version{concept: "v1:test:" + kind, id: "v1:test:" + kind + ":" + id, at: i.day(3, time.Duration(hour)*time.Hour), payload: payload})
	}
	stores("connection", "1", 1, fmt.Sprintf(`{"label": "The former name", "token": %q}`, i.sealed(i.old, "one")))
	stores("connection", "1", 2, fmt.Sprintf(`{"label": "Mail", "token": %q}`, i.sealed(i.old, "one")))
	stores("connection", "2", 1, fmt.Sprintf(`{"label": "Store", "token": %q}`, i.sealed(i.old, "two")))
	stores("connection", "2", 2, `{"label": "Store", "token": ""}`)
	stores("connection", "3", 1, `{"label": "Never sealed", "token": ""}`)
	stores("robot", "4", 1, record(i.sealed(i.old, "four"), 4))
	i.store(version{table: "SecretMemoryNodes", concept: "v1:test:connection", id: "v1:test:connection:5", at: i.day(1, 0), payload: fmt.Sprintf(`{"label": "Another store", "token": %q}`, i.sealed(i.old, "five"))})
	for n := range 5 {
		stores("application", fmt.Sprint(n), 1, fmt.Sprintf(`{"who": "somebody", "details": {"a": %q, "b": %q}}`, i.sealed(i.old, "a"), i.sealed(i.old, "b")))
	}
	stores("letter", "1", 1, record(i.sealed(i.old, "a letter"), 1))
	stores("unheard-of", "1", 1, record(i.sealed(i.old, "a kind that no app declares any more"), 1))
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters VALUES (1, ?), (2, ?)`, i.sealed(i.old, "one"), i.sealed(i.old, "two"))
	i.nodes("one")
	i.start()
	r := i.runner(nil)
	i.look(r)
	credentials := []Credential{{"v1:test:connection", "Another store"}, {"v1:test:connection", "Mail"}, {"v1:test:connection", "Store"}, {"v1:test:robot", "v1:test:robot:4"}}
	counted := []Counted{{"app_letters", 2}, {"v1:test:application", 5}, {"v1:test:letter", 1}, {"v1:test:unheard-of", 1}}
	for _, when := range []string{"running", "done"} {
		s := i.stands()
		if s.State != when || !slices.Equal(s.Credentials, credentials) || !slices.Equal(s.Counted, counted) {
			t.Errorf("when it is %s it says %q,\n%+v\n%+v\nwant\n%+v\n%+v", when, s.State, s.Credentials, s.Counted, credentials, counted)
		}
		i.next(r, 3*time.Minute)
	}
}

// A CREDENTIAL WHOSE KIND HAS NO CARD goes by its label, or else by its name. A card is
// for a screen, and not every kind has one. But after a theft somebody has to know
// which of their tokens to replace. Only a text at the top level is a name, and none
// that is a secret itself. A card goes first where there is one, and what is counted
// stays counted.
func TestACredentialWithoutACardGoesByItsLabel(t *testing.T) {
	i := newInstance(t)
	cases := map[string]struct{ card, fields, payload, name string }{
		"repository":  {"", "label string!", `"label": "Main repository"`, "Main repository"},
		"mailbox":     {"", "name string", `"name": "Office mail"`, "Office mail"},
		"both":        {"", "label string\n  name string", `"label": "The label", "name": "The name"`, "The label"},
		"unlabelled":  {"", "label string\n  name string", `"label": " ", "name": "The name"`, "The name"},
		"secretLabel": {"", "label string @secret", `"label": "for nobody"`, ""},
		"labels":      {"", "label object", `"label": {"en": "Mail"}`, ""},
		"sealedLabel": {"", "label string", fmt.Sprintf(`"label": "token %s"`, i.sealed(i.old, "in a label")), ""},
		"card":        {`@displayCard(primary="who")`, "who string\n  label string", `"who": "The card", "label": "The label"`, "The card"},
		"secretCard":  {`@displayCard(primary="token")`, "label string", `"label": "The label"`, "The label"},
	}
	texts := map[string]string{"form": "concept form {\n  label    string\n  details  object  @secret\n}\n"}
	stores := func(kind, payload string) {
		i.store(version{concept: "v1:test:" + kind, id: "v1:test:" + kind + ":1", at: i.day(1, 0), payload: "{" + payload + "}"})
	}
	stores("form", fmt.Sprintf(`"label": "The label", "details": {"a": %q}`, i.sealed(i.old, "a detail")))
	for kind, c := range cases {
		texts[kind] = c.card + "\nconcept " + kind + " {\n  " + c.fields + "\n  token string @secret\n}\n"
		stores(kind, c.payload+fmt.Sprintf(`, "token": %q`, i.sealed(i.old, kind)))
	}
	i.kinds = declared(t, texts)
	i.begin()
	i.look(i.runner(nil))
	s, told := i.stands(), map[string]string{}
	for _, c := range s.Credentials {
		told[c.Kind] = c.Name
	}
	for kind, c := range cases {
		id := "v1:test:" + kind
		if c.name == "" {
			c.name = id + ":1"
		}
		if told[id] != c.name {
			t.Errorf("%s goes by %q, want %q", kind, withoutSealed(told[id]), c.name)
		}
	}
	if len(s.Credentials) != len(cases) || !slices.Equal(s.Counted, []Counted{{"v1:test:form", 1}}) {
		t.Errorf("it names %d records and counts %+v, want %d, and the form alone counted", len(s.Credentials), s.Counted, len(cases))
	}
}

// NO NAME SHOWS A SEALED VALUE, wherever somebody has put one: into the field
// that names the record, or into its id. A name that is only long is told.
func TestNoNameShowsASealedValue(t *testing.T) {
	i := newInstance(t)
	i.kinds = kinds(t)
	digest := strings.Repeat("0123456789abcdef", 4)
	inAnID, inALabel := i.sealed(i.old, "in an id"), i.sealed(i.old, "in a label")
	for id, label := range map[string]string{
		"1": "token " + inALabel, digest: digest, "2:" + inAnID: "", "3": "   ",
		"4": strings.Repeat("a long name ", 40), "5": "two\nlines",
	} {
		payload, err := json.Marshal(map[string]string{"label": label, "token": i.sealed(i.old, "a token")})
		if err != nil {
			t.Fatal(err)
		}
		i.store(version{concept: "v1:test:connection", id: "v1:test:connection:" + id, at: i.day(1, 0), payload: string(payload)})
	}
	i.begin()
	i.look(i.runner(nil))
	s := i.stands()
	var names []string
	for _, c := range s.Credentials {
		names = append(names, c.Name)
	}
	want := []string{digest, strings.Repeat("a long name ", 40)[:300], "two\nlines", "v1:test:connection:1", "v1:test:connection:2:…", "v1:test:connection:3"}
	slices.Sort(want)
	if slices.Sort(names); !slices.Equal(names, want) {
		t.Error("the names are not those it can tell, or one shows what looks like a sealed value")
	}
	sent, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if i.holds(string(sent)) > 0 || strings.Contains(string(sent), secretWords) {
		t.Error("the answer shows a sealed value")
	}
}

// A LONG ID IS CUT, and it ends in no part of a sealed value: nobody would know a
// part of one for what it is.
func TestALongIDShowsNoPartOfASealedValue(t *testing.T) {
	i := newInstance(t)
	i.kinds = kinds(t)
	keys, err := secret.NewReplacement()
	if err != nil {
		t.Fatal(err)
	}
	value := i.sealed(i.old, "in an id")
	again, _ := keys.Text(value)
	id := "v1:test:robot:" + strings.Repeat("a long name ", 22)
	i.store(version{concept: "v1:test:robot", id: id + value, at: i.day(1, 0), payload: record(i.sealed(i.old, "a token"), 1)})
	i.begin()
	i.look(i.runner(nil))
	told := i.stands().Credentials
	if len(told) != 1 || told[0].Name != id+"…" {
		t.Error("the owner is not told the id up to the sealed value in it")
	}
	for what, text := range map[string]string{"what is kept": strings.Join(i.named(), "\n"), "what the owner is told": fmt.Sprint(told)} {
		if strings.Contains(text, value[:12]) || strings.Contains(text, again[:12]) {
			t.Errorf("%s shows a part of a sealed value", what)
		}
	}
}

// THE ANSWER AS IT IS SENT: these are the names that a page and an app go by. Its
// times are in UTC, wherever the server is.
func TestTheStatusAsItIsSent(t *testing.T) {
	i := newInstance(t)
	i.exec(`DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET timezone TO %L', current_database(), 'Asia/Tokyo'); END $$`)
	i.db.SetMaxIdleConns(0) // the connections from now on have it
	i.kinds = kinds(t)
	old, new := i.marks()
	i.store(version{concept: "v1:test:connection", id: "v1:test:connection:1", at: i.day(1, 0), payload: fmt.Sprintf(`{"label": "Mail", "token": %q}`, i.sealed(i.old, "one"))})
	i.exec(`CREATE TABLE app_ledger (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_ledger VALUES (1, ?), (2, ?)`, i.sealed(i.old, "an entry"), i.sealed(i.old, "another"))
	i.exec(`CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.id = 2 THEN RAISE EXCEPTION 'never'; END IF; RETURN NEW; END $$`)
	i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON app_ledger FOR EACH ROW EXECUTE FUNCTION refuses()`)
	var zone string
	if i.ask(`SELECT current_setting('timezone')`, nil, &zone); zone != "Asia/Tokyo" {
		t.Fatalf("the time zone is %q, and the test needs another than UTC", zone)
	}
	var then time.Time
	sent := func(when, want string) {
		t.Helper()
		got, err := json.Marshal(i.stands())
		if err != nil {
			t.Fatal(err)
		}
		for text, name := range map[string]string{old: "OLD", new: "NEW", then.UTC().Format(time.RFC3339Nano): "THEN"} {
			got = []byte(strings.ReplaceAll(string(got), text, name))
		}
		if string(got) != want {
			t.Errorf("%s the answer is\n%s\nwant\n%s", when, got, want)
		}
	}
	i.hold(i.new, "")
	sent("with one key and no node", `{"state":"one_key","next":"This instance holds one key. To replace it, add a new one with the deployment's command first.","page":"","pass":0,"sealedAgain":0,"nodes":[]}`)
	i.hold(i.new, i.old)
	i.nodes("one")
	i.start()
	i.ask(`SELECT started_at FROM master_key_replacement`, nil, &then)
	i.heartbeat(says("visitor", old, ""))
	i.heartbeat(node{id: "visitor", kind: "bff", health: "stopped"})
	i.look(i.runner(nil))
	sent("while a table and a node that is gone hold it", `{"state":"held","next":"Something still needs the old key.","page":"","from":"OLD","to":"NEW","startedAt":"THEN","pass":1,"sealedAgain":2,`+
		`"heldBy":["app_ledger","visitor"],"gone":["visitor"],`+
		`"nodes":[{"id":"one","type":"bff","seals":"NEW","opens":"OLD","says":true}],`+
		`"credentials":[{"kind":"v1:test:connection","name":"Mail"}],"counted":[{"kind":"app_ledger","records":1}]}`)
	i.exec(`DELETE FROM master_key_replacement`)
	i.start()
	i.exec(`UPDATE master_key_replacement SET started_at = started_at - interval '1 hour', got_on_at = started_at - interval '1 hour'`)
	i.ask(`SELECT got_on_at FROM master_key_replacement`, nil, &then)
	sent("while it makes no progress", `{"state":"running","next":"`+whenQuiet+`","page":"","from":"OLD","to":"NEW","startedAt":"THEN","quietSince":"THEN","pass":0,"sealedAgain":0,`+
		`"nodes":[{"id":"one","type":"bff","seals":"NEW","opens":"OLD","says":true}]}`)
}

// WHERE THE OWNER'S PAGE IS, for whoever reads this somewhere else. A node that does
// not know where the instance's people sign in says nothing of it.
func TestTheStatusSaysWhereItsPageIs(t *testing.T) {
	i := newInstance(t)
	for origin, page := range map[string]string{"https://identity.example.com": "https://identity.example.com/master-key", "": ""} {
		s := i.service()
		s.SignInOrigin = func(context.Context) string { return origin }
		if is, err := s.Status(i.ctx); err != nil || is.Page != page {
			t.Errorf("on a node that knows the origin %q the page is at %q, %v; want %q", origin, is.Page, err, page)
		}
	}
}

// A REPLACEMENT THAT DOES NOT GET ON SAYS SO. Whatever keeps the nodes from the
// work, the owner reads since when, and that the log says why. It does: each turn
// answers what has stopped it, and that is what a node writes into its log. After a
// turn without trouble nothing is said of it any more.
func TestAReplacementThatDoesNotGetOnSaysSo(t *testing.T) {
	other, i := newInstance(t), newInstance(t)
	defer func() { i.t = t }()
	other.begin()
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.nodes("one")
	limited := i.role()
	i.exec(`GRANT SELECT, UPDATE ON master_key_replacement TO ` + limited)
	i.exec(`REVOKE USAGE ON SCHEMA timescaledb_information FROM PUBLIC`)
	i.exec(`CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no pass ends here'; END $$`)
	sessions := func(open func(context.Context) (*sql.Conn, func(), error)) func(*Runner) func() {
		return func(r *Runner) func() {
			were := r.s.OpenSession
			r.s.OpenSession = open
			return func() { r.s.OpenSession = were }
		}
	}
	for what, c := range map[string]struct {
		trouble func(*Runner) (over func())
		says    string
	}{
		"no session can be opened": {sessions(func(context.Context) (*sql.Conn, func(), error) {
			return nil, nil, errors.New("nobody answers at the address")
		}), "nobody answers at the address"},
		"the sessions lead to another place": {sessions(i.openSession(other.dsn)), "lead to two different places"},
		"the tables cannot be listed":        {sessions(i.as(limited)), "SQLSTATE 42501"},
		"no pass can end": {func(*Runner) func() {
			i.exec(`CREATE TRIGGER refuses BEFORE UPDATE ON master_key_replacement FOR EACH ROW WHEN (OLD.position_table IS NOT NULL AND NEW.position_table IS NULL) EXECUTE FUNCTION refuses()`)
			return func() { i.exec(`DROP TRIGGER refuses ON master_key_replacement`) }
		}, "SQLSTATE P0001"},
		"somebody has the replacement's own row in their hands": {func(*Runner) func() {
			return i.hands(`SELECT FROM master_key_replacement FOR UPDATE`)
		}, "SQLSTATE 55P03"},
	} {
		t.Run(what, func(t *testing.T) {
			i.t = t
			i.exec(`DELETE FROM master_key_replacement`)
			i.start()
			r := i.runner(nil)
			i.look(r)
			for range 3 {
				i.later(6 * time.Minute)
				over := c.trouble(r)
				err := r.look(i.ctx)
				over()
				if err == nil || !strings.Contains(err.Error(), c.says) {
					t.Errorf("the work says %v, want what keeps it from getting on (%s)", err, c.says)
				}
			}
			var gotOn time.Time
			i.ask(`SELECT got_on_at FROM master_key_replacement`, nil, &gotOn)
			if s := i.stands(); s.State != "running" || s.Next != whenQuiet || s.QuietSince == nil || !s.QuietSince.Equal(gotOn) || time.Since(gotOn) < 11*time.Minute {
				t.Errorf("after 18 minutes it says %q, %q, quiet since %v; want when it last got on", s.State, s.Next, s.QuietSince)
			}
			i.wake()
			i.look(r)
			if s := i.stands(); s.QuietSince != nil || s.Next == whenQuiet {
				t.Errorf("after a pass without trouble it says %q, %q, quiet since %v; want nothing of that", s.State, s.Next, s.QuietSince)
			}
		})
	}
}

// WITHOUT A USABLE KEY there is nothing to say about replacing one, and the
// answer names the setting, never what stands in it. A second one that cannot be
// used is no second key, and must not read as one key alone either.
func TestWhereItStandsNeedsUsableKeys(t *testing.T) {
	i := newInstance(t)
	const unusable = "no-key-at-all"
	for _, c := range []struct{ first, second, named string }{
		{"", i.old, secret.EnvMasterKey + " "}, {unusable, i.old, secret.EnvMasterKey + " "}, {i.new, unusable, secret.EnvSecondMasterKey + " "},
	} {
		i.hold(c.first, c.second)
		if s, err := i.service().Status(i.ctx); err == nil || !strings.Contains(err.Error(), c.named) || strings.Contains(err.Error(), unusable) {
			t.Errorf("without a usable %sit says %+v, %v; want an error that names the setting alone", c.named, s, err)
		}
	}
}

// AN OLD CHUNK IN SOMEBODY'S HANDS, who compresses it, keeps nobody from asking
// where it stands, or from starting: what the nodes have said is in the chunk of
// today, and no other one is waited for.
func TestAnOldChunkInSomebodysHandsIsNotWaitedFor(t *testing.T) {
	i := newInstance(t)
	i.store(version{id: "1", at: i.day(5, 0)})
	i.nodes("one")
	release := i.hands(`LOCK TABLE ` + i.chunk("MemoryNodes", i.day(5, 0)) + ` IN ACCESS EXCLUSIVE MODE`)
	defer release()
	ctx, cancel := context.WithTimeout(i.ctx, 5*time.Second)
	defer cancel()
	if s, err := i.service().Status(ctx); err != nil || s.State != "ready" {
		t.Errorf("where it stands: %+v, %v; want that it can begin", s, err)
	}
	if err := i.service().Start(ctx, "somebody"); err != nil {
		t.Errorf("the start says %v", err)
	}
}

// WHERE IT STANDS CAN BE ASKED WITHOUT A NODE'S POOL, as the program's own
// command does: then it is asked on a session of its own, where the nodes' pools
// lead, and not where the maintenance sessions do. A pooler can stand in front of
// that address, which gives the connection to the next one as this one leaves it.
// So nothing is set for it.
func TestWhereItStandsWithoutAPool(t *testing.T) {
	i := newInstance(t)
	i.nodes("one")
	s := i.service()
	s.DB = (&instance{}).pool
	if got, err := s.Status(i.ctx); err != nil || got.State != "ready" {
		t.Errorf("without a pool it says %+v, %v; want ready", got, err)
	}
	conn, done, err := i.openSession(i.dsn)(i.ctx)
	if err != nil {
		t.Fatal(said(err))
	}
	defer done()
	settings := func() (are string) {
		if err := conn.QueryRowContext(i.ctx, `SELECT string_agg(name || ' = ' || setting, ', ' ORDER BY name) FROM pg_settings WHERE source = 'session'`).Scan(&are); err != nil {
			t.Fatal(said(err))
		}
		return are
	}
	were := settings()
	s.OpenMain = func(context.Context) (*sql.Conn, func(), error) { return conn, func() {}, nil }
	s.OpenSession = func(context.Context) (*sql.Conn, func(), error) { return nil, nil, errors.New("nobody is there") }
	if got, err := s.Status(i.ctx); err != nil || got.State != "ready" {
		t.Errorf("at an address of its own it says %+v, %v; want ready", got, err)
	}
	if are := settings(); are != were {
		t.Errorf("the connection had the settings %s, and has now %s", were, are)
	}
}
