package masterkey

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/secret"
)

// node is a node's own record, as its heartbeat writes it. by is who wrote it when
// that was somebody else.
type node struct {
	id, kind, health, by string
	// seen and said are how long ago it was heard of, and said its keys. A heartbeat that
	// says them does both at one time.
	seen, said time.Duration
	// keys is the marks of the keys it holds; nil: its release says none.
	keys *[2]string
}

// itself is the name under which a node's heartbeat writes.
const itself = "system:node-self-status-writer"

// heard is what was said of a node, and when, by the server's clock.
type heard struct {
	node
	at time.Time
}

// heartbeat has a node say now what it is.
func (i *instance) heartbeat(n node) {
	i.t.Helper()
	var now time.Time
	i.ask(`SELECT clock_timestamp()`, nil, &now)
	i.hear(heard{n, now})
}

func (i *instance) hear(h heard) {
	i.t.Helper()
	i.said = append(i.said, h)
	payload := fmt.Sprintf(`{"nodeType": %q, "health": %q, "lastSeen": %q`, h.kind, h.health, h.at.Add(-h.seen).UTC().Format(time.RFC3339))
	if h.keys != nil {
		payload += fmt.Sprintf(`, "keys": {"seals": %q, "opens": %q, "at": %q}`, h.keys[0], h.keys[1], h.at.Add(-h.node.said).UTC().Format(time.RFC3339))
	}
	by := h.by
	if by == "" {
		by = itself
	}
	i.store(version{concept: "v1:cluster:node", id: "v1:cluster:node:" + h.id, by: by, at: h.at.Add(-h.seen), payload: payload + `}`})
}

// nodes has nodes say that they hold the two keys, the new one first.
func (i *instance) nodes(ids ...string) {
	i.t.Helper()
	old, new := i.marks()
	for _, id := range ids {
		i.heartbeat(node{id: id, kind: "bff", health: "healthy", keys: &[2]string{new, old}})
	}
}

// marks is how the old key and the new one are named.
func (i *instance) marks() (old, new string) {
	i.t.Helper()
	keys, err := secret.NewReplacement()
	if err != nil {
		i.t.Fatal(err)
	}
	return keys.From(), keys.To()
}

// THE START NAMES THE NODES THAT ARE NOT READY, and nothing starts. Whoever has
// left the instance is not asked for its keys, and a node that holds no key at
// all is no obstacle: it can open and seal nothing.
func TestStartNamesTheNodesThatAreNotReady(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	both := &[2]string{new, old}
	for _, n := range []node{
		{id: "ready", kind: "identity", health: "healthy", keys: both},
		{id: "old-alone", kind: "bff", health: "healthy", keys: &[2]string{old, ""}},
		{id: "new-alone", kind: "bff", health: "healthy", keys: &[2]string{new, ""}},
		{id: "other-way-round", kind: "bff", health: "starting", keys: &[2]string{old, new}},
		{id: "says-nothing", kind: "example", health: "healthy"},
		{id: "stopped-saying", kind: "example", health: "healthy", said: time.Minute, keys: both},
		{id: "behind-the-time", kind: "example", health: "healthy", seen: 3*time.Minute + 10*time.Second, said: 3*time.Minute + 10*time.Second, keys: both},
		{id: "ahead-of-time", kind: "example", health: "healthy", seen: -3*time.Minute - 10*time.Second, said: -3*time.Minute - 10*time.Second, keys: both},
		{id: "long-heard-of", kind: "example", health: "healthy", seen: 29 * time.Minute, said: 29 * time.Minute, keys: both},
		// None of these is in the way.
		{id: "a-little-behind", kind: "bff", health: "healthy", seen: 2*time.Minute + 50*time.Second, said: 2*time.Minute + 50*time.Second, keys: both},
		{id: "a-little-ahead", kind: "bff", health: "healthy", seen: -2*time.Minute - 50*time.Second, said: -2*time.Minute - 50*time.Second, keys: both},
		{id: "stopped", kind: "bff", health: "stopped", keys: &[2]string{old, ""}},
		{id: "not-heard-of", kind: "bff", health: "healthy", seen: 31 * time.Minute, said: 31 * time.Minute, keys: &[2]string{old, ""}},
		{id: "holds-no-key", kind: "bff", health: "healthy", keys: &[2]string{"", ""}},
	} {
		// What it said before does not count, whatever it was. Only when its clock is ahead
		// does that count until the server's has come to what it says now.
		if n.seen >= 0 {
			i.heartbeat(node{id: n.id, kind: n.kind, health: "starting", seen: n.seen + time.Minute, said: n.seen + time.Minute, keys: &[2]string{old, ""}})
		}
		i.heartbeat(n)
	}
	i.store(version{concept: "v1:cluster:node", id: "v1:cluster:node:deleted", at: time.Now(), payload: `{"id": "v1:cluster:node:deleted", "deleted": true}`})

	err := i.service().Start(i.ctx, "v1:identity:user:somebody")
	var notReady NotReady
	if !errors.As(err, &notReady) {
		t.Fatalf("the start says %v, want the nodes that are not ready", err)
	}
	got := map[string]NodeKeys{}
	for _, n := range notReady.Nodes {
		got[n.ID] = n
	}
	want := map[string]NodeKeys{
		"old-alone":       {ID: "old-alone", Type: "bff", Seals: old, Says: true},
		"new-alone":       {ID: "new-alone", Type: "bff", Seals: new, Says: true},
		"other-way-round": {ID: "other-way-round", Type: "bff", Seals: old, Opens: new, Says: true},
		"says-nothing":    {ID: "says-nothing", Type: "example"},
		"stopped-saying":  {ID: "stopped-saying", Type: "example"},
		"behind-the-time": {ID: "behind-the-time", Type: "example", Seals: new, Opens: old},
		"ahead-of-time":   {ID: "ahead-of-time", Type: "example", Seals: new, Opens: old},
		"long-heard-of":   {ID: "long-heard-of", Type: "example", Seals: new, Opens: old},
	}
	if !maps.Equal(got, want) {
		t.Errorf("not ready are\n%+v\nwant\n%+v", got, want)
	}
	for id := range want {
		if !strings.Contains(err.Error(), id) {
			t.Errorf("the error does not name %s: %v", id, err)
		}
	}
	var rows int
	if i.ask(`SELECT count(*) FROM master_key_replacement`, nil, &rows); rows != 0 {
		t.Errorf("%d replacements were opened", rows)
	}
}

// With no node that says it holds both keys there is nobody to do the work, and
// a list that is empty for any other reason must not read as "everybody is
// ready".
func TestStartNeedsANodeThatIsReady(t *testing.T) {
	i := newInstance(t)
	err := i.service().Start(i.ctx, "somebody")
	var notReady NotReady
	if !errors.As(err, &notReady) || len(notReady.Nodes) != 0 || err.Error() == "" {
		t.Errorf("with no node there is the start says %v, want that none is ready", err)
	}
}

// ONE REPLACEMENT AT A TIME: a second start is refused while one is under way,
// also when both begin at the same moment. A process with one key starts none.
func TestOneReplacementAtATime(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	i.heartbeat(node{id: "ready", kind: "identity", health: "healthy", keys: &[2]string{new, old}})
	s := i.service()

	i.hold(i.new, "")
	if err := s.Start(i.ctx, "somebody"); !errors.Is(err, secret.ErrNoSecondKey) {
		t.Errorf("a process with one key starts with %v, want that it has no second one", err)
	}
	i.hold(i.new, i.old)

	results := make([]error, 8)
	var starts sync.WaitGroup
	for n := range results {
		starts.Go(func() { results[n] = s.Start(i.ctx, fmt.Sprint("v1:identity:user:", n)) })
	}
	starts.Wait()
	started := 0
	for _, err := range results {
		if err == nil {
			started++
		} else if !errors.Is(err, ErrRunning) {
			t.Errorf("a start beside another says %v, want ErrRunning", err)
		}
	}
	var rows int
	i.ask(`SELECT count(*) FROM master_key_replacement`, nil, &rows)
	if started != 1 || rows != 1 {
		t.Errorf("%d of the starts at one moment worked, and %d replacements are open: want one", started, rows)
	}
	if err := s.Start(i.ctx, "somebody"); !errors.Is(err, ErrRunning) {
		t.Errorf("a start later says %v, want ErrRunning", err)
	}
	var from, to, by string
	var began time.Time
	i.ask(`SELECT from_mark, to_mark, started_by, started_at FROM master_key_replacement`, nil, &from, &to, &by, &began)
	if from != old || to != new || !strings.HasPrefix(by, "v1:identity:user:") || time.Since(began).Abs() > time.Minute {
		t.Errorf("the replacement is from %s to %s, by %s, at %v", from, to, by, began)
	}

	i.store(version{id: "1", at: i.day(1, 0), payload: record(i.sealed(i.old, "one"), 1)})
	i.look(i.runner(nil))
	if want := []string{"v1:test:kept 1"}; !slices.Equal(i.named(), want) {
		t.Errorf("the names kept are %q, want %q", i.named(), want)
	}
	i.exec(`UPDATE master_key_replacement SET finished_at = now()`)
	if len(i.named()) != 1 {
		t.Error("the names are gone with the end of their replacement")
	}
	if err := s.Start(i.ctx, "somebody"); err != nil {
		t.Errorf("a start after the end says %v", err)
	}
}

// TWO STARTS AT THE SAME MOMENT. The second looks before anything can be seen of
// the first, and has to wait for it when it stores its own. It says that a
// replacement is under way, and not that something went wrong.
func TestTwoStartsAtTheSameMoment(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	i.heartbeat(node{id: "ready", kind: "identity", health: "healthy", keys: &[2]string{new, old}})
	first, err := i.db.BeginTx(i.ctx, nil)
	if err != nil {
		t.Fatal(said(err))
	}
	defer func() { _ = first.Rollback() }()
	if _, err := first.ExecContext(i.ctx, `INSERT INTO master_key_replacement (from_mark, to_mark, started_by, started_at) VALUES (?, ?, 'somebody', now())`, old, new); err != nil {
		t.Fatal(said(err))
	}
	s, second := i.service(), make(chan error, 1)
	go func() { second <- s.Start(i.ctx, "somebody else") }()
	waitFor(t, "the second start does not wait for the first", 10*time.Second, func() bool { return i.waiting() > 0 })
	if err := first.Commit(); err != nil {
		t.Fatal(said(err))
	}
	if err := arrives(t, "the second start", second); !errors.Is(err, ErrRunning) {
		t.Errorf("the second start says %v, want ErrRunning", err)
	}
}

// THE WAY BACK. Half of the values are sealed again when the owner changes his
// mind: the keys are turned round on every node, the one that was to go first
// again, and he starts anew. The open replacement is given up, and the new one
// brings back what it has done. While one node still has the keys the other way,
// it could go on with the open one, and nothing starts.
func TestTheWayBack(t *testing.T) {
	i := newInstance(t)
	i.exec(`CREATE TABLE app_letters (id int PRIMARY KEY, envelope text)`)
	i.exec(`INSERT INTO app_letters VALUES (1, ?)`, i.sealed(i.old, "a letter"))
	for day := range 4 {
		i.store(version{id: fmt.Sprint(day), at: i.day(4-day, 0), payload: record(i.sealed(i.old, fmt.Sprint(day)), day)})
	}
	old, new := i.marks()
	there := &[2]string{new, old}
	i.heartbeat(node{id: "one", kind: "identity", health: "healthy", keys: there})
	i.heartbeat(node{id: "late", kind: "bff", health: "healthy", keys: there})
	if err := i.service().Start(i.ctx, "somebody"); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(i.ctx)
	defer stop()
	first := i.runner(func(step, _, _ string) {
		if step == "through" && i.state().Sealed == 2 {
			stop()
		}
	})
	if err := first.look(ctx); err != nil {
		t.Fatal(err)
	}
	if s := i.state(); s.Sealed != 2 || s.Place == "" {
		t.Fatalf("the first replacement says %+v, want it stopped in the middle, with two values sealed again", s)
	}
	replacements := func() (all []string) {
		t.Helper()
		if err := i.db.NewRaw(`SELECT from_mark || ' to ' || to_mark || CASE WHEN given_up THEN ', given up' WHEN finished_at IS NOT NULL THEN ', done' ELSE ', open' END
			FROM master_key_replacement ORDER BY id`).Scan(i.ctx, &all); err != nil {
			t.Fatal(said(err))
		}
		return all
	}

	// A third key is no way back, beside whichever of the two: what the first
	// replacement has not come to yet, or what it has done, opens with neither of the
	// keys that the nodes would hold then.
	for _, held := range [][2]string{{i.other, i.new}, {i.old, i.other}} {
		i.hold(held[0], held[1])
		i.nodes("one", "late")
		if err := i.service().Start(i.ctx, "somebody"); !errors.Is(err, ErrRunning) {
			t.Errorf("with a third key the start says %v, want ErrRunning", err)
		}
	}
	i.heartbeat(node{id: "late", kind: "bff", health: "healthy", keys: there})

	// From here on the key that was new is the one that goes.
	i.old, i.new = i.new, i.old
	i.hold(i.new, i.old)
	back := &[2]string{old, new}
	i.heartbeat(node{id: "one", kind: "identity", health: "healthy", keys: back})
	var notReady NotReady
	if err := i.service().Start(i.ctx, "somebody"); !errors.As(err, &notReady) || len(notReady.Nodes) != 1 || notReady.Nodes[0].ID != "late" {
		t.Errorf("with a node that has the keys the other way the start says %v, want that node", err)
	}
	if want := []string{old + " to " + new + ", open"}; !slices.Equal(replacements(), want) {
		t.Errorf("the replacements are %q, want %q", replacements(), want)
	}

	i.heartbeat(node{id: "late", kind: "bff", health: "healthy", keys: back})
	if err := i.service().Start(i.ctx, "somebody"); err != nil {
		t.Fatalf("with the keys turned round on every node the start says %v", err)
	}
	if want := []string{old + " to " + new + ", given up", new + " to " + old + ", open"}; !slices.Equal(replacements(), want) {
		t.Errorf("the replacements are %q, want %q", replacements(), want)
	}
	if err := i.service().Start(i.ctx, "somebody"); !errors.Is(err, ErrRunning) {
		t.Errorf("another start says %v, want ErrRunning", err)
	}
	before := i.state()
	i.look(first) // it woke up, and its keys are those of the one that was given up
	if s := i.state(); s != before {
		t.Errorf("a node with the keys the other way has worked: %+v, and before %+v", s, before)
	}
	i.look(i.runner(nil))
	if s := i.state(); s.Found != 2 || s.Sealed != 2 || s.Place != "" {
		t.Errorf("the way back says %+v, want the two values that were sealed again brought back", s)
	}
	if want := []string{"v1:test:kept 0", "v1:test:kept 1"}; !slices.Equal(i.named(), want) {
		t.Errorf("the names kept are %q, want %q", i.named(), want)
	}
	var values []string
	for _, row := range i.rows(`"MemoryNodes" WHERE concept = 'v1:test:kept'`, "id", "payload->>'value'") {
		values = append(values, row["payload->>'value'"])
	}
	values = append(values, i.rows("app_letters", "id", "envelope")["1"]["envelope"])
	for n, words := range i.opened(i.new, values) {
		if words == "" {
			t.Errorf("value %d of %d does not open with the key that stays alone", n, len(values))
		}
	}
}

// THE TIMES A REPLACEMENT KEEPS: when it was started, when its pass began, and
// when a value was last found, all by the server's clock. A pass that goes on
// after a stop keeps the time it began, because what it read before the stop is
// as old as that. And a value that was found and had to be left counts as found.
func TestTheTimesAReplacementKeeps(t *testing.T) {
	i := newInstance(t)
	i.nodes("ready")
	for n := range 2 {
		i.store(version{id: fmt.Sprint(n), at: i.day(2-n, 0), payload: record(i.sealed(i.old, fmt.Sprint(n)), n)})
	}
	// at lets time go by until so many minutes after the start.
	minute := 0
	at := func(m int) {
		i.later(time.Duration(m-minute) * time.Minute)
		minute = m
	}
	// pass makes a pass that begins at one minute and finds what it finds at
	// another, and stops after the first chunk in which it found anything if it is
	// told to.
	pass := func(begins, finds int, stops bool) {
		t.Helper()
		at(begins)
		ctx, stop := context.WithCancel(i.ctx)
		defer stop()
		if err := i.runner(func(step, _, _ string) {
			if step == "write" {
				at(finds)
			}
			if step == "through" && minute == finds && stops {
				stop()
			}
		}).look(ctx); err != nil {
			t.Fatalf("the work stopped: %v", err)
		}
	}
	keeps := func(when, want string) {
		t.Helper()
		var got string
		i.ask(`SELECT concat_ws(', ', 'started at ' || ? + round(extract(epoch FROM started_at - clock_timestamp()) / 60), 'pass ' || pass || ' at ' || round(extract(epoch FROM pass_started_at - started_at) / 60),
			'found at ' || round(extract(epoch FROM last_found_at - started_at) / 60)) FROM master_key_replacement`, []any{minute}, &got)
		if got != want {
			t.Errorf("%s it says %q, want %q", when, got, want)
		}
	}

	i.start()
	keeps("after the start", "started at 0")
	pass(5, 6, true)
	keeps("after a pass that was stopped", "started at 0, pass 1 at 5, found at 6")
	pass(10, 11, false)
	keeps("after the rest of it", "started at 0, pass 1 at 5, found at 11")
	i.store(version{id: "3", at: i.day(1, 0), payload: record(i.sealed(i.old, "three"), 3)})
	release := i.hands(`SELECT FROM "MemoryNodes" WHERE id = '3' FOR UPDATE`)
	pass(20, 21, false)
	keeps("after a pass that had to leave a value", "started at 0, pass 2 at 20, found at 21")
	release()
	pass(30, 31, false)
	keeps("after the pass that came for it", "started at 0, pass 3 at 30, found at 31")
	pass(40, 41, false)
	keeps("after a pass that found nothing", "started at 0, pass 4 at 40, found at 31")
}

// The service needs the instance's tables and a session of its own for a pass.
func TestTheServiceSaysWhatItNeeds(t *testing.T) {
	for what, o := range map[string]Options{"no pool": {OpenSession: (&instance{}).openSession("")}, "no session": {DB: (&instance{}).pool}} {
		if s, err := New(o); err == nil || s != nil {
			t.Errorf("%s: a service was made", what)
		}
	}
}
