package masterkey

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// Who else writes a node's record: its registration, when it starts; the one of the
// others that writes off whom it does not see; and one that has heard of its stop.
const (
	registration = "system:automation:registerNode"
	leader       = "system:topology-reconciler"
	peer         = "system:node-status-writer"
)

// WHEN SOMEBODY ELSE SAYS THAT A NODE HAS STOPPED. A node that tells the others no
// address is seen by none of them. So one of them writes it off some forty seconds
// after each of its reports, and with the next one it is back. All the while it runs,
// and seals. So such a word does not count before two minutes after the node's own
// last report. Until then the node is asked for its keys, by a start and by whoever
// looks where it stands, and one that has crashed is in the way for no longer.
//
// WHAT A NODE SAYS ITSELF COUNTS AT ONCE, and until it says something else itself,
// whatever another one says after it. Nobody waits for a node that was stopped as planned.
// But one that starts writes down everybody whom its parent still remembers, and takes a
// node for healthy that has stopped a moment before.
//
// WHICH KEYS IT HOLDS ONLY ITS LAST REPORT SAYS. When a node starts, whoever hears of it
// writes its record at the same moment, without its keys. Its registration comes after
// both and keeps what it finds. And a node that has stopped has said nothing of the keys
// of the one that comes back under its name. Nor has the one before it, when a node is put
// back to a release that does not say its keys: its record goes on naming those.
func TestWhoSaysThatANodeHasStopped(t *testing.T) {
	i := newInstance(t)
	defer func() { i.t = t }()
	old, new := i.marks()
	oldAlone, both := &[2]string{old, ""}, &[2]string{new, old}
	it := func(health string, ago time.Duration, keys *[2]string) node {
		return node{id: "sign-in", kind: "identity", health: health, seen: ago, said: ago, keys: keys}
	}
	registered, lost := it("healthy", 50*time.Second, nil), it("offline", 60*time.Second, oldAlone)
	registered.by, lost.by, lost.said = registration, peer, 130*time.Second
	// keyless is what somebody else wrote a second after its first report.
	keyless := it("healthy", 49*time.Second, nil)
	keyless.by = peer
	// putBack is a report that does not say its keys, and leaves in the record what was
	// said so long ago.
	putBack := func(ago, said time.Duration) node {
		n := it("healthy", ago, both)
		n.said = said
		return n
	}
	registeredBack := putBack(39*time.Second, 100*time.Second)
	registeredBack.by = registration
	// written is what somebody else writes of it then, or its registration does.
	written := func(by, health string, keys *[2]string) node {
		n := it(health, 5*time.Second, keys)
		n.by = by
		return n
	}
	for what, c := range map[string]struct {
		said  []node // before, oldest first
		other string // who says then that it has stopped; "" is nobody any more
		there bool   // whether it is in service
		state string
	}{
		"another one, between two reports":                         {[]node{it("healthy", 50*time.Second, oldAlone)}, leader, true, "not_ready"},
		"another one still":                                        {[]node{it("healthy", 50*time.Second, oldAlone)}, peer, true, "not_ready"},
		"another one, and a report was lost":                       {[]node{it("healthy", 90*time.Second, oldAlone)}, leader, true, "not_ready"},
		"another one, and it is gone":                              {[]node{it("healthy", 130*time.Second, oldAlone)}, leader, false, "ready"},
		"another one, and it is gone, and a third one had lost it": {[]node{it("healthy", 130*time.Second, oldAlone), lost}, leader, false, "ready"},
		"another one, and it held both keys":                       {[]node{it("healthy", 50*time.Second, both)}, leader, true, "ready"},
		"another one, and its release does not say its keys":       {[]node{it("healthy", 50*time.Second, nil)}, leader, true, "not_ready"},
		"another one, and it has not said more than its name":      {[]node{registered}, leader, true, "not_ready"},
		"another one, and it had stopped and is back":              {[]node{it("stopped", 40*time.Second, oldAlone), it("healthy", 20*time.Second, oldAlone)}, peer, true, "not_ready"},
		"another one, and it has said nothing for an hour":         {nil, leader, false, "ready"},
		"itself":                           {[]node{it("healthy", 50*time.Second, oldAlone), it("stopped", 6*time.Second, oldAlone)}, "", false, "ready"},
		"itself, and another one after it": {[]node{it("healthy", 50*time.Second, oldAlone), it("stopped", 6*time.Second, oldAlone)}, peer, false, "ready"},
		"itself, and its release does not say its keys": {[]node{it("healthy", 50*time.Second, nil), it("stopped", 6*time.Second, nil)}, peer, false, "ready"},

		"itself, and another one takes it for healthy":  {[]node{it("healthy", 50*time.Second, oldAlone), it("stopped", 6*time.Second, oldAlone), written(peer, "healthy", oldAlone)}, "", false, "ready"},
		"itself, and another one takes it for degraded": {[]node{it("healthy", 50*time.Second, oldAlone), it("stopped", 6*time.Second, oldAlone), written(peer, "degraded", oldAlone)}, "", false, "ready"},
		"itself, and another one takes it for offline":  {[]node{it("healthy", 50*time.Second, oldAlone), it("stopped", 6*time.Second, oldAlone), written(peer, "offline", oldAlone)}, "", false, "ready"},
		"itself, and it is back, and healthy":           {[]node{it("stopped", 40*time.Second, oldAlone), it("healthy", 20*time.Second, oldAlone), written(peer, "healthy", oldAlone)}, "", true, "not_ready"},
		"itself, and it is back, and degraded":          {[]node{it("stopped", 40*time.Second, oldAlone), it("healthy", 20*time.Second, oldAlone), written(peer, "degraded", oldAlone)}, "", true, "not_ready"},
		"itself, and it is back, and offline":           {[]node{it("stopped", 40*time.Second, oldAlone), it("healthy", 20*time.Second, oldAlone), written(peer, "offline", oldAlone)}, "", true, "not_ready"},

		"itself, and it has registered again and not reported": {[]node{it("healthy", 50*time.Second, both), it("stopped", 10*time.Second, both), written(registration, "healthy", both)}, "", true, "not_ready"},

		"nobody, and only another one has written of it":             {[]node{written(peer, "healthy", nil)}, "", true, "not_ready"},
		"nobody, and another one has not written its keys":           {[]node{it("healthy", 50*time.Second, both), written(peer, "healthy", nil)}, "", true, "ready"},
		"nobody, and its registration after that one has not either": {[]node{it("healthy", 50*time.Second, both), keyless, written(registration, "healthy", nil)}, "", true, "ready"},
		"nobody, and another one says the keys that it had":          {[]node{it("healthy", 50*time.Second, both), it("healthy", 20*time.Second, oldAlone), written(peer, "healthy", both)}, "", true, "not_ready"},
		"nobody, and its last report does not say its keys":          {[]node{it("healthy", 50*time.Second, both), it("healthy", 20*time.Second, nil)}, "", true, "not_ready"},
		"nobody, and it is put back after a crash":                   {[]node{it("healthy", 100*time.Second, both), putBack(40*time.Second, 100*time.Second), registeredBack}, "", true, "not_ready"},
		"itself, and it is put back at once":                         {[]node{it("healthy", 50*time.Second, both), it("stopped", 21*time.Second, both), putBack(20*time.Second, 21*time.Second)}, "", true, "not_ready"},
		"nobody, and it was put back and has the new release again":  {[]node{it("healthy", 160*time.Second, both), putBack(100*time.Second, 160*time.Second), it("healthy", 40*time.Second, both)}, "", true, "ready"},
		"another one, and neither has that one written its keys":     {[]node{it("healthy", 50*time.Second, both), written(leader, "stopped", nil)}, "", true, "ready"},
	} {
		t.Run(what, func(t *testing.T) {
			i.t = t
			i.exec(`DELETE FROM "MemoryNodes"`)
			i.exec(`DELETE FROM master_key_replacement`)
			i.nodes("one")
			last := it("", 50*time.Second, oldAlone)
			for _, last = range c.said {
				i.heartbeat(last)
			}
			if c.other != "" {
				// The record keeps what the node said of its keys, and when.
				last.by, last.health, last.seen = c.other, "stopped", 5*time.Second
				i.heartbeat(last)
			}
			s := i.stands()
			if there := slices.ContainsFunc(s.Nodes, func(n NodeKeys) bool { return n.ID == "sign-in" }); there != c.there {
				t.Errorf("it is in service: %v, want %v", there, c.there)
			}
			var heldBy []string
			if c.state != "ready" {
				heldBy = []string{"sign-in"}
			}
			if s.State != c.state || !slices.Equal(s.HeldBy, heldBy) {
				t.Errorf("it stands at %q, held by %q; want %q, held by %q", s.State, s.HeldBy, c.state, heldBy)
			}
			var notReady NotReady
			switch err := i.service().Start(i.ctx, "somebody"); {
			case c.state == "ready" && err != nil:
				t.Errorf("a start says %v, want that it goes ahead", err)
			case c.state != "ready" && (!errors.As(err, &notReady) || len(notReady.Nodes) != 1 || notReady.Nodes[0].ID != "sign-in"):
				t.Errorf("a start says %v, want that this node is not ready", err)
			}
		})
	}
}

// NO PASS ENDS THE WORK BEHIND THE BACK OF SUCH A NODE. A small instance is gone
// through in a moment, and when some of its reports were lost, it was written off in
// all of the two minutes before as well. It holds the old key alone, and what it seals
// would be left. When it is gone for good, the next pass ends the work.
func TestNoPassEndsTheWorkWhileANodeIsWrittenOffAndRuns(t *testing.T) {
	for what, c := range map[string]struct{ reported, writtenOff time.Duration }{
		"between two reports":         {50 * time.Second, 5 * time.Second},
		"after two reports were lost": {170 * time.Second, 125 * time.Second},
	} {
		t.Run(what, func(t *testing.T) {
			i := newInstance(t)
			old, _ := i.marks()
			i.nodes("one")
			i.start()
			r := i.runner(nil)
			i.look(r)
			i.later(5 * time.Minute)
			signIn := says("sign-in", old, "")
			signIn.seen, signIn.said = c.reported, c.reported
			i.heartbeat(signIn)
			signIn.by, signIn.health, signIn.seen = leader, "stopped", c.writtenOff
			i.heartbeat(signIn)
			i.look(r)
			i.is("after a pass while it is written off", "held", "sign-in")
			i.later(5 * time.Minute)
			i.look(r)
			i.is("after one that began when it was gone", "done")
		})
	}
}

// A NODE THAT CRASHES WHILE A PASS RUNS held both keys until then, and nothing more
// has to be known of it, however long the pass goes on. It does not say its keys any
// more, and is not named for that.
func TestANodeThatCrashesDuringAPassIsNotInTheWay(t *testing.T) {
	i := newInstance(t)
	old, new := i.marks()
	i.nodes("one", "two")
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
	i.heartbeat(node{id: "two", kind: "bff", health: "stopped", by: leader, keys: &[2]string{new, old}})
	i.later(10 * time.Minute)
	i.look(i.runner(nil))
	i.is("after the pass in which it crashed", "done")
}

// NOR DOES A PASS WAIT FOR WHAT ANOTHER ONE SAYS OF A NODE, neither for one that has
// stopped and is taken for healthy, nor for a new one whose keys are missing in what the
// other one wrote, before its first report or after it. But when the new one says then
// that it holds the old key alone, the pass is not the last. Nor is it when a node is put
// back to a release that does not say its keys: that one can hold the old key alone, and
// its record names both.
func TestNoPassWaitsForWhatAnotherOneSaysOfANode(t *testing.T) {
	for what, c := range map[string]struct {
		said func(both, oldAlone *[2]string) []node
		is   string
	}{
		"it has stopped": {func(both, _ *[2]string) []node {
			return []node{
				{health: "healthy", seen: 5 * time.Minute, said: 5 * time.Minute, keys: both},
				{health: "stopped", seen: 4 * time.Minute, said: 4 * time.Minute, keys: both},
				{health: "healthy", seen: 230 * time.Second, said: 4 * time.Minute, keys: both, by: peer},
			}
		}, "done"},
		"it has come, and the other one wrote after it": {func(both, _ *[2]string) []node {
			return []node{
				{health: "healthy", seen: 50 * time.Second, said: 50 * time.Second, keys: both},
				{health: "healthy", seen: 49 * time.Second, by: peer},
			}
		}, "done"},
		"it has come, and the other one wrote before it": {func(both, _ *[2]string) []node {
			return []node{
				{health: "connecting", seen: 50 * time.Second, by: peer},
				{health: "healthy", seen: 49 * time.Second, said: 49 * time.Second, keys: both},
			}
		}, "done"},
		"it has come with the old key alone": {func(_, oldAlone *[2]string) []node {
			return []node{
				{health: "connecting", seen: 50 * time.Second, by: peer},
				{health: "healthy", seen: 49 * time.Second, said: 49 * time.Second, keys: oldAlone},
			}
		}, "held"},
		"it has come and said nothing itself": {func(_, _ *[2]string) []node {
			return []node{{health: "connecting", seen: 50 * time.Second, by: peer}}
		}, "held"},
		"it has stopped, and is put back": {func(both, _ *[2]string) []node {
			return []node{
				{health: "healthy", seen: 100 * time.Second, said: 100 * time.Second, keys: both},
				{health: "stopped", seen: 60 * time.Second, said: 60 * time.Second, keys: both},
				{health: "healthy", seen: 40 * time.Second, said: 60 * time.Second, keys: both},
				{health: "healthy", seen: 39 * time.Second, said: 60 * time.Second, keys: both, by: registration},
			}
		}, "held"},
		"it has crashed, and is put back": {func(both, _ *[2]string) []node {
			return []node{
				{health: "healthy", seen: 100 * time.Second, said: 100 * time.Second, keys: both},
				{health: "healthy", seen: 40 * time.Second, said: 100 * time.Second, keys: both},
				{health: "healthy", seen: 39 * time.Second, said: 100 * time.Second, keys: both, by: registration},
			}
		}, "held"},
	} {
		t.Run(what, func(t *testing.T) {
			i := newInstance(t)
			old, new := i.marks()
			i.nodes("one")
			i.start()
			r := i.runner(nil)
			i.look(r)
			i.later(5 * time.Minute)
			for _, n := range c.said(&[2]string{new, old}, &[2]string{old, ""}) {
				n.id, n.kind = "two", "bff"
				i.heartbeat(n)
			}
			i.look(r)
			if c.is == "held" {
				i.is("after the next pass", c.is, "two")
				return
			}
			i.is("after the next pass", c.is)
		})
	}
}
