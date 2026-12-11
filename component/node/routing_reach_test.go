package node

import (
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/events"
	nodev1 "github.com/MemQL/Engine/component/node/gen"
)

// TestABrowserFacingRowCrossesTwoReplicas is the marquee proof for memql#4542.
//
// # Why this test is in-process rather than in a cluster harness
//
// The bug it pins needs two replicas to reproduce, and the obvious home for
// a two-replica proof is a cluster harness. memql#4352 is the reason it is
// not there: a live-cluster gate is SKIPPED on every CI lane and on every
// developer machine, and a gate skipped by default cannot be the thing
// standing between a feature and the bug it prevents. So this wires the real
// components to each other in one process and leaves out only the gRPC
// transport between them.
//
// # What is real here
//
// Everything that decides. Replica A's own events.Bus subscription, the real
// EventBridge.onLocalEvent, the real evaluateRouting against the real
// defaultRoutingRules, the real sendToPeers against a real PeerManager
// with a registered peer -- and on the far side, the real HandleInbound with
// its dedup and TTL checks, publishing onto replica B's real bus. The only
// stand-in is the peerConnection's channel, which is what the gRPC stream
// would have drained.
//
// Deleting the v1:identity:group rules makes this fail. That is the whole
// specification: a group created through one replica has to appear on a page
// served by another, and before memql#4542 such lists never moved -- which
// looked like a bug in the list, because the list's subscription was working
// perfectly and receiving nothing.
func TestABrowserFacingRowCrossesTwoReplicas(t *testing.T) {
	replicaA, replicaB, deliver := twoReplicaMesh(t)

	// A group list on a browser attached to replica B.
	got := make(chan events.Event, 4)
	unsub := replicaB.bus.Subscribe("graph.node.created.v1:identity:group", func(e events.Event) {
		got <- e
	}, events.WithSubscriberName("test:groups"))
	defer unsub()

	// The group, landing on replica A.
	replicaA.bus.Publish(events.NewEvent(
		"graph.node.created.v1:identity:group",
		events.KindNodeCreated,
		map[string]any{"id": "group-1", "name": "Operations", "ownerUserId": "u1"},
	))
	deliver(t)

	select {
	case e := <-got:
		if name, _ := e.Payload["name"].(string); name != "Operations" {
			t.Errorf("the event crossed but its payload did not: name = %v, want %q",
				e.Payload["name"], "Operations")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a group written on replica A never reached replica B.\n" +
			"That is the memql#4542 bug exactly: with two replicas (the default " +
			"topology) the list is correct on load and frozen afterwards.\n" +
			"Check the graph.node.*.v1:identity:group forward rules in routing.go.")
	}
}

// TestBrowserFacingConceptsForwardWithTheVerbsTheirSurfacesSubscribeTo pins
// the memql#4542 table at the level a reader can check against a client:
// concept, verb, and the surface that needs it.
//
// No client cross-checks this list, so a NEW subscription over an unforwarded
// concept will present the way they all do: correct on load, frozen after,
// and looking like a bug in the surface.
func TestBrowserFacingConceptsForwardWithTheVerbsTheirSurfacesSubscribeTo(t *testing.T) {
	cases := []struct {
		concept string
		verbs   []string
		surface string
	}{
		{"v1:identity:invitation", []string{"created", "updated"}, "pending invitations"},
		{"v1:identity:account", []string{"created"}, "a live count of accounts"},
		{"v1:identity:auditEvent", []string{"created"}, "a live count of audit events"},
	}
	for _, c := range cases {
		for _, verb := range c.verbs {
			topic := GraphEventTopic(verb, c.concept)
			if !ForwardsGraphEvent(topic) {
				t.Errorf("%s is not forwarded.\n  Surface that goes dark: %s\n  Add a reasoned rule in component/node/routing.go, or a reasoned exclusion in RoutingExclusions().",
					topic, c.surface)
			}
		}
	}
}

// TestRecordedExclusionsStayExcluded is the other half of the table. An
// exclusion that quietly starts forwarding is not a bug the way a missing
// rule is -- nothing goes dark -- but it means the reason nobody wrote it is
// no longer true, and the two entries here are the ones with a COST attached:
// forwarding either would put a per-request or per-recipient row on the mesh.
func TestRecordedExclusionsStayExcluded(t *testing.T) {
	for _, ex := range RoutingExclusions() {
		if strings.TrimSpace(ex.Reason) == "" {
			t.Errorf("exclusion %q carries no reason. An exclusion without a why is a hole with paperwork -- the next reader cannot tell it from an oversight somebody silenced.", ex.Pattern)
		}
	}

	// Spelled-out topics rather than the patterns, so a pattern that stopped
	// matching what it names would show up here rather than pass vacuously.
	for _, topic := range []string{
		"graph.node.updated.v1:identity:user",
		"graph.node.created.v1:identity:authActivity",
	} {
		ex, ok := ExcludedFromForwarding(topic)
		if !ok {
			t.Errorf("%s is not covered by any recorded exclusion -- either the pattern stopped matching it, or the entry was removed without a replacement", topic)
			continue
		}
		if ForwardsGraphEvent(topic) {
			t.Errorf("%s is BOTH forwarded and recorded as excluded (%q).\n"+
				"One of the two is now wrong. If the forward is deliberate, delete the exclusion and say why in the rule's comment.",
				topic, ex.Reason)
		}
	}

	// The reachable positive: this instrument can move. v1:identity:user
	// CREATED is forwarded and must never be mistaken for its excluded
	// sibling -- per-user provisioning depends on it.
	if !ForwardsGraphEvent("graph.node.created.v1:identity:user") {
		t.Error("graph.node.created.v1:identity:user must stay forwarded -- per-user provisioning on signup is dead in cluster mode without it. Only the UPDATED verb is excluded.")
	}
}

// TestGraphEventTopicMatchesWhatTheEnginePublishes pins the one format string
// this package hands to callers against the shape component/memql actually
// publishes (concept_resolver.go builds "graph.node.%s.%s"). A gate asserting
// against a topic nothing publishes passes forever while measuring nothing.
func TestGraphEventTopicMatchesWhatTheEnginePublishes(t *testing.T) {
	if got, want := GraphEventTopic("created", "v1:cluster:node"), "graph.node.created.v1:cluster:node"; got != want {
		t.Fatalf("GraphEventTopic = %q, want %q", got, want)
	}
	// The wildcard rules are INTRA-segment globs: a concept id contains no
	// dots, so `v1:cluster:*` is one segment matched by glob rather than a
	// segment wildcard. A re-implementation that assumed otherwise would
	// disagree with the real evaluator on exactly the rules that matter.
	if !ForwardsGraphEvent(GraphEventTopic("created", "v1:cluster:node")) {
		t.Error("the v1:cluster:* wildcard did not match v1:cluster:node through the real evaluator")
	}
	if ForwardsGraphEvent(GraphEventTopic("created", "v1:nosuchdomain:thing")) {
		t.Error("default-deny broke: an unknown concept forwarded")
	}
}

// ---- harness -----------------------------------------------------------

type replica struct {
	bus    *events.Bus
	bridge *EventBridge
	out    chan *nodev1.NodeClientMessage
}

// twoReplicaMesh builds two replicas wired to each other by hand, and returns
// a deliver() that drains what A sent and hands each message to B's real
// inbound path. Cleanup is registered on t.
func twoReplicaMesh(t *testing.T) (a, b *replica, deliver func(*testing.T)) {
	t.Helper()

	mk := func(nodeId string) *replica {
		bus := events.NewBus(events.WithLogger(testLogger()))
		t.Cleanup(bus.Close)
		identity := testIdentity()
		identity.ID = nodeId
		pm := NewPeerManager(identity, testLogger())
		return &replica{
			bus:    bus,
			bridge: NewEventBridge(identity, bus, pm, testLogger()),
			out:    make(chan *nodev1.NodeClientMessage, 32),
		}
	}

	a, b = mk("bff-1"), mk("bff-2")

	// A knows about B and holds a connection to it. The connection's send
	// channel is what the gRPC stream would drain.
	a.bridge.peerManager.Register(&nodev1.PeerInfo{NodeId: "bff-2", NodeType: string(NodeTypeBFF)})
	a.bridge.peerManager.AttachConnection("bff-2", &peerConnection{
		nodeId: "bff-2",
		sendCh: a.out,
		logger: testLogger(),
	})

	// The bridge's own local-bus subscription is what onLocalEvent hangs off.
	// Start() would install it along with everything else a live node wires;
	// here only the subscription is wanted.
	unsub := a.bus.Subscribe("#", a.bridge.onLocalEvent, events.WithSubscriberName("test:bridge"))
	t.Cleanup(unsub)

	// The transport, as a goroutine rather than a drain call. A bus publish
	// reaches subscribers asynchronously, so a deliver() that drained
	// whatever happened to be queued at the moment it was called would race
	// the very hop it exists to observe -- and would fail INTERMITTENTLY,
	// which reads as a flaky mesh rather than as a broken harness. A pump
	// that runs for the test's lifetime is also what the gRPC stream it
	// stands in for actually does.
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case msg := <-a.out:
				if fwd := msg.GetEventForward(); fwd != nil {
					b.bridge.ReceiveForward(fwd, "bff-1")
				}
			case <-stop:
				return
			}
		}
	}()

	// Retained so a caller can make the hop explicit at the call site; the
	// pump above is what actually moves the message.
	deliver = func(t *testing.T) { t.Helper() }
	return a, b, deliver
}
