package node

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/events"
	nodev1 "github.com/MemQL/Engine/component/node/gen"
)

// What the sign-in node takes of the others' events: that an answer it keeps is out of
// date, and that a role changed.
var takenByTheSignInNode = []string{
	"cache.invalidate.v1:accounts:account",
	"graph.node.created.v1:rbac:role", "graph.node.updated.v1:rbac:role",
	"graph.node.created.v1:rbac:capability", "graph.node.updated.v1:rbac:capability",
}

// Events that nodes send each other, or keep to themselves, and that are nothing to the
// sign-in node.
var nothingToTheSignInNode = []string{
	relayTopic, "graph.node.created.v1:identity:user", "graph.node.updated.v1:identity:invitation",
	"graph.node.created.v1:identity:auditEvent", "graph.node.updated.v1:accounts:account",
	"graph.node.created.v1:rbac:grant", "graph.node.created.v1:identity:authSession",
	events.TopicSessionAccountChanged + ".session", "system.startup", "automation.started",
}

// A node sends the sign-in node what it takes and nothing else, and another node all that
// the routing rules name.
func TestANodeSendsTheSignInNodeOnlyWhatItTakes(t *testing.T) {
	eb := newBridgeFor(t, "bff-a", NodeTypeBFF)
	signIn := attachDialedPeer(t, eb.peerManager, "identity-a", NodeTypeIdentity)
	other := attachAcceptedPeer(t, eb.peerManager, "bff-b", NodeTypeBFF)
	for _, topic := range append(takenByTheSignInNode, nothingToTheSignInNode...) {
		eb.onLocalEvent(events.NewEvent(topic, events.KindNodeUpdated, map[string]any{"id": "x"}))
		forwards, _, _ := ForwardDecisionFor(topic)
		require.Len(t, drainOutbox(other), map[bool]int{true: 1}[forwards], topic)
	}
	var sent []string
	for _, message := range drainSendCh(signIn) {
		sent = append(sent, message.GetEventForward().GetTopic())
	}
	require.Equal(t, takenByTheSignInNode, sent)
}

// The sign-in node goes by the same list for what arrives, whoever sends it, and hands on
// nothing that it hears: it is no way from one node to another. What happens on it goes to
// all, by the rules.
func TestTheSignInNodeHandsOnNothingThatItHears(t *testing.T) {
	eb := newBridgeFor(t, "identity-a", NodeTypeIdentity)
	from := attachAcceptedPeer(t, eb.peerManager, "bff-a", NodeTypeBFF)
	other := attachAcceptedPeer(t, eb.peerManager, "bff-b", NodeTypeBFF)
	heard := make(chan string, 100)
	eb.localBus.Subscribe("#", func(event events.Event) { heard <- event.Topic })

	for i, topic := range append(nothingToTheSignInNode, takenByTheSignInNode...) {
		event := &nodev1.EventForward{EventId: fmt.Sprint("evt-", i), Topic: topic, OriginNodeId: "bff-a", Hops: 5}
		eb.ReceiveForward(event, "bff-a")
		// The same by a shorter way, which another node passes on again.
		event.Hops = 1
		eb.ReceiveForward(event, "bff-a")
	}
	var topics []string
	for range takenByTheSignInNode {
		select {
		case topic := <-heard:
			topics = append(topics, topic)
		case <-time.After(10 * time.Second):
			require.Fail(t, "the sign-in node heard no more", "%v", topics)
		}
	}
	require.ElementsMatch(t, takenByTheSignInNode, topics)
	require.Empty(t, drainOutbox(other))
	require.Empty(t, drainOutbox(from))
	report := eb.MeshReport()
	require.Equal(t, []int64{int64(len(takenByTheSignInNode)), 0}, []int64{report.Heard, report.Relayed})

	eb.onLocalEvent(events.NewEvent("graph.node.created.v1:identity:user", events.KindNodeCreated, map[string]any{"id": "x"}))
	eb.onLocalEvent(events.NewEvent("graph.node.created.v1:identity:authSession", events.KindNodeCreated, map[string]any{"id": "x"}))
	require.Len(t, drainOutbox(from), 1)
	require.Len(t, drainOutbox(other), 1)
}
