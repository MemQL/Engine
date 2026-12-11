package client

import (
	"context"
	"fmt"
	"sync"

	"google.golang.org/protobuf/proto"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/core/id"
)

// SubscriptionManager handles event subscriptions over the gRPC stream.
// It demuxes incoming EventNotification messages by subscription_id and
// delivers SDK-owned Event values to subscribers.
type SubscriptionManager struct {
	dispatcher *Dispatcher
	mu         sync.Mutex
	subs       map[string]chan Event // subscription_id -> channel
	// specs retains each live subscription's SubscribeMsg so it can be
	// REPLAYED on a fresh stream after a reconnect (memql#4537). Retaining
	// the spec -- not just the channel -- is the whole point: a channel
	// nobody re-subscribed for is a channel that stays silent forever, and
	// the caller cannot tell that apart from a quiet cluster.
	specs map[string]*memqlv1.SubscribeMsg
	done  chan struct{}
}

// NewSubscriptionManager creates a subscription manager that reads from
// the dispatcher's event channel.
func NewSubscriptionManager(dispatcher *Dispatcher) *SubscriptionManager {
	sm := &SubscriptionManager{
		dispatcher: dispatcher,
		subs:       make(map[string]chan Event),
		specs:      make(map[string]*memqlv1.SubscribeMsg),
		done:       make(chan struct{}),
	}
	go sm.demux()
	return sm
}

// Subscribe sends a SubscribeMsg for a NON-graph subscription kind and
// returns a channel for receiving SDK-owned Event values. The caller
// drains the channel until it is closed (by Unsubscribe or Stop). An
// event of Kind EventKindResync on it means deliveries were dropped:
// re-seed. `kind` is the SDK-owned SubscriptionKind; the proto enum
// stays inside the SDK.
//
// Graph subscriptions are STRUCTURED (memql#2460): the server composes the
// bus topic from a concept + actions, so a free-text filter is no longer
// accepted for SubscriptionKindGraphEvents. Passing it here is a client
// error -- use SubscribeGraph instead.
func (sm *SubscriptionManager) Subscribe(ctx context.Context, kind SubscriptionKind, filter string) (string, <-chan Event, error) {
	if kind == SubscriptionKindGraphEvents {
		return "", nil, fmt.Errorf("graph subscriptions are structured; use SubscribeGraph (concept + actions) instead of Subscribe with a free-text filter")
	}
	return sm.subscribe(ctx, &memqlv1.SubscribeMsg{
		Kind:   kind.toProto(),
		Filter: filter,
	})
}

// GraphSubscribeOptions selects which graph CDC events a structured graph
// subscription receives (memql#2460). Both fields are optional:
//
//   - Concept is a canonical concept TYPE id (e.g. "v1:identity:user").
//     Empty = all concepts.
//   - Actions is the set of CDC verbs. Empty = all actions.
//
// The server composes the bus topic from these, so the client never writes
// a `graph.node.<action>.<concept>` topic string.
type GraphSubscribeOptions struct {
	Concept string
	Actions []GraphAction
}

// SubscribeGraph opens a STRUCTURED graph subscription and returns a
// channel of SDK-owned Event values. It is the graph counterpart of
// Subscribe: the server composes the bus topic from opts.Concept +
// opts.Actions (memql#2460).
func (sm *SubscriptionManager) SubscribeGraph(ctx context.Context, opts GraphSubscribeOptions) (string, <-chan Event, error) {
	var actions []memqlv1.GraphNodeAction
	if len(opts.Actions) > 0 {
		actions = make([]memqlv1.GraphNodeAction, 0, len(opts.Actions))
		for _, a := range opts.Actions {
			actions = append(actions, a.toProto())
		}
	}
	return sm.subscribe(ctx, &memqlv1.SubscribeMsg{
		Kind:    memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS,
		Concept: opts.Concept,
		Actions: actions,
	})
}

// subscribe stamps a fresh subscription id, registers the demux channel,
// and sends the SubscribeMsg. Shared by Subscribe + SubscribeGraph.
//
// The channel is registered BEFORE the subscribe goes out: the server answers
// with an acknowledgement on the subscription, and that answer can be routed
// before Send returns. A channel registered afterwards misses it, and any
// event that follows it as quickly.
func (sm *SubscriptionManager) subscribe(ctx context.Context, sub *memqlv1.SubscribeMsg) (string, <-chan Event, error) {
	_ = ctx
	subId := id.NewShortId()
	sub.SubscriptionId = subId

	msg := &memqlv1.MemqlClientMessage{
		Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: sub},
	}

	ch := make(chan Event, 64)
	sm.mu.Lock()
	select {
	case <-sm.done:
		// Stop has closed every channel, and nothing would close this one.
		sm.mu.Unlock()
		return "", nil, fmt.Errorf("subscribe: the subscription manager is stopped")
	default:
	}
	sm.subs[subId] = ch
	// Clone: the caller's message is not ours to retain, and a replay must
	// send what was originally asked for rather than whatever the caller
	// mutated afterwards.
	sm.specs[subId] = proto.Clone(sub).(*memqlv1.SubscribeMsg)
	sm.mu.Unlock()

	if _, err := sm.dispatcher.Send(msg); err != nil {
		sm.mu.Lock()
		if registered, ok := sm.subs[subId]; ok && registered == ch {
			delete(sm.subs, subId)
			delete(sm.specs, subId)
			close(ch)
		}
		sm.mu.Unlock()
		return "", nil, fmt.Errorf("send subscribe: %w", err)
	}

	return subId, ch, nil
}

// Replay re-sends every live subscription on a freshly rebound stream
// (memql#4537). A reconnecting Connection calls it after the handshake and
// BEFORE it notifies reconnect hooks, so a consumer that re-reads on the hook
// is already subscribed when its read goes out -- the subscribe-then-read
// ordering the continuity contract rests on (memql#4536).
//
// Subscription IDS ARE REUSED. They are client-minted and scoped to a stream,
// so the new server session has never seen them, and reusing them keeps every
// delivery channel valid -- fresh ids would orphan the channel map and leave
// the caller reading a channel nothing writes to.
//
// Returns how many subscribe messages were SENT -- written to the stream --
// not how many the server has accepted. Replay waits for no answer: the server
// acknowledges each on the subscription's own channel, with an event whose
// payload eventType is "subscription-created", or refuses it there with
// "subscription-error".
func (sm *SubscriptionManager) Replay() int {
	select {
	case <-sm.done:
		return 0
	default:
	}
	sm.mu.Lock()
	pending := make([]*memqlv1.SubscribeMsg, 0, len(sm.specs))
	for _, spec := range sm.specs {
		pending = append(pending, proto.Clone(spec).(*memqlv1.SubscribeMsg))
	}
	sm.mu.Unlock()

	sent := 0
	for _, spec := range pending {
		msg := &memqlv1.MemqlClientMessage{
			Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: spec},
		}
		if _, err := sm.dispatcher.Send(msg); err == nil {
			sent++
		}
		// A send failure means the fresh stream died between the handshake
		// and here. The supervisor is already watching for that and will
		// replay this same map on the next generation.
	}
	return sent
}

// Unsubscribe sends an UnsubscribeMsg and closes the event channel.
func (sm *SubscriptionManager) Unsubscribe(subId string) error {
	sm.mu.Lock()
	ch, ok := sm.subs[subId]
	if ok {
		delete(sm.subs, subId)
		delete(sm.specs, subId)
		close(ch)
	}
	sm.mu.Unlock()

	if !ok {
		return nil
	}

	msg := &memqlv1.MemqlClientMessage{
		Payload: &memqlv1.MemqlClientMessage_Unsubscribe{
			Unsubscribe: &memqlv1.UnsubscribeMsg{
				SubscriptionId: subId,
			},
		},
	}
	_, err := sm.dispatcher.Send(msg)
	return err
}

// Stop shuts down the demux goroutine and closes all subscription channels.
func (sm *SubscriptionManager) Stop() {
	select {
	case <-sm.done:
	default:
		close(sm.done)
	}

	sm.mu.Lock()
	for id, ch := range sm.subs {
		close(ch)
		delete(sm.subs, id)
		delete(sm.specs, id)
	}
	sm.mu.Unlock()
}

// demux reads from the dispatcher's event channel and routes
// EventNotifications to the appropriate subscription channel,
// converting them to the SDK-owned Event shape at the boundary.
func (sm *SubscriptionManager) demux() {
	for {
		select {
		case <-sm.done:
			return
		case msg, ok := <-sm.dispatcher.Events():
			if !ok {
				return
			}
			ev := msg.GetEvent()
			if ev == nil {
				continue // Not an event notification (heartbeat, etc.)
			}
			sm.route(ev)
		}
	}
}

// route delivers one notification. It holds sm.mu throughout: Unsubscribe and
// Stop close channels under the same lock, so a delivery never meets a closed
// channel, and every send is non-blocking, so holding it costs nothing.
//
// A gap belongs to the connection, not to one subscription: the server's event
// queue is per stream, and the notification that carries gap_before is simply
// the next one it wrote, while the delivery it dropped may have been for any
// subscription. So every OTHER subscription gets a RESYNC marker too. A
// notification for no subscription in particular reaches only the markers --
// the dispatcher's own gap marker is one.
func (sm *SubscriptionManager) route(ev *memqlv1.EventNotification) {
	subId := ev.GetSubscriptionId()
	wrapped, err := eventFromProto(ev)

	sm.mu.Lock()
	defer sm.mu.Unlock()
	if ch, ok := sm.subs[subId]; ok {
		if err != nil {
			// A payload that cannot be decoded cannot be delivered: that is a
			// dropped delivery like any other.
			wrapped = resyncEvent(subId)
		}
		deliver(ch, wrapped)
	}
	if ev.GetGapBefore() {
		for other, ch := range sm.subs {
			if other != subId {
				deliver(ch, resyncEvent(other))
			}
		}
	}
}

// deliver queues ev on a subscription's channel without blocking. The last slot
// is kept for a RESYNC marker: an event that would take it is dropped and the
// marker goes in its place, and while the channel is full what arrives is
// dropped behind the marker already there. A consumer draining the channel in
// order so reaches a marker after every delivery it lost -- also when the lost
// one was the last to arrive and nothing follows it.
//
// demux is the only sender, and it holds sm.mu, so the length can only shrink
// under it.
func deliver(ch chan Event, ev Event) {
	if len(ch) < cap(ch)-1 {
		select {
		case ch <- ev:
			return
		default:
		}
	}
	select {
	case ch <- resyncEvent(ev.SubscriptionId):
	default:
	}
}

// resyncEvent is the marker for a subscription whose deliveries were dropped.
func resyncEvent(subId string) Event {
	return Event{SubscriptionId: subId, Kind: EventKindResync, GapBefore: true}
}
