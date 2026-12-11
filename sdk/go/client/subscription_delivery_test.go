package client

import (
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// What a subscriber is owed by the SDK between the wire and its channel:
// every delivery the server makes for it, in order -- and, for any delivery
// the SDK could not make, a RESYNC marker after the last one it did make, so
// a consumer draining its channel always learns that it has to re-seed.

// eventFor is a graph notification for one subscription.
func eventFor(subId string, seq uint64) *memqlv1.MemqlServerMessage {
	return &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_Event{Event: &memqlv1.EventNotification{
		SubscriptionId: subId,
		Kind:           memqlv1.EventKind_EVENT_KIND_NODE_CREATED,
		Seq:            seq,
	}}}
}

// subscriptionHarness is a dispatcher and a subscription manager over a mock
// stream, with the client's outgoing messages drained so a Send never waits.
func subscriptionHarness(t *testing.T) (*mockStream, *Dispatcher, *SubscriptionManager) {
	t.Helper()
	stream := newMockStream()
	d := NewDispatcher(stream, nil)
	go d.Run()
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stream.sendCh:
			case <-stop:
				return
			}
		}
	}()
	sm := NewSubscriptionManager(d)
	t.Cleanup(func() { sm.Stop(); d.Stop(); close(stop) })
	return stream, d, sm
}

// waitForLen waits until a channel holds n items: everything sent before has
// been routed, either queued or dropped behind a marker.
func waitForLen[T any](t *testing.T, ch <-chan T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(ch) < n {
		if time.Now().After(deadline) {
			t.Fatalf("the channel holds %d items, want %d", len(ch), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func receive(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	select {
	case ev, ok := <-ch:
		require.True(t, ok, "the subscription's channel closed")
		return ev
	case <-time.After(2 * time.Second):
		t.Fatal("nothing arrived on the subscription's channel")
		return Event{}
	}
}

func requireResync(t *testing.T, ev Event, subId string) {
	t.Helper()
	require.Equal(t, EventKindResync, ev.Kind, "want a RESYNC marker, got %+v", ev)
	require.True(t, ev.GapBefore, "a RESYNC marker says deliveries were dropped before it")
	require.Equal(t, subId, ev.SubscriptionId)
	require.Nil(t, ev.Payload, "a RESYNC marker carries no row")
}

// ackingStream answers a subscribe the way the server does: with an event on
// that subscription, the acknowledgement, before anything else. Its Send does
// not return until the client has routed that answer: it follows the
// acknowledgement with an event for a probe subscription and waits for the
// probe, which the client routes in order, after the acknowledgement.
type ackingStream struct {
	*mockStream
	probeId string
	probe   <-chan Event
}

func (s *ackingStream) Send(msg *memqlv1.MemqlClientMessage) error {
	sub := msg.GetSubscribe()
	if sub == nil || s.probe == nil {
		return s.mockStream.Send(msg)
	}
	ack, err := structpb.NewStruct(map[string]any{"status": "subscribed", "eventType": "subscription-created"})
	if err != nil {
		return err
	}
	s.recvCh <- &memqlv1.MemqlServerMessage{CorrelateTo: msg.GetMessageId(), Payload: &memqlv1.MemqlServerMessage_Event{Event: &memqlv1.EventNotification{
		SubscriptionId: sub.GetSubscriptionId(),
		Kind:           memqlv1.EventKind_EVENT_KIND_MESSAGE,
		Payload:        ack,
	}}}
	s.recvCh <- eventFor(s.probeId, 1)
	select {
	case <-s.probe:
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("the probe event never arrived")
	}
}

// The acknowledgement is the first thing the server sends for a subscription,
// and it can arrive before Subscribe returns. The channel it belongs on has to
// exist by then: a subscription registered after its subscribe went out loses
// whatever the server answered in between.
func TestTheAcknowledgementReachesTheSubscriptionsChannel(t *testing.T) {
	base := newMockStream()
	stream := &ackingStream{mockStream: base}
	d := NewDispatcher(stream, nil)
	go d.Run()
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-base.sendCh:
			case <-stop:
				return
			}
		}
	}()
	sm := NewSubscriptionManager(d)
	t.Cleanup(func() { sm.Stop(); d.Stop(); close(stop) })

	probeId, probe, err := sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{})
	require.NoError(t, err)
	stream.probeId, stream.probe = probeId, probe

	subId, ch, err := sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{Concept: "v1:identity:user"})
	require.NoError(t, err)
	select {
	case ev := <-ch:
		require.Equal(t, subId, ev.SubscriptionId)
		require.Equal(t, "subscription-created", ev.Payload["eventType"])
	default:
		t.Fatal("the server's acknowledgement was routed before the subscription's channel existed, and was lost")
	}
}

// A delivery and an Unsubscribe or a Stop can run at the same moment: the
// server does not know the client is leaving. The channel is closed while a
// delivery may be under way, and a send on a closed channel panics. Run it
// with the race detector too: it reports the close and the send as a race
// even when the timing spares the panic.
func TestDeliveryAndUnsubscribeOrStopRunAtTheSameMoment(t *testing.T) {
	for _, leave := range []string{"unsubscribe", "stop"} {
		t.Run(leave, func(t *testing.T) {
			for round := 0; round < 200; round++ {
				stream, _, sm := subscriptionHarness(t)
				subId, ch, err := sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{})
				require.NoError(t, err)

				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					for seq := uint64(1); seq <= 40; seq++ {
						stream.recvCh <- eventFor(subId, seq)
					}
				}()
				go func() {
					defer wg.Done()
					time.Sleep(time.Duration(round%5) * 50 * time.Microsecond)
					if leave == "stop" {
						sm.Stop()
					} else {
						require.NoError(t, sm.Unsubscribe(subId))
					}
				}()
				for range ch {
				}
				wg.Wait()
			}
		})
	}
}

// Ordinary delivery, several subscriptions at once: each gets its own events,
// in order, and nothing else.
func TestConcurrentDeliveryKeepsEachSubscriptionsOrder(t *testing.T) {
	stream, _, sm := subscriptionHarness(t)
	const subs, events = 4, 30
	ids := make([]string, subs)
	chans := make([]<-chan Event, subs)
	for i := range ids {
		var err error
		ids[i], chans[i], err = sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{})
		require.NoError(t, err)
	}
	var feed sync.WaitGroup
	for i := range ids {
		feed.Add(1)
		go func(subId string) {
			defer feed.Done()
			for seq := uint64(1); seq <= events; seq++ {
				stream.recvCh <- eventFor(subId, seq)
			}
		}(ids[i])
	}
	var read sync.WaitGroup
	for i := range ids {
		read.Add(1)
		go func(subId string, ch <-chan Event) {
			defer read.Done()
			for seq := uint64(1); seq <= events; seq++ {
				ev := receive(t, ch)
				if ev.SubscriptionId != subId || ev.Seq != seq || ev.Kind == EventKindResync {
					t.Errorf("subscription %s: got %+v, want its event %d", subId, ev, seq)
					return
				}
			}
		}(ids[i], chans[i])
	}
	feed.Wait()
	read.Wait()
}

// A consumer slower than its events fills its channel, and the SDK drops what
// does not fit rather than stall every other subscription. The drop must not
// be silent -- least of all when the dropped event was the LAST change, with
// nothing after it to show a gap. The channel keeps its last slot for a RESYNC
// marker, so a consumer that drains it reaches the marker after every event
// it did get, and re-seeds.
func TestAFullSubscriptionChannelEndsInAResyncMarker(t *testing.T) {
	stream, _, sm := subscriptionHarness(t)
	subId, ch, err := sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{})
	require.NoError(t, err)
	size := cap(ch)

	// Exactly one more event than fits beside the marker: the last change is
	// the one dropped, and nothing follows it.
	for seq := uint64(1); seq <= uint64(size); seq++ {
		stream.recvCh <- eventFor(subId, seq)
	}
	waitForLen(t, ch, size)
	for seq := uint64(1); seq < uint64(size); seq++ {
		ev := receive(t, ch)
		require.Equal(t, seq, ev.Seq, "the events that fit arrive in order")
		require.NotEqual(t, EventKindResync, ev.Kind)
	}
	requireResync(t, receive(t, ch), subId)

	// Drained, the channel delivers again, the event itself.
	stream.recvCh <- eventFor(subId, uint64(size)+1)
	ev := receive(t, ch)
	require.Equal(t, uint64(size)+1, ev.Seq)
	require.NotEqual(t, EventKindResync, ev.Kind)
}

// The dispatcher's own queue, ahead of every subscription, keeps its last slot
// the same way: when it is full, what does not fit is dropped and a gap marker
// takes the slot -- a notification for no subscription in particular, with
// gap_before set, which is what the server sends after a drop of its own.
func TestAFullDispatcherQueueEndsInAGapMarker(t *testing.T) {
	stream := newMockStream()
	d := NewDispatcher(stream, nil)
	go d.Run()
	t.Cleanup(d.Stop)
	size := cap(d.Events())

	// Nobody reads Events() here, so the queue fills.
	for seq := uint64(1); seq <= uint64(size); seq++ {
		stream.recvCh <- eventFor("sub-1", seq)
	}
	waitForLen(t, d.Events(), size)
	for seq := uint64(1); seq < uint64(size); seq++ {
		msg := <-d.Events()
		require.Equal(t, seq, msg.GetEvent().GetSeq(), "the messages that fit arrive in order")
	}
	marker := (<-d.Events()).GetEvent()
	require.NotNil(t, marker, "the last slot holds a gap marker")
	require.True(t, marker.GetGapBefore())
	require.Empty(t, marker.GetSubscriptionId(), "the dropped messages could belong to any subscription")
}

// A gap belongs to the connection, not to one subscription. The server's
// event queue is per stream: after a drop it sets gap_before on the NEXT
// notification it writes, whichever subscription that is for, and the event
// it dropped may have been another's. So every subscription learns of it: the
// one the notification is for gets the notification, carrying the gap, and
// every other gets a RESYNC marker. A gap marker for no subscription in
// particular -- the dispatcher's own -- reaches them all.
func TestAGapReachesEverySubscription(t *testing.T) {
	stream, _, sm := subscriptionHarness(t)
	a, chA, err := sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{})
	require.NoError(t, err)
	b, chB, err := sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{})
	require.NoError(t, err)

	gapped := eventFor(a, 7)
	gapped.GetEvent().GapBefore = true
	stream.recvCh <- gapped
	ev := receive(t, chA)
	require.Equal(t, uint64(7), ev.Seq)
	require.True(t, ev.GapBefore)
	require.NotEqual(t, EventKindResync, ev.Kind, "a's own notification arrives as itself")
	requireResync(t, receive(t, chB), b)

	stream.recvCh <- &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_Event{Event: &memqlv1.EventNotification{GapBefore: true}}}
	requireResync(t, receive(t, chA), a)
	requireResync(t, receive(t, chB), b)
}

// An event whose payload cannot be decoded cannot be delivered, and that is a
// dropped delivery like any other: the subscriber gets a RESYNC marker in its
// place.
func TestAnUndecodableEventBecomesAResyncMarker(t *testing.T) {
	stream, _, sm := subscriptionHarness(t)
	subId, ch, err := sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{})
	require.NoError(t, err)
	bad := eventFor(subId, 1)
	bad.GetEvent().Payload = &structpb.Struct{Fields: map[string]*structpb.Value{"x": structpb.NewNumberValue(math.Inf(1))}}
	stream.recvCh <- bad
	requireResync(t, receive(t, ch), subId)
}

// After Stop, nothing closes a new subscription's channel: a Subscribe then
// must fail rather than hand back a channel that never ends.
func TestSubscribeAfterStopIsRefused(t *testing.T) {
	_, _, sm := subscriptionHarness(t)
	sm.Stop()
	_, ch, err := sm.SubscribeGraph(t.Context(), GraphSubscribeOptions{})
	require.Error(t, err)
	require.Nil(t, ch)
}
