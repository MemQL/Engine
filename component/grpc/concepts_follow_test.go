package memql

// concepts_follow_test.go -- the follow-mode registry stream on
// ConceptsSubscribeMsg (memql#4238), driven through the real handler and a
// real DB-less engine. Nothing changes this engine's registry at run time, so
// a follow subscription is answered with the registry as it is, once.

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// followTestEngine boots a DB-less engine with the full embedded DSL tree.
func followTestEngine(t *testing.T) *memqlengine.MemQLEngine {
	t.Helper()
	if _, err := memqlengine.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	eng, err := memqlengine.New(nil)
	if err != nil {
		t.Fatalf("memqlengine.New(nil): %v", err)
	}
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	if err := eng.Init(concept.DefaultRegistry()); err != nil {
		t.Fatalf("engine.Init: %v", err)
	}
	return eng
}

func followTestSession(t *testing.T, eng *memqlengine.MemQLEngine) (*streamSession, *captureStream) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	svc := &service{engine: eng, conceptRegistry: eng.Concepts(), logger: logger}
	cs := newCaptureStream(t)
	cs.ctx = auth.ContextWithToken(context.Background(), &auth.TokenInfo{Subject: "v1:identity:user:follow"})
	return &streamSession{
		service:      svc,
		stream:       cs,
		logger:       logger,
		closeChan:    make(chan struct{}),
		access:       &auth.AccessContext{UserId: "v1:identity:user:follow", Role: auth.RoleOwner},
		accessLoaded: true,
	}, cs
}

// registryDeltas returns every ConceptsRegistryDelta captured so far, in order.
func registryDeltas(cs *captureStream) []*memqlv1.ConceptsRegistryDelta {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	var out []*memqlv1.ConceptsRegistryDelta
	for _, m := range cs.sent {
		if d := m.GetConceptsRegistryDelta(); d != nil {
			out = append(out, d)
		}
	}
	return out
}

// A follow subscription is answered with one snapshot: reset=true, the whole
// registry the concept list reports, at generation 0, with a subscription id
// that unsubscribes. No delta follows it.
func TestConceptsFollowSendsTheRegistryOnceAtGenerationZero(t *testing.T) {
	eng := followTestEngine(t)
	sess, cs := followTestSession(t, eng)
	t.Cleanup(func() { close(sess.closeChan) })

	env := &memqlv1.MemqlClientMessage{MessageId: "m1"}
	if err := sess.handleConceptsSubscribe(env, &memqlv1.ConceptsSubscribeMsg{RequestId: "r1", Follow: true}); err != nil {
		t.Fatalf("follow subscribe: %v", err)
	}

	deltas := registryDeltas(cs)
	if len(deltas) != 1 {
		t.Fatalf("want exactly the snapshot, got %d deltas", len(deltas))
	}
	snap := deltas[0]
	if !snap.GetReset_() {
		t.Fatal("the first delta must be a reset snapshot")
	}
	if snap.GetGeneration() != 0 {
		t.Fatalf("the registry has not changed, so the snapshot is generation 0, got %d", snap.GetGeneration())
	}
	if snap.GetRequestId() != "r1" {
		t.Fatalf("the snapshot carries request id %q, want r1", snap.GetRequestId())
	}
	if snap.GetSubscriptionId() == "" {
		t.Fatal("the snapshot must carry a subscription_id for unsubscribe")
	}
	if want := len(eng.Concepts().List()); want == 0 || len(snap.GetAdded()) != want {
		t.Fatalf("the snapshot carries %d concepts, want the registry's %d", len(snap.GetAdded()), want)
	}
	for _, a := range snap.GetAdded() {
		if a.GetId() == "" || a.GetDomain() == "" {
			t.Fatalf("a snapshot concept is not projected: %+v", a)
		}
	}

	// No delta follows: the registry is fixed at load.
	time.Sleep(50 * time.Millisecond)
	if n := len(registryDeltas(cs)); n != 1 {
		t.Fatalf("a delta followed the snapshot: %d deltas", n)
	}

	// The subscription id unsubscribes like any other subscription.
	if _, ok := sess.unsubscribers.Load(snap.GetSubscriptionId()); !ok {
		t.Fatal("the follow subscription is not registered for unsubscribe")
	}
	unsub := &memqlv1.MemqlClientMessage{MessageId: "m2", Payload: &memqlv1.MemqlClientMessage_Unsubscribe{
		Unsubscribe: &memqlv1.UnsubscribeMsg{SubscriptionId: snap.GetSubscriptionId()},
	}}
	if err := sess.handleUnsubscribe(unsub, unsub.GetUnsubscribe()); err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}
	if _, ok := sess.unsubscribers.Load(snap.GetSubscriptionId()); ok {
		t.Fatal("unsubscribe left the follow subscription registered")
	}
}
