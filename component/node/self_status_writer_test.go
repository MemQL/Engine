package node

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	langparser "github.com/MemQL/Engine/component/language/parser"
	nodev1 "github.com/MemQL/Engine/component/node/gen"
	"github.com/MemQL/Engine/component/secret"
)

func TestSelfStatusWriterRefreshesEveryRoleWithCurrentLifecycle(t *testing.T) {
	for _, role := range []NodeType{NodeTypeBFF, NodeTypeIdentity} {
		t.Run(string(role), func(t *testing.T) {
			engine := &stubExecutor{}
			lifecycle := NewNodeLifecycle()
			identity := &Identity{ID: "self-pod", Type: role, Address: "self:50051"}
			writer := newSelfStatusWriter(identity, lifecycle, engine, testLogger())
			require.Equal(t, time.Minute, writer.interval)
			at := time.Date(2026, 9, 9, 6, 0, 0, 0, time.UTC)
			writer.now = func() time.Time { return at }
			require.NoError(t, writer.refresh(context.Background()))
			require.NoError(t, lifecycle.MarkReady())
			at = at.Add(time.Minute)
			require.NoError(t, writer.refresh(context.Background()))
			require.NoError(t, lifecycle.MarkDraining())
			at = at.Add(time.Minute)
			require.NoError(t, writer.refresh(context.Background()))
			require.NoError(t, lifecycle.MarkStopped())
			writer.SyncLifecycle()
			require.NoError(t, writer.refresh(context.Background()))
			writer.SyncLifecycle() // a delayed old observer must reread stopped.
			queries := engine.snapshot()
			require.Len(t, queries, 4)
			for i, health := range []string{"connecting", "healthy", "draining", "stopped"} {
				require.Contains(t, queries[i], `id: "self-pod"`)
				require.Contains(t, queries[i], `nodeType: "`+string(role)+`"`)
				require.Contains(t, queries[i], `health: "`+health+`"`)
			}
			require.Contains(t, queries[1], `lastSeen: "2026-09-09T06:01:00Z"`)
		})
	}
}

type blockedSelfExecutor struct {
	mu          sync.Mutex
	committed   []string
	entered     chan struct{}
	canceled    chan struct{}
	release     chan struct{}
	once        sync.Once
	releaseOnce sync.Once
}

func (e *blockedSelfExecutor) Execute(ctx context.Context, query string) error {
	block := false
	e.once.Do(func() { block = true })
	if block {
		close(e.entered)
		<-ctx.Done()
		close(e.canceled)
		<-e.release // cancellation is not completion; observer must join.
		return ctx.Err()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.committed = append(e.committed, query)
	return nil
}
func TestSelfStatusWriterStoppedBarrierCancelsAndJoinsRefresh(t *testing.T) {
	engine := &blockedSelfExecutor{entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(engine.releaseWrite)
	lifecycle := NewNodeLifecycle()
	require.NoError(t, lifecycle.MarkReady())
	writer := newSelfStatusWriter(&Identity{ID: "self", Type: NodeTypeBFF, Address: "self:50057"}, lifecycle, engine, testLogger())
	lifecycle.SetObserver(func(_, _ LifecycleState) { writer.SyncLifecycle() })
	refreshDone := make(chan struct{})
	go func() { defer close(refreshDone); _ = writer.refresh(context.Background()) }()
	awaitSelfSignal(t, engine.entered)
	stopDone := make(chan struct{})
	go func() { defer close(stopDone); _ = lifecycle.MarkStopped() }()
	select {
	case <-engine.canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("stopped transition did not cancel active write")
	}
	select {
	case <-stopDone:
		t.Fatal("stopped observer returned before canceled write joined")
	default:
	}
	engine.releaseWrite()
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("stopped observer did not finish")
	}
	awaitSelfSignal(t, refreshDone)
	writer.SyncLifecycle()
	require.NoError(t, writer.refresh(context.Background()))
	engine.mu.Lock()
	defer engine.mu.Unlock()
	require.Len(t, engine.committed, 1)
	require.Contains(t, engine.committed[0], `health: "stopped"`)
}

func TestSelfStatusWriterRunCancellationJoinsWrite(t *testing.T) {
	engine := &blockedSelfExecutor{entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(engine.releaseWrite)
	lifecycle := NewNodeLifecycle()
	require.NoError(t, lifecycle.MarkReady())
	writer := newSelfStatusWriter(&Identity{ID: "self", Type: NodeTypeBFF, Address: "self:50058"}, lifecycle, engine, testLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() { defer close(done); _ = writer.runWithTicks(ctx, func() {}, ticks) }()
	ticks <- time.Now()
	awaitSelfSignal(t, engine.entered)
	cancel()
	awaitSelfSignal(t, engine.canceled)
	select {
	case <-done:
		t.Fatal("run returned before active write finished")
	default:
	}
	engine.releaseWrite()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("run did not join canceled write")
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	require.Empty(t, engine.committed)
}

func TestSelfStatusWriterSteadyHealthyTicksAdvanceBeyondPruneWindow(t *testing.T) {
	engine := &stubExecutor{}
	lifecycle := NewNodeLifecycle()
	require.NoError(t, lifecycle.MarkReady())
	writer := newSelfStatusWriter(&Identity{ID: "self", Type: NodeTypeBFF, Address: "self:50059"}, lifecycle, engine, testLogger())
	at := time.Now().UTC().Add(-35 * time.Minute)
	writer.now = func() time.Time { return at }
	for i := 0; i < 36; i++ {
		require.NoError(t, writer.refresh(context.Background()))
		at = at.Add(time.Minute)
	}
	queries := engine.snapshot()
	require.Len(t, queries, 36)
	require.NotEqual(t, queries[0], queries[35], "steady healthy status must still advance stored lastSeen")
	for _, q := range queries {
		require.True(t, strings.Contains(q, `health: "healthy"`))
	}
}

func TestSelfStatusWriterEveryStoppedObserverWaitsForTerminalWrite(t *testing.T) {
	engine := &blockedSelfExecutor{entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(engine.releaseWrite)
	lifecycle := NewNodeLifecycle()
	require.NoError(t, lifecycle.MarkReady())
	writer := newSelfStatusWriter(&Identity{ID: "self", Type: NodeTypeBFF, Address: "self:50058"}, lifecycle, engine, testLogger())
	refreshDone := make(chan struct{})
	go func() { defer close(refreshDone); _ = writer.refresh(context.Background()) }()
	awaitSelfSignal(t, engine.entered)
	require.NoError(t, lifecycle.MarkStopped())
	// A delayed earlier observer can see Stopped and win the terminal latch.
	olderObserverDone := make(chan struct{})
	go func() { defer close(olderObserverDone); writer.SyncLifecycle() }()
	awaitSelfSignal(t, engine.canceled)
	stoppedObserverDone := make(chan struct{})
	go func() { defer close(stoppedObserverDone); writer.SyncLifecycle() }()
	// This timeout tests a forbidden early return while the engine is
	// deterministically blocked, not timing-based work completion.
	select {
	case <-stoppedObserverDone:
		t.Fatal("MarkStopped observer returned while another observer still owns terminal persistence")
	case <-time.After(30 * time.Millisecond):
	}
	engine.releaseWrite()
	for _, done := range []chan struct{}{refreshDone, olderObserverDone, stoppedObserverDone} {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("terminal observers did not join")
		}
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	require.Len(t, engine.committed, 1)
	require.Contains(t, engine.committed[0], `health: "stopped"`)
}

func (e *blockedSelfExecutor) releaseWrite() { e.releaseOnce.Do(func() { close(e.release) }) }
func awaitSelfSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for self-writer lifecycle signal")
	}
}

// THE HEARTBEAT CARRIES WHAT THE NODE HEARS (memql#5338). With the bridge's
// report attached, every refresh writes it onto the node's own row -- from the
// REAL bridge, over a real link, so the test cannot pass on a report shape the
// bridge never produces. Without a reporter the write carries no mesh at all.
func TestSelfStatusWriterCarriesTheMeshReport(t *testing.T) {
	engine := &stubExecutor{}
	identity := &Identity{ID: "bff-1", Type: NodeTypeBFF, Address: "bff-1:50062"}
	writer := newSelfStatusWriter(identity, NewNodeLifecycle(), engine, testLogger())
	writer.now = func() time.Time { return time.Date(2026, 9, 22, 10, 0, 0, 0, time.UTC) }

	require.NoError(t, writer.refresh(context.Background()))

	eb := newBridgeFor(t, "bff-1", NodeTypeBFF)
	attachDialedPeer(t, eb.peerManager, "bff-a", NodeTypeBFF)
	eb.ReceiveForward(&nodev1.EventForward{EventId: "e1", Topic: relayTopic, OriginNodeId: "bff-b", Hops: 2}, "bff-a")
	writer.SetMeshReporter(eb.MeshReport)
	require.NoError(t, writer.refresh(context.Background()))

	queries := engine.snapshot()
	require.Len(t, queries, 2)
	require.NotContains(t, queries[0], "mesh", "no reporter, no mesh argument: the stored report stands")
	for _, needle := range []string{`mesh: {`, `"heard":1`, `"receives":true`, `"node":"bff-a"`, `"via":"dialed"`} {
		require.Contains(t, queries[1], needle)
	}
}

// THE HEARTBEAT SAYS WHICH KEYS THE NODE HOLDS, AND WHEN. Every write names them
// by their marks, as they are at that moment, with the time it gives as lastSeen
// beside them. A node that holds none says that too: two empty marks, which is
// not the silence of a node that cannot say.
func TestSelfStatusWriterCarriesTheKeysItHolds(t *testing.T) {
	engine := &stubExecutor{}
	writer := newSelfStatusWriter(&Identity{ID: "bff-1", Type: NodeTypeBFF, Address: "bff-1:50062"}, NewNodeLifecycle(), engine, testLogger())
	writer.now = clockOfMinutes()
	require.NoError(t, writer.refresh(context.Background()))

	var held secret.Marks
	writer.SetKeyReporter(func() secret.Marks { return held })
	require.NoError(t, writer.refresh(context.Background()))
	held = secret.Marks{Seals: "0123456789ab", Opens: "ba9876543210"}
	require.NoError(t, writer.refresh(context.Background()))

	queries := engine.snapshot()
	require.Len(t, queries, 3)
	require.NotContains(t, queries[0], "keys", "no reporter, no keys argument: the stored marks stand")
	require.Contains(t, queries[1], `lastSeen: "2026-09-09T06:01:00Z"`)
	require.Contains(t, queries[1], `keys: {"at":"2026-09-09T06:01:00Z","opens":"","seals":""}`)
	require.Contains(t, queries[2], `lastSeen: "2026-09-09T06:02:00Z"`)
	require.Contains(t, queries[2], `keys: {"at":"2026-09-09T06:02:00Z","opens":"ba9876543210","seals":"0123456789ab"}`)
	for _, query := range queries {
		_, err := langparser.ParseExpression("mutation " + query)
		require.NoError(t, err, "the rendered heartbeat does not parse: %s", query)
	}
}

// clockOfMinutes is a clock that is a minute later each time it is read, so that
// two readings of it cannot pass for one.
func clockOfMinutes() func() time.Time {
	at := time.Date(2026, 9, 9, 5, 59, 0, 0, time.UTC)
	return func() time.Time {
		at = at.Add(time.Minute)
		return at
	}
}

// A NODE SAYS WHAT IT HAS TO SAY IN THE FIRST VERSION OF ITS RECORD. A node that
// starts under a new id finds no record, and makes one: with its report and its
// marks in it, not a heartbeat later. A record one node makes for another has
// neither, because nobody but the node itself knows them.
func TestARecordANodeMakesOfItselfSaysWhatItHearsAndHolds(t *testing.T) {
	noRecord := func(_ int, query string) error {
		if strings.HasPrefix(query, "updateNodeHealth") {
			return fmt.Errorf(`update(): no existing row for concept "v1:cluster:node" id "bff-1" (use insert() to create)`)
		}
		return nil
	}

	own := &scriptedExecutor{errAt: noRecord}
	writer := newSelfStatusWriter(&Identity{ID: "bff-1", Type: NodeTypeBFF, Address: "bff-1:50062"}, NewNodeLifecycle(), own, testLogger())
	writer.now = clockOfMinutes()
	writer.SetMeshReporter(func() MeshReport { return MeshReport{Receives: true, Heard: 7} })
	writer.SetKeyReporter(func() secret.Marks { return secret.Marks{Seals: "0123456789ab"} })
	require.NoError(t, writer.refresh(context.Background()))
	calls := own.snapshot()
	require.Len(t, calls, 2, "the update that finds no record, and the insert: no third write")
	require.True(t, strings.HasPrefix(calls[1], "createNode("), calls[1])
	require.Contains(t, calls[1], `lastSeen: "2026-09-09T06:00:00Z"`)
	require.Contains(t, calls[1], `keys: {"at":"2026-09-09T06:00:00Z","opens":"","seals":"0123456789ab"}`)
	require.Contains(t, calls[1], `mesh: {`)
	require.Contains(t, calls[1], `"heard":7`)

	other := &scriptedExecutor{errAt: noRecord}
	update, err := buildUpdateNodeHealthCall("bff-1", "bff", "bff-1:50062", "offline", "2026-09-22T10:00:30Z", nil)
	require.NoError(t, err)
	require.NoError(t, newTestWriter(other).persistHealthTransition(context.Background(), update, "bff-1", "bff", "bff-1:50062", "offline", "2026-09-22T10:00:30Z"))
	calls = other.snapshot()
	require.Len(t, calls, 2)
	require.True(t, strings.HasPrefix(calls[1], "createNode("), calls[1])
	for _, call := range calls {
		require.NotContains(t, call, "keys")
		require.NotContains(t, call, "mesh")
	}
}
