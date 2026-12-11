package node

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
	nodev1 "github.com/MemQL/Engine/component/node/gen"
)

// fakeReconcileEngine is a scripted reconcileEngine: it answers the two reads
// (staleClusterNodes) from fixed bundles and
// records every retire mutation it is asked to run.
type fakeReconcileEngine struct {
	nodes     []*memqlv1.MemoryNode
	mutations []string
	failNodes bool
}

func (f *fakeReconcileEngine) Execute(_ context.Context, q string) (*memqlengine.ExecuteResult, error) {
	switch {
	case strings.Contains(q, "staleClusterNodes"):
		if f.failNodes {
			return nil, errors.New("node load boom")
		}
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: f.nodes}}, nil
	case strings.Contains(q, "updateNodeHealth"):
		f.mutations = append(f.mutations, q)
		return &memqlengine.ExecuteResult{}, nil
	}
	return &memqlengine.ExecuteResult{}, nil
}

// retiredIDs returns the bare node ids the engine was asked to mark stopped.
func (f *fakeReconcileEngine) retiredIDs(t *testing.T) []string {
	t.Helper()
	var ids []string
	for _, m := range f.mutations {
		if !strings.Contains(m, `"stopped"`) && !strings.Contains(m, `health: "stopped"`) {
			t.Fatalf("mutation is not a stopped transition: %s", m)
		}
		// Pull the id: "<x>" value out of the named-args call for assertion.
		const key = `id: "`
		i := strings.Index(m, key)
		if i < 0 {
			t.Fatalf("mutation has no id: %s", m)
		}
		rest := m[i+len(key):]
		j := strings.IndexByte(rest, '"')
		ids = append(ids, rest[:j])
	}
	return ids
}

type fakeMesh struct{ peers []*PeerEntry }

func (m fakeMesh) AllPeers() []*PeerEntry { return m.peers }

func livePeer(id string, health nodev1.NodeHealthStatus) *PeerEntry {
	return &PeerEntry{Info: &nodev1.PeerInfo{NodeId: id, Health: health}}
}

func nodeRow(t *testing.T, id, health, deploymentId, lastSeen string) *memqlv1.MemoryNode {
	t.Helper()
	fields := map[string]any{
		"nodeType":     "identity",
		"address":      "identity:50051",
		"health":       health,
		"deploymentId": deploymentId,
	}
	if lastSeen != "" {
		fields["lastSeen"] = lastSeen
	}
	p, err := structpb.NewStruct(fields)
	if err != nil {
		t.Fatalf("build node payload: %v", err)
	}
	return &memqlv1.MemoryNode{Id: "_system:v1:cluster:node:" + id, Payload: p}
}

// newTestReconciler wires a reconciler around fakes with a controllable clock.
// It bypasses NewTopologyReconciler (no Component/DB needed) and drives
// reconcile() directly.
func newTestReconciler(eng reconcileEngine, mesh meshMembership, clock *time.Time) *TopologyReconciler {
	return &TopologyReconciler{
		self:        &Identity{ID: "self-node"},
		peers:       mesh,
		engine:      eng,
		grace:       20 * time.Second,
		absentSince: map[string]time.Time{},
		now:         func() time.Time { return *clock },
	}
}

func TestReconcile_LivenessReapHonorsGrace(t *testing.T) {
	start := time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)
	clock := start
	old := start.Add(-10 * time.Minute).Format(time.RFC3339) // lastSeen well past grace
	eng := &fakeReconcileEngine{
		nodes: []*memqlv1.MemoryNode{nodeRow(t, "ghost", "healthy", "deploy-new", old)},
	}
	// ghost is ABSENT from the mesh (empty peer set besides self).
	r := newTestReconciler(eng, fakeMesh{}, &clock)

	// Tick 1: first time absent -> tracked, not yet retired.
	r.reconcile(context.Background())
	if n := len(eng.mutations); n != 0 {
		t.Fatalf("expected no retire before grace elapses, got %d", n)
	}
	if _, tracked := r.absentSince["ghost"]; !tracked {
		t.Fatalf("expected ghost to be tracked as absent")
	}

	// Advance past the grace window and tick again -> retired.
	clock = start.Add(25 * time.Second)
	r.reconcile(context.Background())
	got := eng.retiredIDs(t)
	if len(got) != 1 || got[0] != "ghost" {
		t.Fatalf("expected ghost retired after grace, got %v", got)
	}
	if _, tracked := r.absentSince["ghost"]; tracked {
		t.Fatalf("expected ghost cleared from tracking after retire")
	}
}

func TestReconcile_LivePeerAndSelfNeverReaped(t *testing.T) {
	start := time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)
	clock := start
	old := start.Add(-10 * time.Minute).Format(time.RFC3339)
	eng := &fakeReconcileEngine{
		nodes: []*memqlv1.MemoryNode{
			// present in mesh + stale lastSeen -> must NOT be reaped (mesh wins)
			nodeRow(t, "node-live", "healthy", "deploy-new", old),
			// self -> never reaped even though absent from the peer list
			nodeRow(t, "self-node", "healthy", "deploy-new", old),
		},
	}
	mesh := fakeMesh{peers: []*PeerEntry{livePeer("node-live", nodev1.NodeHealthStatus_NODE_HEALTH_HEALTHY)}}
	r := newTestReconciler(eng, mesh, &clock)

	// Two ticks past the grace window: still nothing retired.
	r.reconcile(context.Background())
	clock = start.Add(30 * time.Second)
	r.reconcile(context.Background())

	if n := len(eng.mutations); n != 0 {
		t.Fatalf("expected no retirements for live peer or self, got %d (%v)", n, eng.mutations)
	}
}

func TestReconcile_FreshlySeenAbsentNodeGuarded(t *testing.T) {
	start := time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)
	clock := start
	// lastSeen only 5s ago: younger than the 20s grace -> the just-registered
	// guard must skip it even though it's absent from the mesh (gossip may not
	// have reached the leader yet).
	recent := start.Add(-5 * time.Second).Format(time.RFC3339)
	eng := &fakeReconcileEngine{
		nodes: []*memqlv1.MemoryNode{nodeRow(t, "newcomer", "healthy", "deploy-new", recent)},
	}
	r := newTestReconciler(eng, fakeMesh{}, &clock)

	r.reconcile(context.Background())
	// Second tick still inside the fresh window (lastSeen 15s old < 20s grace),
	// so the guard must keep skipping it: never tracked, never retired.
	clock = start.Add(10 * time.Second)
	r.reconcile(context.Background())

	if n := len(eng.mutations); n != 0 {
		t.Fatalf("expected freshly-seen absent node to be guarded, got %d retirements", n)
	}
	if _, tracked := r.absentSince["newcomer"]; tracked {
		t.Fatalf("freshly-seen node should not be tracked as absent while within the grace window")
	}
}

func TestReconcile_NodeLoadFailureIsSafe(t *testing.T) {
	clock := time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)
	eng := &fakeReconcileEngine{failNodes: true}
	r := newTestReconciler(eng, fakeMesh{}, &clock)

	r.reconcile(context.Background()) // must not panic, must not write

	if n := len(eng.mutations); n != 0 {
		t.Fatalf("expected no writes when node load fails, got %d", n)
	}
}

func TestEnvDurationSeconds(t *testing.T) {
	def := 3 * time.Second
	t.Setenv("MEMQL_TEST_RECONCILE_X", "")
	if got := envDurationSeconds("MEMQL_TEST_RECONCILE_X", def, nil); got != def {
		t.Fatalf("unset should default: got %v", got)
	}
	t.Setenv("MEMQL_TEST_RECONCILE_X", "7")
	if got := envDurationSeconds("MEMQL_TEST_RECONCILE_X", def, nil); got != 7*time.Second {
		t.Fatalf("valid value should parse: got %v", got)
	}
	t.Setenv("MEMQL_TEST_RECONCILE_X", "0")
	if got := envDurationSeconds("MEMQL_TEST_RECONCILE_X", def, nil); got != def {
		t.Fatalf("non-positive should default: got %v", got)
	}
	t.Setenv("MEMQL_TEST_RECONCILE_X", "garbage")
	if got := envDurationSeconds("MEMQL_TEST_RECONCILE_X", def, nil); got != def {
		t.Fatalf("garbage should default: got %v", got)
	}
}

func TestBareNodeID(t *testing.T) {
	cases := map[string]string{
		"_system:v1:cluster:node:node-a": "node-a",
		"node-b":                         "node-b",
		"":                               "",
	}
	for in, want := range cases {
		if got := bareNodeID(in); got != want {
			t.Fatalf("bareNodeID(%q) = %q, want %q", in, got, want)
		}
	}
}

// The identity node knows its BFF callers, not the whole mesh. On a real
// rollout its elected reaper repeatedly stopped live nodes outside that view. Exercise the production factory and retirement
// path, with a BFF control that must still retire a truly absent node.
func TestTopologyReconcilerAuthorityRequiresFullBFFView(t *testing.T) {
	for _, role := range []NodeType{NodeTypeIdentity, "", NodeTypeBFF} {
		t.Run(string(role), func(t *testing.T) {
			clock := time.Date(2026, 9, 9, 5, 28, 0, 0, time.UTC)
			self := &Identity{ID: "authority", Type: role}
			peers := NewPeerManager(self, testLogger())
			// A narrow endpoint sees only its caller. A BFF additionally sees the
			// whole mesh, and therefore the live node directly.
			peers.Register(&nodev1.PeerInfo{NodeId: "caller-bff", NodeType: string(NodeTypeBFF), Health: nodev1.NodeHealthStatus_NODE_HEALTH_HEALTHY})
			if role == NodeTypeBFF {
				peers.Register(&nodev1.PeerInfo{NodeId: "live-node", NodeType: string(NodeTypeIdentity), Health: nodev1.NodeHealthStatus_NODE_HEALTH_HEALTHY})
			}
			old := clock.Add(-time.Hour).Format(time.RFC3339)
			eng := &fakeReconcileEngine{nodes: []*memqlv1.MemoryNode{nodeRow(t, "live-node", "healthy", "current", old), nodeRow(t, "departed-node", "healthy", "old", old)}}
			r := NewTopologyReconciler(self, peers, eng, nil, testLogger())
			if r != nil {
				r.now = func() time.Time { return clock }
				r.reconcile(context.Background())
				clock = clock.Add(time.Minute)
				r.reconcile(context.Background())
			}
			retired := eng.retiredIDs(t)
			if role != NodeTypeBFF {
				if len(retired) > 0 {
					t.Fatalf("%s's incomplete peer view retired %v", role, retired)
				}
				if r != nil {
					t.Fatal("narrow-view role could enter cluster-wide leader election")
				}
			} else {
				if r == nil {
					t.Fatal("BFF cannot reconcile topology")
				}
				if len(retired) != 1 || retired[0] != "departed-node" {
					t.Fatalf("BFF should retain the live node and retire the departed one; got %v", retired)
				}
			}
		})
	}
	if r := NewTopologyReconciler(nil, nil, nil, nil, testLogger()); r != nil {
		t.Fatal("unknown identity can enter leader election")
	}
}
