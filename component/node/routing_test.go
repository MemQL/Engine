package node

import "testing"

func TestAccessRequestsReachReviewersOnOtherNodes(t *testing.T) {
	for _, action := range []string{"created", "updated"} {
		d := evaluateRouting(defaultRoutingRules(), "graph.node."+action+".v1:identity:accessRequest")
		if !d.Forward || d.TargetType != "" {
			t.Fatalf("%s must broadcast to every node: %+v", action, d)
		}
	}
}

func TestEvaluateRouting_BlockRules(t *testing.T) {
	rules := defaultRoutingRules()

	tests := []struct {
		topic   string
		blocked bool
	}{
		{"automation.started", true},
		{"automation.completed", true},
		{"telemetry.metrics", true},
		{"session.opened", true},
		{"query.executed", true},
		{"graph.node.created.v1:cluster:node", false},
	}

	for _, tt := range tests {
		d := evaluateRouting(rules, tt.topic)
		if tt.blocked && d.Forward {
			t.Errorf("topic %q should be blocked but was forwarded", tt.topic)
		}
		if !tt.blocked && !d.Forward {
			t.Errorf("topic %q should be forwarded but was blocked", tt.topic)
		}
	}
}

// TestEvaluateRouting_UserCreatedBroadcast pins the per-user provisioning
// fan-out: v1:identity:user creation is written on the identity node while
// its consumers (the seed materializer's perUser runtime hook, pack
// provisioning automations) live on carrier nodes. Losing this rule kills
// signup provisioning in cluster mode silently -- the event just never
// leaves identity.
func TestEvaluateRouting_UserCreatedBroadcast(t *testing.T) {
	d := evaluateRouting(defaultRoutingRules(), "graph.node.created.v1:identity:user")
	if !d.Forward || d.TargetType != "" {
		t.Fatalf("graph.node.created.v1:identity:user must broadcast to all node types, got forward=%v target=%q", d.Forward, d.TargetType)
	}
	// Updates and other identity concepts are NOT forwarded by this rule
	// (auth sessions, magic links etc. stay local to their writer).
	for _, topic := range []string{
		"graph.node.updated.v1:identity:user",
		"graph.node.created.v1:identity:authSession",
		"graph.node.created.v1:identity:magiclink",
	} {
		if d := evaluateRouting(defaultRoutingRules(), topic); d.Forward {
			t.Fatalf("topic %q must not be forwarded by the user-created rule", topic)
		}
	}
}

func TestEvaluateRouting_ForwardRules(t *testing.T) {
	rules := defaultRoutingRules()

	tests := []struct {
		topic      string
		forward    bool
		broadcast  bool
		targetType NodeType
	}{
		{"graph.node.created.v1:cluster:node", true, true, ""},
		{"graph.node.updated.v1:cluster:spawnEvent", true, true, ""},
		{"graph.node.created.v1:rbac:role", true, true, ""},
	}

	for _, tt := range tests {
		d := evaluateRouting(rules, tt.topic)
		if d.Forward != tt.forward {
			t.Errorf("topic %q: expected forward=%v, got %v", tt.topic, tt.forward, d.Forward)
		}
		if d.Forward {
			if d.Broadcast != tt.broadcast {
				t.Errorf("topic %q: expected broadcast=%v, got %v", tt.topic, tt.broadcast, d.Broadcast)
			}
			if d.TargetType != tt.targetType {
				t.Errorf("topic %q: expected targetType=%q, got %q", tt.topic, tt.targetType, d.TargetType)
			}
		}
	}
}

func TestRegisterRoutingRule_PluginAdds(t *testing.T) {
	// Verify a product plug-in can add forward rules through
	// RegisterRoutingRule and have them picked up by defaultRoutingRules.
	// Uses a namespace that main never ships so the test stays isolated.
	RegisterRoutingRule(RoutingRule{Pattern: "graph.node.created.v1:testproduct:*", TargetType: ""})

	rules := defaultRoutingRules()
	d := evaluateRouting(rules, "graph.node.created.v1:testproduct:thing")
	if !d.Forward {
		t.Fatalf("registered rule did not take effect: topic should forward")
	}
	if !d.Broadcast {
		t.Fatalf("registered rule should broadcast (TargetType empty)")
	}
}

// TestEvaluateRouting_CacheInvalidateBroadcast pins the cross-node
// correctness guarantee for default-on result caching (epic 5, issue 5.6 /
// memql#1970): the dedicated cache-invalidation channel is forwarded to EVERY
// node by a SINGLE broadcast rule, so a write to ANY concept evicts the
// dependent cached read on sibling replicas. A single-node green test would
// not catch a missing forward -- the eviction is per-Ristretto-per-node.
//
// This SUPERSEDES the 5.5 per-concept graph-write cache rules: eviction no
// longer depends on a routing rule per cached concept. Any concept's
// cache.invalidate event rides the one broadcast rule.
func TestEvaluateRouting_CacheInvalidateBroadcast(t *testing.T) {
	rules := defaultRoutingRules()

	// Arbitrary concepts (including ones with no per-concept rule whatsoever)
	// must all have their cache-invalidation event forwarded cross-node via the
	// single cache.invalidate.* broadcast rule.
	concepts := []string{
		"v1:rbac:role",
		"v1:identity:user",
		"v1:accounts:account",
		"v1:cluster:node",           // arbitrary concept -- broadcast covers it
		"v1:somenamespace:whatever", // even a concept the engine has never seen
	}

	for _, concept := range concepts {
		topic := "cache.invalidate." + concept
		d := evaluateRouting(rules, topic)
		if !d.Forward {
			t.Errorf("cache.invalidate for concept %q must forward cross-node via the broadcast rule, but it does not", concept)
		}
		if !d.Broadcast {
			t.Errorf("cache.invalidate for concept %q must broadcast to all replicas, got targeted %q", concept, d.TargetType)
		}
	}
}

func TestEvaluateRouting_DefaultDeny(t *testing.T) {
	rules := defaultRoutingRules()

	// Topics that match no rules should not be forwarded
	topics := []string{
		"custom.event.something",
		"graph.node.created.v1:unknown:thing",
		"ai.completion.started",
		"tool.called",
	}

	for _, topic := range topics {
		d := evaluateRouting(rules, topic)
		if d.Forward {
			t.Errorf("topic %q should not be forwarded (default deny), but was", topic)
		}
	}
}

func TestEvaluateRouting_BlockTakesPrecedence(t *testing.T) {
	// If both a block and forward rule match, block wins
	rules := []RoutingRule{
		{Pattern: "test.#", Block: true},
		{Pattern: "test.#", TargetType: ""},
	}

	d := evaluateRouting(rules, "test.something")
	if d.Forward {
		t.Error("block rule should take precedence over forward rule")
	}
}
