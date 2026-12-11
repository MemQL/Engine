package node

import (
	"sync"

	"github.com/MemQL/Engine/component/events"
)

// RoutingRule determines how an event should be forwarded to peers.
type RoutingRule struct {
	// Pattern is a glob pattern matched against event topics.
	Pattern string

	// TargetType restricts forwarding to peers of this type.
	// Empty string means broadcast to all connected peers.
	TargetType NodeType

	// Block when true means events matching this pattern should NOT be forwarded.
	Block bool
}

var (
	extraRulesMu sync.Mutex
	extraRules   []RoutingRule
)

// RegisterRoutingRule adds a routing rule from an init() function. Build
// tags on the caller control which binaries include the registration, so
// product code (e.g. a pack's integrations package) can declare its own
// concept patterns without editing the core node package. Order matches
// registration order; block rules still evaluate first across the
// combined set (built-in + registered).
func RegisterRoutingRule(rule RoutingRule) {
	extraRulesMu.Lock()
	defer extraRulesMu.Unlock()
	extraRules = append(extraRules, rule)
}

// defaultRoutingRules returns the effective rule set: the built-ins
// (core infrastructure events) plus any rules registered by product
// plug-ins via RegisterRoutingRule.
//
// Block rules are evaluated first; if any block rule matches, the event
// is not forwarded. Forward rules are evaluated next; if any forward
// rule matches, the event is forwarded. Events that match no rules are
// not forwarded (default-deny).
func defaultRoutingRules() []RoutingRule {
	core := []RoutingRule{
		// Block rules -- these events stay local.
		{Pattern: "automation.#", Block: true},
		{Pattern: "telemetry.#", Block: true},
		{Pattern: "session.#", Block: true},
		{Pattern: "query.#", Block: true},

		// Forward rules -- core/infrastructure events.
		// The "*" before the concept matches any partition segment.
		{Pattern: "graph.node.created.v1:cluster:*", TargetType: ""},
		{Pattern: "graph.node.updated.v1:cluster:*", TargetType: ""},
		{Pattern: "graph.node.deleted.v1:cluster:*", TargetType: ""},
		// Per-user provisioning fan-out: v1:identity:user rows are written
		// by the identity node, but their consumers live on OTHER node
		// types -- the seed materializer's per-user runtime hook
		// (component/memql/seed_materializer.go) materializes perUser seeds,
		// and automations trigger on the same event. Every consumer is
		// content-addressed / create-only (multi-fire safe by contract), so
		// the event broadcasts. Without this rule, per-user provisioning on
		// signup is dead in cluster mode: the event never leaves the
		// identity node.
		{Pattern: "graph.node.created.v1:identity:user", TargetType: ""},
		// Result-cache invalidation forwarding (memql#1970). ONE broadcast
		// rule forwards the dedicated cache-invalidation channel to every
		// node type. Every graph write emits cache.invalidate.<concept> on
		// this separate topic (see MemQLEngine.InvalidateCacheForConcept);
		// ONLY the result-cache evictor subscribes to it (no automations, no
		// other consumers), so forwarding it everywhere has ZERO side
		// effects. A cached read on any replica is evicted purely via this
		// broadcast channel, with zero per-concept routing rules.
		{Pattern: "cache.invalidate.*", TargetType: ""},
		// THE ROLE CATALOG (epic memql#5166). A role is written on whichever
		// replica served the builtin and READ by every gate on every replica:
		// the data-plane capability gate, the row gate's rank ladder,
		// @requiresRank and @requiresCapability all resolve through the
		// catalog these rows build.
		//
		// Without these rules default-deny keeps the event on the writer, and
		// the new role holds its grants there and nothing anywhere else. That
		// presents as a permission that applies to roughly half the requests,
		// with every replica reporting healthy, and it is hard to read,
		// because the person who created the role watches it work on one
		// page and refuse on the next.
		//
		// SAFE TO BROADCAST, checked rather than assumed: no automation in the
		// tree triggers on a v1:rbac:* node event.
		//
		// There is no `deleted` pattern, and the absence is deliberate rather
		// than an oversight: a role is DEACTIVATED, never deleted, so the
		// change arrives as an update. A rule for an event nothing emits is a
		// rule nobody could tell was broken.
		{Pattern: "graph.node.created.v1:rbac:role", TargetType: ""},
		{Pattern: "graph.node.updated.v1:rbac:role", TargetType: ""},
		{Pattern: "graph.node.created.v1:rbac:capability", TargetType: ""},
		{Pattern: "graph.node.updated.v1:rbac:capability", TargetType: ""},
		// Pending invitations and access requests (memql#4542). They are
		// written by the identity node and read by the bff; their whole
		// point is that somebody is waiting for them to change state. Low
		// volume by nature -- each is a human action.
		//
		// SAFE TO BROADCAST, checked rather than assumed: no automation in
		// the tree triggers on either concept. Note the narrowness: these
		// are per-CONCEPT rules, not v1:identity:*, so auth sessions, magic
		// links and audit mechanics stay local exactly as the
		// v1:identity:user rule above intends.
		{Pattern: "graph.node.created.v1:identity:invitation", TargetType: ""},
		{Pattern: "graph.node.updated.v1:identity:invitation", TargetType: ""},
		{Pattern: "graph.node.created.v1:identity:accessRequest", TargetType: ""},
		{Pattern: "graph.node.updated.v1:identity:accessRequest", TargetType: ""},
		// Groups and memberships (epic memql#5165). A group's page and a
		// person's page are LIVE on these: a person placed into a group
		// appears on the group's page without a refresh, and a membership
		// removed disappears from theirs.
		//
		// Both rows are written on whichever node served the caller's
		// stream and read on the node serving the page, which is the
		// "correct on load, frozen after" shape -- default-deny leaves the
		// list right at load and dead afterwards, and nothing reports it.
		//
		// SAFE TO BROADCAST, checked rather than assumed: no automation in
		// the tree triggers on either concept (the account cascade triggers
		// on v1:accounts:account, not on these), and both are human actions
		// at human volume -- somebody placing a colleague in a group, not a
		// per-request record.
		{Pattern: "graph.node.created.v1:identity:group", TargetType: ""},
		{Pattern: "graph.node.updated.v1:identity:group", TargetType: ""},
		{Pattern: "graph.node.created.v1:identity:groupMembership", TargetType: ""},
		{Pattern: "graph.node.updated.v1:identity:groupMembership", TargetType: ""},
		// Live counts of identity rows (memql#4542). A count subscribes to
		// CREATED only -- it shows a count and the most recent few -- so
		// only created is forwarded. An account is created by the identity
		// node; an auditEvent by whichever node made the decision it
		// records.
		//
		// v1:identity:auditEvent is the DECISIONS log, not the mechanics
		// one: memql#4328 split the routine per-request churn out to
		// v1:identity:authActivity ("two orders of magnitude more
		// numerous") specifically so the decisions log stays small enough
		// to read. That split is what makes this rule affordable, and it is
		// why authActivity is a recorded exclusion rather than a sibling
		// rule -- see RoutingExclusions.
		//
		// SAFE TO BROADCAST, checked rather than assumed: no automation in
		// the tree triggers on either concept.
		{Pattern: "graph.node.created.v1:identity:account", TargetType: ""},
		{Pattern: "graph.node.created.v1:identity:auditEvent", TargetType: ""},
		// The client registry (epic memql#4800). An account row is written
		// by whichever bff replica took the operator's create or edit --
		// and by the seed materializer on EVERY node at boot, which is the
		// case that makes this rule load-bearing rather than a nicety: the
		// `self` singleton is materialized by a node nobody's browser is
		// attached to. Read by the account list and the account picker,
		// served by the bff. Without these rules the list is correct on
		// load and frozen after, which is the failure that looks like it is
		// working.
		//
		// Low volume by nature: an account is a company somebody typed in.
		// No delete rule -- nothing hard-deletes an account;
		// archiveClientAccount is an UPDATE -- so a delete rule would
		// forward an event nothing sends.
		{Pattern: "graph.node.created.v1:accounts:account", TargetType: ""},
		{Pattern: "graph.node.updated.v1:accounts:account", TargetType: ""},
	}

	extraRulesMu.Lock()
	defer extraRulesMu.Unlock()
	out := make([]RoutingRule, 0, len(core)+len(extraRules))
	out = append(out, core...)
	out = append(out, extraRules...)
	return out
}

// ForwardDecisionFor reports how an event on topic would be routed under the
// effective rule set: whether it forwards to peers at all, whether it
// broadcasts, and which node type it targets when it does not.
//
// Exported for tests that need to exercise a cross-node hop WITHOUT standing
// up gRPC peers: they drive two in-process nodes through a bridge that applies
// this decision exactly as EventBridge.onLocalEvent does. Without an exported
// view of the decision such a test would have to hard-code "this topic
// forwards", which is the assertion it is supposed to be making.
func ForwardDecisionFor(topic string) (forward bool, broadcast bool, targetType NodeType) {
	d := evaluateRouting(defaultRoutingRules(), topic)
	return d.Forward, d.Broadcast, d.TargetType
}

// routingDecision represents the outcome of evaluating routing rules for an event.
type routingDecision struct {
	Forward    bool
	Broadcast  bool     // true = send to all peers
	TargetType NodeType // if not broadcast, send only to this type
}

// evaluateRouting checks the event topic against routing rules and returns a decision.
func evaluateRouting(rules []RoutingRule, topic string) routingDecision {
	// Check block rules first
	for _, rule := range rules {
		if rule.Block && events.Match(rule.Pattern, topic) {
			return routingDecision{Forward: false}
		}
	}

	// Check forward rules
	for _, rule := range rules {
		if !rule.Block && events.Match(rule.Pattern, topic) {
			return routingDecision{
				Forward:    true,
				Broadcast:  rule.TargetType == "",
				TargetType: rule.TargetType,
			}
		}
	}

	// Default: do not forward
	return routingDecision{Forward: false}
}
