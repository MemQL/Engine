package node

import (
	"strings"

	"github.com/MemQL/Engine/component/events"
)

// CROSS-NODE REACH, as a question anything can ask (memql#4542/#4543).
//
// routing.go answers "does this topic forward" for the event bridge, in
// unexported code the bridge calls on every publish. This file is the
// same answer, exported, plus the other half of the decision that had no
// home at all until now: the concepts the mesh deliberately does NOT
// carry, and why.
//
// # Why the exclusions are code rather than a comment
//
// Default-deny means an unrouted concept is indistinguishable from a
// concept nobody has thought about. Both are silence. The failure that
// produces -- a page that is correct on load and frozen after -- is the
// one that looks like it is working, and it has been found by a human
// more than once (memql#4349, memql#4542).
//
// A recorded exclusion is what makes the two cases different. After
// this file, "not forwarded" is either a decision with a reason attached
// or a gate failure -- and TestRecordedExclusionsStayExcluded, in
// routing_reach_test.go beside this file, is what turns that into a
// build failure rather than a convention.
//
// # What an exclusion is NOT
//
// It is not a to-do, and it is not permission to skip the thinking. An
// exclusion says the mesh should not carry this concept and states the
// cost that decided it. Reversing one is a one-line change with a new
// reason, which is exactly how much ceremony that decision deserves --
// see the v1:identity:user UPDATED entry, which is reversible the moment
// someone is willing to pay for it.

// GraphEventTopic composes the bus topic for a graph row event.
//
// THE ONE PLACE THIS FORMAT IS SPELLED for callers outside the engine's
// publish path. component/memql/concept_resolver.go builds the same
// string when it rewrites @trigger(on=x.created); a second hand-rolled
// fmt.Sprintf in a test or a gate is how a checker comes to assert
// against a topic nothing publishes -- which passes, forever, while
// measuring nothing.
//
// verb is one of "created" / "updated" / "deleted". No validation: a
// caller passing something else gets a topic that matches no rule, which
// is the honest answer rather than a panic in a routing helper.
func GraphEventTopic(verb, conceptId string) string {
	return "graph.node." + strings.TrimSpace(verb) + "." + strings.TrimSpace(conceptId)
}

// ForwardsGraphEvent reports whether an event on this topic is forwarded
// to peers under the EFFECTIVE rule set -- the built-ins plus everything
// registered through RegisterRoutingRule by whichever packages this
// binary compiled in.
//
// It calls the same evaluateRouting the event bridge calls, deliberately.
// A gate that re-implemented the matcher, or compared against a string
// copy of the table, would be asserting about its own copy: the wildcard
// semantics alone (`v1:cluster:*` is an INTRA-segment glob, not a
// segment wildcard, because a concept id contains no dots) are enough to
// make a plausible re-implementation disagree with the real one on
// exactly the rules that matter.
func ForwardsGraphEvent(topic string) bool {
	return evaluateRouting(defaultRoutingRules(), topic).Forward
}

// RoutingExclusion is one concept-and-verb the mesh deliberately does
// not carry.
type RoutingExclusion struct {
	// Pattern is matched against event topics with the same matcher the
	// routing rules use, so `graph.node.*.v1:identity:authActivity` excludes
	// all three verbs and a fully-spelled topic excludes exactly one.
	Pattern string

	// Reason is why. REQUIRED, and the gate fails on an empty one: an
	// exclusion without a why is a hole with paperwork, and the next
	// reader cannot tell it from an oversight that someone silenced.
	Reason string
}

// RoutingExclusions returns the recorded exclusions.
//
// Ordered by how likely a reader is to be looking for them, not
// alphabetically: the judgment calls first, then the volume denials.
func RoutingExclusions() []RoutingExclusion {
	return []RoutingExclusion{
		{
			Pattern: "graph.node.updated.v1:identity:user",
			Reason: "The user row churns on every token refresh -- lastSeenAt moves on " +
				"an ordinary request -- so forwarding its updates turns every " +
				"refresh in the cluster into a mesh-wide broadcast. That is a " +
				"heartbeat amplifier whose volume scales with logged-in users " +
				"times replicas, bought for a list of people that changes when " +
				"somebody's role changes: a few times a year. The list re-seeds " +
				"on navigation, which covers it. CREATED is forwarded and stays " +
				"forwarded -- per-user provisioning depends on it (see the rule " +
				"in routing.go). Decision recorded in memql#4541; " +
				"reversible with one rule and a new reason if a surface ever " +
				"needs live role changes badly enough to pay for it.",
		},
		{
			Pattern: "graph.node.*.v1:identity:authActivity",
			Reason: "The refresh-rotation mechanics log, split out from " +
				"v1:identity:auditEvent by memql#4328 precisely because it is " +
				"'two orders of magnitude more numerous'. Forwarding it would " +
				"undo that split at the mesh layer. auditEvent -- the DECISIONS " +
				"log -- IS forwarded on created; that asymmetry is the whole " +
				"point of there being two concepts.",
		},
	}
}

// ExcludedFromForwarding reports whether a topic is covered by a
// recorded exclusion, and returns the record.
//
// Uses events.Match rather than string equality so a pattern excluding
// all three verbs of a concept is one entry rather than three, matching
// how the forward rules are written.
func ExcludedFromForwarding(topic string) (RoutingExclusion, bool) {
	for _, ex := range RoutingExclusions() {
		if events.Match(ex.Pattern, topic) {
			return ex, true
		}
	}
	return RoutingExclusion{}, false
}
