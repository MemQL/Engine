// Package events provides an in-memory pub/sub event bus for MemQL.
package events

import (
	"strings"
	"time"
)

// Kind represents the type of event being emitted.
//
// A mesh peer receives a kind as its int32 value, so a new kind is appended at
// the end, never inserted.
type Kind int

const (
	// KindUnspecified is the default/zero value.
	KindUnspecified Kind = iota
	// KindTelemetry is for telemetry/metrics events.
	KindTelemetry
	// KindMessage is for general message events.
	KindMessage
	// KindGraphUpdate is a generic graph update event.
	KindGraphUpdate

	// KindNodeCreated is emitted when a graph node is created.
	KindNodeCreated
	// KindNodeDeleted is emitted when a graph node is deleted.
	KindNodeDeleted
	// KindNodeUpdated is emitted when a graph node is updated.
	KindNodeUpdated

	// KindQueryExecuted is emitted after a query completes.
	KindQueryExecuted

	// KindSessionOpened is emitted when a streaming session is opened.
	KindSessionOpened
	// KindSessionClosed is emitted when a streaming session is closed.
	KindSessionClosed

	// KindAutomationStarted is emitted when an automation begins execution.
	KindAutomationStarted
	// KindAutomationCompleted is emitted when an automation completes successfully.
	KindAutomationCompleted
	// KindAutomationFailed is emitted when an automation fails.
	KindAutomationFailed
	// KindAutomationStepStarted is emitted when an automation step begins.
	KindAutomationStepStarted
	// KindAutomationStepCompleted is emitted when an automation step completes successfully.
	KindAutomationStepCompleted
	// KindAutomationStepFailed is emitted when an automation step fails.
	KindAutomationStepFailed

	// KindSystemStartup is emitted when a node completes its bootstrap.
	KindSystemStartup
	// KindSystemShutdown is emitted when a node begins shutting down.
	KindSystemShutdown

	// KindCacheInvalidate is emitted on the dedicated cache-invalidation
	// channel alongside every graph write, carrying the written row's concept
	// so the result-cache evictor can drop dependent cached results on every
	// replica.
	KindCacheInvalidate

	// KindPreconditionMissed is emitted when a first-class automation
	// precondition evaluates false at the start of an automation run, on the
	// dedicated healing.precondition.missed topic. A literal that does not
	// hold on this machine is a precondition that misses here.
	KindPreconditionMissed

	// These transport kinds are emitted only by the Go automation RunRelay.
	// DSL publish/event steps cannot select them. Receivers require the kind
	// as well as the topic before trusting a mesh peer's authority assertion;
	// arbitrary application events may carry the same topic and payload.
	KindAutomationRunRequest
	KindAutomationRunTrace

	// KindSessionAccountChanged is emitted when a person's sign-in session is
	// switched to another account. It names the session, and every node closes
	// that session's open streams (`account_switched`) and drops its cached
	// answer. The subscribers require this kind as well as the topic, which an
	// authored event step cannot mint (steps.mapEventKind), so a DSL publish
	// on the topic closes nobody's stream.
	KindSessionAccountChanged
)

// String returns a human-readable name for the event kind.
func (k Kind) String() string {
	switch k {
	case KindTelemetry:
		return "telemetry"
	case KindMessage:
		return "message"
	case KindGraphUpdate:
		return "graph_update"
	case KindNodeCreated:
		return "node_created"
	case KindNodeDeleted:
		return "node_deleted"
	case KindNodeUpdated:
		return "node_updated"
	case KindQueryExecuted:
		return "query_executed"
	case KindSessionOpened:
		return "session_opened"
	case KindSessionClosed:
		return "session_closed"
	case KindAutomationStarted:
		return "automation_started"
	case KindAutomationCompleted:
		return "automation_completed"
	case KindAutomationFailed:
		return "automation_failed"
	case KindAutomationStepStarted:
		return "automation_step_started"
	case KindAutomationStepCompleted:
		return "automation_step_completed"
	case KindAutomationStepFailed:
		return "automation_step_failed"
	case KindCacheInvalidate:
		return "cache_invalidate"
	case KindPreconditionMissed:
		return "precondition_missed"
	case KindAutomationRunRequest:
		return "automation_run_request"
	case KindAutomationRunTrace:
		return "automation_run_trace"
	case KindSessionAccountChanged:
		return "session_account_changed"
	default:
		return "unspecified"
	}
}

// Topic constants for common event topics.
const (
	// Graph node events
	// TopicGraphNode is the base of the graph.node.<action>.<concept> CDC
	// grammar; the per-action topics below append the action segment. The
	// structured-subscribe composer (GraphSubscriptionPatterns) uses this
	// base + a "*" action wildcard for "all actions".
	TopicGraphNode        = "graph.node"
	TopicGraphNodeCreated = "graph.node.created"
	TopicGraphNodeDeleted = "graph.node.deleted"
	TopicGraphNodeUpdated = "graph.node.updated"

	// Cache invalidation events. A dedicated broadcast channel: every graph
	// write also emits cache.invalidate.<concept> here, ONLY the result-cache
	// evictor subscribes to it, and a single broadcast routing rule forwards
	// it to every node. Keeping eviction off the graph-write topics means
	// forwarding it cannot fire an automation twice.
	TopicCacheInvalidate = "cache.invalidate"

	// Query events
	TopicQueryExecuted = "query.executed"

	// Session events
	TopicSessionOpened = "session.opened"
	TopicSessionClosed = "session.closed"

	// Automation events
	TopicAutomationStarted       = "automation.started"
	TopicAutomationCompleted     = "automation.completed"
	TopicAutomationFailed        = "automation.failed"
	TopicAutomationStepStarted   = "automation.step.started"
	TopicAutomationStepCompleted = "automation.step.completed"
	TopicAutomationStepFailed    = "automation.step.failed"

	// Precondition events. When a first-class automation precondition
	// evaluates false at the start of a run, the executor emits
	// TopicPreconditionMissed. It is its OWN topic, NOT under automation.#:
	// the mesh does not forward automation.# across nodes, so a miss on one
	// replica would be invisible to a subscriber on another. A healing.*
	// forward routing rule makes the miss mesh-consistent.
	TopicPreconditionMissed = "healing.precondition.missed"

	// Session-account broadcast. Switching a session's account emits
	// sessionaccount.changed.<sessionId>; a single broadcast routing rule
	// forwards it to every node.
	//
	// NOT UNDER "session.": the default routing rules BLOCK "session.#" (the
	// stream open/close chatter stays node-local), and a block rule beats a
	// forward rule, so a topic under that prefix would die on the node that
	// published it with every unit test still green.
	TopicSessionAccountChanged = "sessionaccount.changed"

	// System lifecycle events
	TopicSystemStartup  = "system.startup"
	TopicSystemShutdown = "system.shutdown"
)

// Event represents an event that can be published to the event bus.
type Event struct {
	// Topic is the hierarchical topic string (e.g., "graph.node.created.Notes").
	Topic string

	// Kind is the type of event.
	Kind Kind

	// Timestamp is when the event occurred.
	Timestamp time.Time

	// Payload contains event-specific data.
	Payload map[string]any

	// Metadata contains additional context (e.g., actor).
	Metadata map[string]string

	// OriginNodeId is the ID of the node where this event was originally
	// published. Empty string means the event originated locally.
	// Set by the distributed EventBridge when forwarding events from peers.
	OriginNodeId string

	// Partition is the data isolation boundary this event belongs to.
	Partition string

	// Cause is the event's causal lineage -- the automation run that
	// published it, the chain of runs it belongs to, and how deep that chain
	// is (cause.go). The zero value means a
	// root event: nothing published it. Set via WithCause; carried across the
	// mesh hop on typed fields of EventForward and EventPublish, never reset
	// to zero at a node boundary.
	Cause Cause
}

// NewEvent creates a new event with the current timestamp.
func NewEvent(topic string, kind Kind, payload map[string]any) Event {
	return Event{
		Topic:     topic,
		Kind:      kind,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
		Metadata:  make(map[string]string),
	}
}

// WithMetadata returns a copy of the event with additional metadata.
func (e Event) WithMetadata(key, value string) Event {
	if e.Metadata == nil {
		e.Metadata = make(map[string]string)
	}
	e.Metadata[key] = value
	return e
}

// IsRemote returns true if this event was forwarded from another node.
func (e Event) IsRemote() bool {
	return e.OriginNodeId != ""
}

// RowConcept is the concept of the row that this event is about, and whether it is about
// a row at all. The topic says that it is, whatever the payload holds. The concept is
// empty where the payload does not name one.
func (e Event) RowConcept() (concept string, isRow bool) {
	if !strings.HasPrefix(e.Topic, TopicGraphNode+".") {
		return "", false
	}
	concept, _ = e.Payload["concept"].(string)
	return strings.TrimSpace(concept), true
}

// PayloadOmittedFieldsKey is the payload key that marks a thinned row event: a
// graph event too large to broadcast whole, whose largest fields stayed behind
// on the node that wrote the row (component/node, meshMaxEventBytes). It lists
// the fields left out. Only that node's bridge sets it, on the copy it puts on
// the mesh, so the writer's own subscribers never see it.
const PayloadOmittedFieldsKey = "payloadOmittedFields"

// PayloadThinned reports whether this event is a thinned copy of a row event.
//
// A thinned copy is true about the fields it carries and silent about the rest,
// so a reader of it must not treat an absent field as an empty one. The row
// itself is whole, and a read of it answers the missing fields.
func (e Event) PayloadThinned() bool {
	_, thinned := e.Payload[PayloadOmittedFieldsKey]
	return thinned
}

// WithPartition returns a copy of the event with the partition set.
func (e Event) WithPartition(partition string) Event {
	e.Partition = partition
	return e
}

// Clone returns a deep copy of the event.
func (e Event) Clone() Event {
	clone := Event{
		Topic:        e.Topic,
		Kind:         e.Kind,
		Timestamp:    e.Timestamp,
		OriginNodeId: e.OriginNodeId,
		Partition:    e.Partition,
		Cause:        e.Cause.Clone(),
	}

	if e.Payload != nil {
		clone.Payload = make(map[string]any, len(e.Payload))
		for k, v := range e.Payload {
			clone.Payload[k] = v
		}
	}

	if e.Metadata != nil {
		clone.Metadata = make(map[string]string, len(e.Metadata))
		for k, v := range e.Metadata {
			clone.Metadata[k] = v
		}
	}

	return clone
}
