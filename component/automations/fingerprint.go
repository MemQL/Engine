package automations

import (
	"slices"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/core/id"
)

// fingerprintEngine is the shared engine for automation fingerprinting.
var fingerprintEngine = id.NewUntracked()

// eventFingerprintData projects a triggering event down to the fields that may
// enter the execution's chain head. Returns nil for a schedule/manual run.
//
// # WHAT MUST NOT GO IN HERE, AND WHY (memql#2823 / #2867)
//
// events.Event carries a Timestamp (time.Now().UTC()). It is deliberately NOT
// projected, and this function exists so that omission is a named, testable
// decision instead of four lines inlined in ExecuteWithEvent.
//
// A WALL-CLOCK READING IS AN ACCIDENTAL DISCRIMINATOR, NOT A DESIGNED ONE. It
// differs on every evaluation by construction, so any key containing one is
// unique every time, and that is a CORRECTNESS failure: this value flows into
// ComputeInitialChainHead -> the per-process dedup check AND
// clusterGuard.Claim, the cross-replica gate that stops two replicas running
// the same automation. Add the timestamp and every event-triggered automation
// executes once per replica, silently, on any cluster of more than one
// replica.
//
// The corollary, learned the expensive way: strip clock fields SURGICALLY,
// never with a recursive sweep for clock-shaped keys. `payload` legitimately
// contains business fields like `payload.timestamp` that SHOULD discriminate.
// Dropping a real input from a key is a correctness bug; leaving a clock in
// one is merely a slow one -- that asymmetry, not tidiness, decides the shape.
//
// Pinned by TestEventFingerprintDataExcludesTheWallClock.
func eventFingerprintData(triggeringEvent *events.Event) map[string]any {
	if triggeringEvent == nil {
		return nil
	}
	return map[string]any{
		"topic":   triggeringEvent.Topic,
		"kind":    triggeringEvent.Kind.String(),
		"payload": triggeringEvent.Payload,
	}
}

// chainEventData removes only the graph version clock and keeps the proven read projection.
func chainEventData(ev *events.Event, a *Automation, run events.Cause) map[string]any {
	data := eventFingerprintData(ev)
	if data == nil {
		return nil
	}
	payload := ev.Payload
	if a.Reads != nil {
		payload = map[string]any{}
		for _, key := range a.Reads {
			if value, ok := ev.Payload[key]; ok {
				payload[key] = value
			}
		}
	} else if strings.HasPrefix(ev.Topic, "graph.node.") {
		payload = map[string]any{}
		for key, value := range ev.Payload {
			if key != "createdAt" {
				payload[key] = value
			}
		}
	}
	data["payload"] = payload
	if a.Reads == nil || slices.Contains(a.Reads, "createdBy") {
		if creator := TriggerRow(ev).CreatedBy; creator != "" {
			// Keep the authoritative row creator distinct from authored payload fields.
			data["rowCreatedBy"] = creator
		}
	}
	// Only a descendant whose filter observes the row time may distinguish
	// the event timestamp TriggerRow uses when a graph version time is absent.
	if run.Depth > 1 && a.Trigger != nil && a.Trigger.readsRowCreatedAt {
		if at := TriggerRow(ev).CreatedAt; !at.IsZero() {
			data["rowCreatedAt"] = at.UTC().Format(time.RFC3339Nano)
		}
	}
	data["correlation"] = run.CorrelationId
	return data
}

// ComputeInitialChainHead creates the starting chain state for an execution.
//
// Feeds execution dedup and the cross-replica cluster guard, so it must be a
// pure function of the automation identity plus real inputs. See
// eventFingerprintData above for the wall-clock rule and what it costs to
// break it.
func ComputeInitialChainHead(automationName, triggeredBy string, triggeringEvent map[string]any, inputFingerprint string) string {
	fp := map[string]any{
		"automation":  automationName,
		"triggeredBy": triggeredBy,
	}

	if triggeringEvent != nil {
		if correlation, ok := triggeringEvent["correlation"]; ok {
			fp["correlation"] = correlation
		}
		if at, ok := triggeringEvent["rowCreatedAt"]; ok {
			fp["rowCreatedAt"] = at
		}
		if creator, ok := triggeringEvent["rowCreatedBy"]; ok {
			fp["rowCreatedBy"] = creator
		}
		if topic, ok := triggeringEvent["topic"]; ok {
			fp["eventTopic"] = topic
		}
		// Include canonicalized event payload for dedup
		if payload, ok := triggeringEvent["payload"].(map[string]any); ok {
			fp["eventPayloadFingerprint"] = string(fingerprintEngine.MustFromMap(payload))
		}
	}

	if inputFingerprint != "" {
		fp["inputFingerprint"] = inputFingerprint
	}

	return string(fingerprintEngine.MustFromMap(fp))
}
