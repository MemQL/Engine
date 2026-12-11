package automations

import (
	"testing"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
)

// The account group automations (dsl/accounts/automations.memql) fire on
// writes to v1:accounts:account, and every write to an account publishes
// node.created whatever version it is (executor_mutation.go): unfiltered,
// ensureAccountGroup ran on every version of every account. On production one
// account written 1,439 times in a day started 2,880 runs of this pair.
//
// One property, which no run of the body can show because only the trigger
// evaluates the filter: ensureAccountGroup fires on an account's FIRST version
// only.

func loadedAccountGroupAutomations(t *testing.T) (ensure, refresh *Automation) {
	t.Helper()
	if _, err := memql.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	loaded, err := NewLoader(LoaderOptions{}).LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	for _, a := range loaded {
		switch {
		case a == nil:
		case a.Name == "ensureAccountGroup":
			ensure = a
		case a.Name == "refreshAccountGroup":
			refresh = a
		}
	}
	if ensure == nil || refresh == nil {
		t.Fatalf("the embedded tree loads ensureAccountGroup=%v refreshAccountGroup=%v; both are under test", ensure != nil, refresh != nil)
	}
	return ensure, refresh
}

// accountCreatedEvent is the event executeWrite publishes for one write to an
// account: the stored payload flattened onto the envelope and kept whole under
// `payload`, with firstVersion set after the flatten.
func accountCreatedEvent(id string, firstVersion bool) events.Event {
	payload := map[string]any{"name": "Harbor", "status": "active", "domainStatus": "verifying"}
	flat := map[string]any{
		"id": id, "nodeId": id, "concept": "v1:accounts:account", "nodeType": "node",
		"actor": "user-7", "payload": payload,
	}
	for k, v := range payload {
		flat[k] = v
	}
	flat["firstVersion"] = firstVersion
	ev := events.NewEvent("graph.node.created.v1:accounts:account", events.KindNodeCreated, flat)
	ev.Metadata = map[string]string{"actor": "user-7"}
	return ev
}

func TestEnsureAccountGroupFiresOnTheAccountsFirstVersionOnly(t *testing.T) {
	ensure, _ := loadedAccountGroupAutomations(t)
	if !filterFires(t, ensure, accountCreatedEvent("v1:accounts:account:harbor", true)) {
		t.Error("ensureAccountGroup did not fire for a new account: it would get no group until the next boot backfill")
	}
	if filterFires(t, ensure, accountCreatedEvent("v1:accounts:account:harbor", false)) {
		t.Error("ensureAccountGroup fired for a later version of an account; every write publishes node.created, " +
			"so it would run on every version -- refreshAccountGroup already covers updates")
	}
}

// filterFires decides an event the way the scheduler's subscription does:
// bindEventArgs, then evaluateTriggerFilter.
func filterFires(t *testing.T, a *Automation, ev events.Event) bool {
	t.Helper()
	bound, _, err := bindEventArgs(a, &ev)
	if err != nil {
		t.Fatalf("%s: binding the event's args refused the fire: %v", a.Name, err)
	}
	fires, err := evaluateTriggerFilter(a, &ev, bound)
	if err != nil {
		t.Fatalf("%s: the filter refused to evaluate: %v", a.Name, err)
	}
	return fires
}
