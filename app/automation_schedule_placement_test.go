package app

import (
	"sync"
	"testing"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/automations"
	"github.com/MemQL/Engine/component/node"
)

const accountNoticesAutomation = "accountNotices"

var placementFixture = sync.OnceValues(func() ([]*automations.Automation, error) {
	return automations.NewLoader(automations.LoaderOptions{}).LoadAll()
})

func placementDefinitions(t *testing.T) []*automations.Automation {
	t.Helper()
	defs, err := placementFixture()
	if err != nil {
		t.Fatal(err)
	}
	return defs
}
func placementsForTest(t *testing.T) []placedSchedule {
	t.Helper()
	p, err := schedulePlacements(placementDefinitions(t))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// placementNodeTypes is every node type the placement can see: the engine's
// two, an app's own, and the empty one of an App no builder set.
var placementNodeTypes = []string{"identity", "bff", "first", ""}

// assertPlacedOnlyOn holds one placed automation to its node type: it fires
// exactly there while that replica holds its own lease, general leadership
// decides every other scheduled automation unchanged, and an absent lease
// never borrows general leadership.
func assertPlacedOnlyOn(t *testing.T, automation, placedOn string) {
	t.Helper()
	for _, nodeType := range placementNodeTypes {
		for _, generalLeader := range []bool{false, true} {
			for _, leaseHeld := range []bool{false, true} {
				leases := map[string]func() bool{automation: func() bool { return leaseHeld }}
				gate := scheduledAutomationGateForNode(nodeType, func() bool { return generalLeader }, leases, placementsForTest(t))
				if got, want := gate(automation), nodeType == placedOn && leaseHeld; got != want {
					t.Fatalf("%s on %q general=%v lease=%v: allowed=%v want=%v", automation, nodeType, generalLeader, leaseHeld, got, want)
				}
				if gate("auditEventRetentionSweep") != generalLeader {
					t.Fatalf("%s's lease changed general cron leadership on %q", automation, nodeType)
				}
			}
		}
	}
	if scheduledAutomationGateForNode(placedOn, func() bool { return true }, nil, placementsForTest(t))(automation) {
		t.Fatalf("%s: an absent dedicated lease must not borrow general leadership", automation)
	}
}

// The account notices (dsl/accounts/automations.memql) are the cluster's work
// on one bff replica at a time, behind their own lease, which no native holder
// shares; every notice is still claimed in the statement that stamps it.
func TestAccountNoticesRunOnlyOnElectedBFF(t *testing.T) {
	assertPlacedOnlyOn(t, accountNoticesAutomation, "bff")
	for _, p := range placementsForTest(t) {
		if p.automation == accountNoticesAutomation && p.scope != "account-notices" {
			t.Fatalf("accountNotices holds lease %q, want account-notices", p.scope)
		}
	}
	if _, native := nativeLeaseScopes["account-notices"]; native {
		t.Fatal("the account notices' lease must not be a native lease scope")
	}
}

// TestALeaseRunsOnlyItsOwnAutomation: the leases are independent, so holding
// one never fires the other placed automation, even where general leadership
// would admit everything.
func TestALeaseRunsOnlyItsOwnAutomation(t *testing.T) {
	placements, err := schedulePlacements([]*automations.Automation{
		{Name: "firstSweep", Schedule: "@hourly", ScheduleNode: "bff"},
		{Name: "secondSweep", Schedule: "@hourly", ScheduleNode: "identity"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ nodeType, held, other string }{
		{"bff", "firstSweep", "secondSweep"},
		{"identity", "secondSweep", "firstSweep"},
	} {
		gate := scheduledAutomationGateForNode(c.nodeType, func() bool { return true },
			map[string]func() bool{c.held: func() bool { return true }}, placements)
		if !gate(c.held) {
			t.Errorf("%s holding its lease did not run %s", c.nodeType, c.held)
		}
		if gate(c.other) {
			t.Errorf("%s holding the %s lease ran %s", c.nodeType, c.held, c.other)
		}
	}
}

func TestOnlyTheirNodeTypesCreateThePlacedLeases(t *testing.T) {
	for _, nodeType := range placementNodeTypes {
		t.Run(nodeType, func(t *testing.T) {
			a := &App{nodeType: node.NodeType(nodeType)}
			leader := automations.NewCronLeader(func() *bun.DB { return nil }, nil)
			gate, err := a.scheduledAutomationGate(leader, placementDefinitions(t))
			if err != nil {
				t.Fatal(err)
			}
			if len(a.Dependencies) != 0 {
				t.Fatalf("%s added %d connection-owning dependencies for placed schedules", nodeType, len(a.Dependencies))
			}
			// Nothing has started the leaders, so no lease is held anywhere.
			if gate(accountNoticesAutomation) {
				t.Fatal("a node with no acquired bff lease must not send the account notices")
			}
		})
	}
}

func TestSchedulePlacementRejectsInvalidContracts(t *testing.T) {
	for _, defs := range [][]*automations.Automation{
		{{Name: "unknown", Schedule: "@hourly", ScheduleNode: "missing"}},
		{{Name: "template", Schedule: "@hourly", ScheduleNode: "bff", Template: true}},
		{{Name: "unscheduled", ScheduleNode: "bff"}},
		{{Name: "one", Schedule: "@hourly", ScheduleNode: "bff", ScheduleLease: "shared"}, {Name: "two", Schedule: "@hourly", ScheduleNode: "identity", ScheduleLease: "shared"}},
	} {
		if _, err := schedulePlacements(defs); err == nil {
			t.Fatalf("accepted invalid placement: %+v", defs)
		}
	}
	got, err := schedulePlacements([]*automations.Automation{{Name: "exampleSweep", Schedule: "@hourly", ScheduleNode: "bff"}})
	if err != nil || len(got) != 1 || got[0].scope != "schedule:exampleSweep" {
		t.Fatalf("default lease: %+v %v", got, err)
	}
}
