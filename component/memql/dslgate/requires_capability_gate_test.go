package dslgate

import "testing"

// `@requiresCapability` as a caller check.
//
// A right over people is held by whoever manages them, so a read of a named
// person's rows that asks for one has said who may ask, as one behind an admin
// floor has (requires_rank_gate_test.go). A right that everybody holds says
// nothing of the kind.

func TestACapabilityOverPeopleSatisfiesTheUserScopeGate(t *testing.T) {
	for _, tc := range []struct {
		preamble string
		says     bool // who may ask
	}{
		{`@requiresCapability("read", "principal")`, true},
		{`@requiresCapability("create", "principal")`, true},
		{`@requiresCapability("update", "principal")`, true},
		{`@requiresCapability("delete", "principal")`, true},
		{`@requiresCapability("create", "admission")`, true},
		{`@requiresCapability("update","principal")`, true},
		{"@actor\n" + `@requiresCapability("update", "principal")`, true},
		{`@requiresCapability("read", "data")`, false},
		{`@requiresCapability("create", "data")`, false},
		{`@requiresCapability("read", "role")`, false},
		{`@requiresCapability("read", "principals")`, false},
		{`@requiresCapability("principal", "read")`, false},
		{`@requiresCapability("", "principal")`, false},
		{`@description("mentions requiresCapability in prose")`, false},
	} {
		src := tc.preamble + `
query identity badgeIdentitiesForUser {
  args {
    userId  string!
  }
  filter  row => row.userId == args.userId
  shape   identitySummary
}
`
		says := true
		for _, v := range ScanFiles([]SourceFile{{Path: "identity/queries.memql", Content: src}}, Options{}) {
			if v.Gate == GateUserScopeSelection {
				says = false
			}
		}
		if says != tc.says {
			t.Errorf("%s: the gate takes it as a caller check: %v, want %v", tc.preamble, says, tc.says)
		}
	}
}
