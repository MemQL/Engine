package memql

// pinned_domain_coverage_test.go -- coverage of a pinned domain's ambient
// canonicalId path.
//
// A domain whose directory pins another namespace (namespace.pin) resolves
// canonicalId through that pin, and the path counts as covered by one of two
// arms: arm A, a live canonicalId call in the domain's own directory, which
// the loader walks; or arm B, a composition test registered for the pin. The
// rule does not create coverage, it makes the coverage RELATIONSHIP explicit:
// a pinned domain with neither arm is uncovered, which is the risk nobody
// would otherwise notice.

import (
	"strconv"
	"testing"
)

// coveringArm decides which arm covers one pinned domain, and is a PURE
// function of its inputs so the gate's own firing can be tested without
// planting a fixture pin in the real tree.
func coveringArm(domain, pin string, live map[string]int, composition map[string]string) (arm, detail string) {
	if n := live[domain]; n > 0 {
		return "arm A (live corpus call)", strconv.Itoa(n) + " live canonicalId call(s) in dsl/" + domain + "/"
	}
	if name, ok := composition[pin]; ok {
		return "arm B (composition test)", name
	}
	return "", "dsl/" + domain + "/ carries no live canonicalId call, and no composition test is registered for pin " + pin
}

// TestPinnedDomainCoverageGateFires proves the gate is capable of failing.
//
// A gate nobody has watched go red is a gate nobody knows works: an assertion
// that exists but cannot fire looks exactly like one that passes.
func TestPinnedDomainCoverageGateFires(t *testing.T) {
	live := map[string]int{"catalog": 11}
	composition := map[string]string{"cluster": "clusterPinCompositionTest"}

	// One pin, covered by arm B: a composition test is registered for it.
	if arm, _ := coveringArm("deployment", "cluster", live, composition); arm == "" {
		t.Error("a pin with a registered composition test must be covered by arm B")
	}

	// A SECOND pinned domain with neither arm -- no live call in its directory,
	// no composition-test entry for its pin. This is the case the gate exists
	// for, and it must be refused.
	if arm, detail := coveringArm("beta", "gamma", live, composition); arm != "" {
		t.Errorf("a second pinned domain with neither arm must be uncovered, got arm %q (%s)", arm, detail)
	}

	// Each arm alone is sufficient.
	if arm, _ := coveringArm("beta", "gamma", map[string]int{"beta": 1}, composition); arm == "" {
		t.Error("arm A alone must cover a pin")
	}
	if arm, _ := coveringArm("beta", "gamma", live, map[string]string{"gamma": "gammaPinCompositionTest"}); arm == "" {
		t.Error("arm B alone must cover a pin")
	}
}
