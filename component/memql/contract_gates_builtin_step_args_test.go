package memql

import (
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/memql/baseloader"
)

// The builtin-step gate, both directions.
//
// A gate that never fires passes the control; a gate that always fires passes
// the rule. Only both together say anything -- the standing form of these
// pairs, from contract_gates_subautomation_boot_test.go.
//
// The shape under test: a builtin declared `@args(profile="object")` with an
// EMPTY body, and a scheduled automation calling it `builtin NAME ()`. Every
// file is well-formed on its own, and without the gate the step dies at parse
// on the cron leader on every tick for as long as it is deployed.

// The probe drives the REAL registry, so the builtins named below are ones the
// embedded tree actually declares. A hand-written fixture builtin would have to
// be loaded into a registry first, and a gate answered by a registry built for
// the test is a gate answered by the test. The call is written as the tree
// writes it, a statement bound to a name, which opens no line with `builtin`:
// the gate reads it off the parsed body.
const gateBuiltinStepRealCall = `
@trigger(schedule="0 */2 * * * *")
automation probeScheduled {
  sweep := builtin %s()
}
`

func scanBuiltinStepReal(t *testing.T, builtin string) []string {
	t.Helper()
	report := newLoadReport()
	corpus := []baseloader.RawFile{{
		Path:    "probe/automations.memql",
		Content: strings.Replace(gateBuiltinStepRealCall, "%s", builtin, 1),
	}}
	engine := newParserTestEngine(t)
	recordContractGateProblems(report, corpus, engine.functions)

	var hits []string
	for _, s := range report.Skipped {
		if strings.HasPrefix(s.Phase, "contract-gate:builtin-step-args") {
			hits = append(hits, s.Err)
		}
	}
	return hits
}

// A name this build resolves to no builtin is passed over rather than
// reported: a product bundle at MEMQL_DSL_PATH may call one this tree cannot
// see, and refusing a boot over it would make the gate narrower than the
// resolver it stands in front of.
func TestBuiltinStepGateIsSilentOnABuiltinItCannotSee(t *testing.T) {
	if hits := scanBuiltinStepReal(t, "somethingNoBuildDeclares"); len(hits) != 0 {
		t.Errorf("want no violation for an unknown name, got %v", hits)
	}
}

// The whole embedded tree must be clean, or this gate cannot ship.
func TestBuiltinStepGatePassesOnTheEmbeddedTree(t *testing.T) {
	engine := newParserTestEngine(t)
	report := newLoadReport()
	recordContractGateProblems(report, baseloader.ReadAll(nil), engine.functions)

	for _, s := range report.Skipped {
		if strings.HasPrefix(s.Phase, "contract-gate:builtin-step-args") {
			t.Errorf("%s: %s", s.File, s.Err)
		}
	}
}
