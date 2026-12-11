package memql

import (
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/memql/baseloader"
	"github.com/MemQL/Engine/component/memql/dslgate"
)

// contract_gates_crossns_boot_test.go -- the cross-namespace-import gate at
// strict boot.
//
// The rule is corpus-level by construction: whether a reference crosses a
// namespace boundary depends on where the referenced name is DECLARED, which
// one file cannot answer. Boot must run it over the whole corpus, or a product
// DSL bundle mounted at MEMQL_DSL_PATH -- which no Go test walks, and which is
// the PRIMARY delivery path -- could carry a cross-namespace violation, boot
// cleanly, and be caught by nothing.
//
// WHY THIS TEST HAS TO EXIST, rather than trusting that the tree is clean. The
// embedded corpus has ZERO cross-namespace violations, so every observation of
// the gate on the real tree is a null result, and a null result cannot tell a
// gate that runs and finds nothing from a gate that does not run. These tests
// supply the corpus that makes the instrument move:
// TestCrossNamespaceImportGateIsRecordedOnTheLoadReport fails against a
// per-file loop, and TestBootContractGatesAdmitACleanCorpus is its control, so
// neither a gate that never fires nor a gate that always fires can pass the
// pair.
//
// It exercises recordContractGateProblems -- the function Init calls -- rather
// than dslgate directly, because what it guards is the entry point boot
// reaches the rule through, not the rule.

// crossNamespaceCorpus is two files: `common` declares a builtin, and
// `catalog` calls it with no `use` naming it. That is the rule's canonical
// violation, and it is invisible to any per-file scan of EITHER file.
func crossNamespaceCorpus() []baseloader.RawFile {
	return []baseloader.RawFile{
		{
			Path:    "common/builtins.memql",
			Content: "builtin trackPresence {\n  x string\n}\n",
		},
		{
			Path: "catalog/automations.memql",
			Content: `automation a {
  s := builtin trackPresence(x: "1")
}
`,
		},
	}
}

// TestCrossNamespaceImportGateIsRecordedOnTheLoadReport: the gate reaches the
// LoadReport, which is what makes strict boot refuse it.
func TestCrossNamespaceImportGateIsRecordedOnTheLoadReport(t *testing.T) {
	report := newLoadReport()

	violations := recordContractGateProblems(report, crossNamespaceCorpus(), nil)

	var found *dslgate.Violation
	for i := range violations {
		if violations[i].Gate == dslgate.GateCrossNamespaceImport {
			found = &violations[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("recordContractGateProblems returned no %s violation over a corpus that "+
			"contains exactly one.\n"+
			"Boot is running the per-file gates only, so a corpus-level rule cannot refuse a "+
			"boot and a MEMQL_DSL_PATH product bundle runs it nowhere.\n"+
			"got: %v", dslgate.GateCrossNamespaceImport, violations)
	}
	if !strings.Contains(found.Detail, "use common.builtins.{ trackPresence }") {
		t.Errorf("violation detail does not name the import that fixes it: %q", found.Detail)
	}

	// The LoadReport half is the half that refuses the boot. A violation the
	// function returns but does not record would log loudly and start anyway.
	if !report.HasProblems() {
		t.Fatal("the violation was returned but not recorded on the LoadReport, so strict boot " +
			"would start the node anyway -- returning it only reaches the log line")
	}
	var skipped bool
	for _, s := range report.Skipped {
		if s.Phase == "contract-gate:"+string(dslgate.GateCrossNamespaceImport) {
			skipped = true
			if s.File != "catalog/automations.memql" {
				t.Errorf("skip attributed to %q, want the REFERENCING file -- attributing a "+
					"cross-namespace violation to the declaring file sends the author to the "+
					"wrong end of the edge", s.File)
			}
		}
	}
	if !skipped {
		t.Errorf("no skip recorded under phase contract-gate:%s; got %+v",
			dslgate.GateCrossNamespaceImport, report.Skipped)
	}
}

// TestBootContractGatesAdmitACleanCorpus is the control for the test above: a
// gate that reported unconditionally would pass that one and be an outage.
//
// Same two files, plus the one import line the rule asks for.
func TestBootContractGatesAdmitACleanCorpus(t *testing.T) {
	report := newLoadReport()
	corpus := crossNamespaceCorpus()
	corpus[1].Content = "use common.builtins.{ trackPresence }\n\n" + corpus[1].Content

	for _, v := range recordContractGateProblems(report, corpus, nil) {
		if v.Gate == dslgate.GateCrossNamespaceImport {
			t.Fatalf("the import is present and the gate still fired: %s", v.String())
		}
	}
	if report.HasProblems() {
		t.Fatalf("a compliant corpus recorded problems: %+v", report.Skipped)
	}
}

// TestBootContractGatesStillRunThePerFileRules pins that the whole-corpus
// entry point still runs the per-file gates.
//
// A retired operator form is per-FILE and needs no corpus at all, so it is the
// cheapest witness that both tiers of rule still run through one call.
func TestBootContractGatesStillRunThePerFileRules(t *testing.T) {
	report := newLoadReport()
	corpus := []baseloader.RawFile{{
		Path: "catalog/queries.memql",
		// The retired `;` is the subject.
		Content: `use catalog.concepts.{ item }

query item listItems {
  filter  row => row.status == "active"; row.ownerUserId == actor.userId
}
`,
	}}

	var sawPerFileGate bool
	for _, v := range recordContractGateProblems(report, corpus, nil) {
		if v.Gate != dslgate.GateCrossNamespaceImport {
			sawPerFileGate = true
		}
	}
	if !sawPerFileGate {
		t.Fatal("no per-file gate fired on a file carrying a retired `;`-AND separator. " +
			"Boot runs every gate through a single ScanFiles call; " +
			"if that call stopped running the per-file rules, this is how it shows up")
	}
}
