package memql

import (
	"testing"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/deprecation"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/metrics"
)

// belongs_to_window_test.go -- a concept with no @belongsTo in the deprecation
// window. Inside the window an undeclared mounted concept loads, draws one log
// line, is counted under the rule, and puts NOTHING on the load report. A
// release stamped past the window refuses one per concept; an unstamped build
// never refuses.
//
// These tests move deprecation.Current() and so are never parallel.

// The count is published under the rule on memql_dsl_deprecated_uses_total, one
// per undeclared concept, by a publishing load -- and a load that puts nothing
// on the report.
func TestBelongsToUndeclaredIsCountedUnderTheRule(t *testing.T) {
	concepts := []*memorynodes.Concept{
		{Name: "v1:belongstowindow:zebra"},
		{Name: "v1:belongstowindow:apple"},
		{Name: "v1:belongstowindow:declared", BelongsTo: &langparser.BelongsToDecl{Scope: langparser.BelongsToCluster}},
	}
	before := metrics.DSLDeprecatedUsesValue(deprecation.ConceptBelongsToUndeclared)
	report := newLoadReport()
	recordUndeclaredBelongsTo(report, nil, concepts, "0.32.0", true)
	if got := metrics.DSLDeprecatedUsesValue(deprecation.ConceptBelongsToUndeclared) - before; got != 2 {
		t.Fatalf("counted %v under %s, want 2", got, deprecation.ConceptBelongsToUndeclared)
	}
	if len(report.Skipped) != 0 || len(report.Warnings) != 0 {
		t.Fatalf("inside the window the report carries skips=%v warnings=%v, want none", report.Skipped, report.Warnings)
	}
	// A candidate validation publishes nothing.
	before = metrics.DSLDeprecatedUsesValue(deprecation.ConceptBelongsToUndeclared)
	recordUndeclaredBelongsTo(newLoadReport(), nil, concepts, "0.32.0", false)
	if got := metrics.DSLDeprecatedUsesValue(deprecation.ConceptBelongsToUndeclared) - before; got != 0 {
		t.Fatalf("a load that does not publish counted %v", got)
	}
}
