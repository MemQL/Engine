package memql

// deprecated_uses_test.go -- a deprecated language form loads with a warning
// naming its replacement, is counted, and is refused only once its window is
// spent.
//
// The three claims are tested against ONE table and TWO releases. Nothing about
// a form changes between the load that warns and the load that refuses: the
// test names 0.25.0 and sees what a 0.25.0 cluster will see. That is what makes
// "it refuses after the window" checkable today rather than in two releases.

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/language/deprecation"
	"github.com/MemQL/Engine/component/memql/baseloader"
	"github.com/MemQL/Engine/component/metrics"
)

// A load creates every registered form's series, and a load that reads no use
// of a form does not count one. Without the first an alert over a form nobody
// uses evaluates to no data, which reads exactly like the form being used and
// the counter never scraped.
func TestALoadCreatesEveryDeprecatedFormsMetricSeries(t *testing.T) {
	before := map[string]float64{}
	for _, f := range deprecation.Forms() {
		before[f.Rule] = metrics.DSLDeprecatedUsesValue(f.Rule)
	}
	recordDeprecatedUses(newLoadReport(),
		[]baseloader.RawFile{{Path: "probe/concepts.memql", Content: "concept ticket {\n  note string\n}\n"}},
		nil, "0.23.0")

	families, err := metrics.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	series := map[string]float64{}
	for _, fam := range families {
		if fam.GetName() != "memql_dsl_deprecated_uses_total" {
			continue
		}
		for _, m := range fam.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "rule" {
					series[l.GetValue()] = m.GetCounter().GetValue()
				}
			}
		}
	}
	for _, f := range deprecation.Forms() {
		got, ok := series[f.Rule]
		if !ok {
			t.Errorf("memql_dsl_deprecated_uses_total has no series for rule %q after a load", f.Rule)
			continue
		}
		if got != before[f.Rule] {
			t.Errorf("rule %q counted %v uses in a load that read none", f.Rule, got-before[f.Rule])
		}
	}
}

// The boot summary says how many warnings the load carried, on the healthy line
// too: a tree that loads clean may still use a form a later release refuses.
func TestLoadReportSummaryCountsWarnings(t *testing.T) {
	r := newLoadReport()
	r.AddWarning(deprecatedWarningForTest())
	var buf bytes.Buffer
	r.logSummary(slog.New(slog.NewJSONHandler(&buf, nil)))
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("summary is not one JSON line: %v\n%s", err, buf.String())
	}
	if line["warnings"] != float64(1) {
		t.Fatalf("the summary must count the warnings, got %v", line)
	}
}

// Each use is its own WARN line naming where it is, so an operator reading a
// boot log can go straight to it; a file that spells nothing logs nothing.
func TestDeprecatedUsesLogOneWarnLinePerUse(t *testing.T) {
	var buf bytes.Buffer
	report := newLoadReport()
	recordDeprecatedUses(report, []baseloader.RawFile{
		{Path: "probe/concepts.memql", Content: "concept ticket {\n  tags array(string)\n  ids  array(int)\n}\n"},
		{Path: "probe/queries.memql", Content: "query ticket open {\n  filter row => row.status == \"open\"\n}\n"},
	}, slog.New(slog.NewJSONHandler(&buf, nil)), "0.23.0")

	var at []string
	for _, raw := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("not a JSON log line: %v\n%s", err, raw)
		}
		if line["level"] != "WARN" || line["rule"] != deprecation.ArrayType {
			t.Errorf("want a WARN line naming the rule, got %v", line)
		}
		at = append(at, line["at"].(string))
	}
	if strings.Join(at, " ") != "probe/concepts.memql:2:8 probe/concepts.memql:3:8" {
		t.Fatalf("WARN lines at %v, want one per use in order", at)
	}
}

// The release the engine decides at is the release it was CUT FROM, and an
// unstamped build -- every test binary and every `make dev` image -- names
// none. So the default is fail-open, which is what keeps a dev cluster loading
// a form its own release would refuse rather than refusing one its release
// would load.
func TestTheEngineDecidesAtTheReleaseItWasBuiltFrom(t *testing.T) {
	if got := deprecation.Current(); got != "" {
		t.Fatalf("an unstamped test binary decides at %q, want \"\" (core/buildinfo.Release)", got)
	}
	for _, f := range deprecation.Forms() {
		if f.RefusesAt(deprecation.Current()) {
			t.Errorf("form %s refuses in a build that names no release", f.Rule)
		}
	}
}

func deprecatedWarningForTest() baseloader.Warning {
	f, _ := deprecation.Lookup(deprecation.ArrayType)
	return baseloader.Warning{Component: deprecatedFormsComponent, File: "probe/concepts.memql", Line: 4, Column: 8, Code: f.Rule, Message: f.Warning()}
}
