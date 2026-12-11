package automations

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
)

// loopTree is a one-domain DSL tree holding src as its automations file.
func loopTree(src string) fstest.MapFS {
	line := dslfs.Manifest{Language: languageParser.LanguageVersion, Edition: languageParser.Edition}
	return fstest.MapFS{
		"loopcheck/" + dslfs.ManifestFile: {Data: []byte(line.Render())},
		"loopcheck/automations.memql":     {Data: []byte(src)},
	}
}

// selfUpdating advances the request it fires on, with no filter.
const selfUpdating = `@trigger(event="node.updated", concept="v1:harbor:request")
automation reAdvance {
  args {
    id any
  }
  advance := mutation advanceRequest(requestId: args.id, status: "queued")
}
`

func captureLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

func TestCheckLoops_AProblemOnTheAutomationsFile(t *testing.T) {
	t.Setenv(memql.AllowSkipsEnvVar, "")
	logger, logs := captureLogger()
	l := NewLoader(LoaderOptions{Logger: logger, Functions: loopCheckFunctions(t)})
	loaded, err := l.LoadFromTree(loopTree(selfUpdating))
	// Uncovered cycles refuse the load.
	if err == nil || !strings.Contains(err.Error(), "[loop_cycle]") {
		t.Fatalf("want loop_cycle refusal, got %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("loaded %d automations, want 1", len(loaded))
	}
	if !strings.Contains(logs.String(), "static loop analysis: problem") || !strings.Contains(logs.String(), "[loop_cycle]") {
		t.Errorf("the problem was not logged:\n%s", logs.String())
	}
	// The node's loader re-walks the tree on every LoadByName; the check is
	// logged by its first load only.
	if _, err := l.LoadFromTree(loopTree(selfUpdating)); err == nil {
		t.Fatalf("second load: %v", err)
	}
	if n := strings.Count(logs.String(), "static loop analysis: problem"); n != 1 {
		t.Errorf("the problem was logged %d times over two loads, want once:\n%s", n, logs.String())
	}

	g, problems := l.checkLoops(loaded)
	if len(problems) != 1 {
		t.Fatalf("problems = %+v, want one", problems)
	}
	p := problems[0]
	if p.Path != "loopcheck/automations.memql" || p.Name != "reAdvance" || p.Phase != "loops" {
		t.Errorf("problem = %+v, want loopcheck/automations.memql:reAdvance [loops]", p)
	}
	if !strings.HasPrefix(p.Err, "automation cycle not covered by @loop: reAdvance -> reAdvance") || !strings.HasSuffix(p.Err, "[loop_cycle]") {
		t.Errorf("err = %s", p.Err)
	}
	if g.Coverage.Resolved != 1 || g.Coverage.Unresolved != 0 {
		t.Errorf("coverage = %+v, want the one call resolved", g.Coverage)
	}
	// The strict gate's rendering, which the flip will print at boot.
	if got := formatAutomationProblems(problems); !strings.Contains(got, "loopcheck/automations.memql:reAdvance [loops] automation cycle not covered by @loop") {
		t.Errorf("rendered as:\n%s", got)
	}
}

// Without a function registry the check does not run -- and the load says
// so, rather than reporting a tree with no cycles.
func TestCheckLoops_NotRunWithoutFunctions(t *testing.T) {
	t.Setenv(memql.AllowSkipsEnvVar, "")
	logger, logs := captureLogger()
	l := NewLoader(LoaderOptions{Logger: logger})
	if _, err := l.LoadFromTree(loopTree(selfUpdating)); err != nil {
		t.Fatalf("load: %v", err)
	}
	if !strings.Contains(logs.String(), "static loop analysis not run: the loader has no function registry") {
		t.Errorf("the load did not say the check did not run:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "[loop_cycle]") {
		t.Errorf("a check that did not run reported a problem:\n%s", logs.String())
	}
	if _, err := l.StaticGraph(); err == nil || !strings.Contains(err.Error(), "no function registry") {
		t.Errorf("StaticGraph without a function registry = %v, want a refusal", err)
	}
}

// A @loop on an automation in no cycle is not a problem, but is logged.
func TestCheckLoops_LoopInNoCycleWarns(t *testing.T) {
	logger, logs := captureLogger()
	l := NewLoader(LoaderOptions{Logger: logger, Functions: loopCheckFunctions(t)})
	a := withLoop(graphAutomation(t, `@trigger(event="node.created", concept="v1:harbor:requestEvent")
automation settle {
  args {
    id any
  }
  advance := mutation advanceRequest(requestId: args.id, status: "queued")
}`))
	g, problems := l.checkLoops([]*Automation{a})
	l.logLoopCheck(g, problems)
	if len(problems) != 0 {
		t.Fatalf("problems = %+v, want none", problems)
	}
	if !strings.Contains(logs.String(), "@loop on an automation in no cycle") {
		t.Errorf("the lone @loop was not logged:\n%s", logs.String())
	}
}

func TestAutomationFile(t *testing.T) {
	for origin, want := range map[string]string{
		"unified:harbor/automations.memql:routeRequest":     "harbor/automations.memql",
		"unified:harbor:v2/automations.memql:onItemCreated": "harbor:v2/automations.memql",
		"test:mine": "test:mine",
	} {
		name := origin[strings.LastIndex(origin, ":")+1:]
		if got := automationFile(origin, name); got != want {
			t.Errorf("automationFile(%q) = %q, want %q", origin, got, want)
		}
	}
}

func loopCheckFunctions(t *testing.T) *memql.FunctionRegistry {
	t.Helper()
	fns := newTestFunctionRegistry()
	err := fns.Upsert(&memql.Function{
		Name:         "advanceRequest",
		Origin:       "unified:harbor/mutations.memql",
		FunctionKind: "mutation",
		BoundConcept: "v1:harbor:request",
		Enabled:      true,
		MutationTemplate: &memql.FunctionMutationTemplate{
			Kind: "update", Concept: "v1:harbor:request",
			PayloadTemplate: map[string]any{"status": "queued"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return fns
}
