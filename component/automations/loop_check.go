package automations

// Static loop refusals are loader problems attached to the triggering automation file.

import (
	"fmt"
	"strings"
)

// checkLoops builds the static loop graph over loaded -- reading the
// functions the loader holds, against the concepts it compiles with -- and
// turns each of its problems into a load problem on the file of the
// automation it names.
//
// It passes no depth cap: the load's own prepare step refuses a @loop bound
// outside the cap before an automation reaches the graph.
func (l *Loader) checkLoops(loaded []*Automation) (*LoopGraph, []automationLoadProblem) {
	return l.checkLoopsWith(loaded, l.freshFunctionSource())
}

// checkLoopsWith is checkLoops over the function source a load pass built.
func (l *Loader) checkLoopsWith(loaded []*Automation, source FunctionSource) (*LoopGraph, []automationLoadProblem) {
	g := BuildLoopGraph(loaded, source, 0)
	var out []automationLoadProblem
	for _, p := range g.Problems {
		out = append(out, automationLoadProblem{
			Path:  automationFile(p.Origin, p.Automation),
			Name:  p.Automation,
			Phase: "loops",
			Err:   p.Message,
		})
	}
	return g, out
}

// logLoopCheck logs what the check found: its coverage, every problem, and
// a @loop on an automation in no cycle, which is not a problem -- it still
// bounds the automation at run time -- but is worth a look. A nil graph is a
// check that did not run, and says so.
//
// Log each loader's coverage and diagnostics once, even if its tree is loaded again.
func (l *Loader) logLoopCheck(g *LoopGraph, problems []automationLoadProblem) {
	if l.logger == nil {
		return
	}
	l.loopLogOnce.Do(func() { l.logLoopCheckNow(g, problems) })
}

func (l *Loader) logLoopCheckNow(g *LoopGraph, problems []automationLoadProblem) {
	if g == nil {
		l.logger.Warn("static loop analysis not run: the loader has no function registry", "component", ComponentName)
		return
	}
	l.logger.Info("static loop analysis",
		"component", ComponentName,
		"automations", g.Coverage.Automations,
		"resolvedCalls", g.Coverage.Resolved,
		"unresolvedCalls", g.Coverage.Unresolved,
		"opaqueCalls", g.Coverage.Opaque,
		"edges", len(g.Edges),
		"cycles", len(g.Cycles),
		"problems", len(problems))
	for _, p := range problems {
		l.logger.Warn("static loop analysis: problem",
			"component", ComponentName, "path", p.Path, "automation", p.Name, "problem", p.Err)
	}
	for _, a := range g.Automations {
		if a.Loop != nil && a.Cycle < 0 {
			l.logger.Warn("static loop analysis: @loop on an automation in no cycle; it still bounds the automation at run time",
				"component", ComponentName, "automation", a.Name, "origin", a.Origin)
		}
	}
}

// StaticGraph loads every automation of the tree and builds the static loop
// graph over them: what can publish, trigger and form a cycle. It refuses
// when the loader has no function registry, because a graph built without
// one has no edges and would read as a tree with no cycles.
func (l *Loader) StaticGraph() (*LoopGraph, error) {
	if l.functions == nil {
		return nil, fmt.Errorf("static loop graph: the loader has no function registry (LoaderOptions.Functions), so it cannot see what an automation writes")
	}
	loaded, err := l.LoadAll()
	if err != nil {
		return nil, err
	}
	g, _ := l.checkLoops(loaded)
	return g, nil
}

// automationFile is the file an automation was loaded from: its origin with
// the loader's `unified:` prefix and `:<name>` suffix removed. Any other
// origin is returned as it is.
func automationFile(origin, name string) string {
	rest, ok := strings.CutPrefix(origin, "unified:")
	if !ok {
		return origin
	}
	if file, cut := strings.CutSuffix(rest, ":"+name); cut {
		return file
	}
	return rest
}
