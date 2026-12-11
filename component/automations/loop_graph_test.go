package automations

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// fakeSource is a FunctionSource over a literal registry.
type fakeSource struct{ reg Registry }

func (f fakeSource) Registry() Registry { return f.reg }

// graphAutomation compiles one automation and stamps the origin a loader
// stamps, which the graph reports problems under.
func graphAutomation(t *testing.T, src string) *Automation {
	t.Helper()
	a, err := NewLoader(LoaderOptions{}).CompileSource(src, "test")
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, src)
	}
	a.Origin = "test:" + a.Name
	return a
}

func graphAutomations(t *testing.T, srcs ...string) []*Automation {
	t.Helper()
	out := make([]*Automation, 0, len(srcs))
	for _, src := range srcs {
		out = append(out, graphAutomation(t, src))
	}
	return out
}

const thingConcept = "v1:t:thing"

// thingReg is the call graph most cases share.
func thingReg() Registry {
	return Registry{
		"advanceThing": {ConstructKind: ConstructMutation, Concept: thingConcept, Write: &WriteSpec{
			Kind: "update", Fields: map[string]FieldValue{"status": {Arg: "s"}},
		}},
		"finishThing": {ConstructKind: ConstructMutation, Concept: thingConcept, Write: &WriteSpec{
			Kind: "update", Fields: map[string]FieldValue{"status": {Literal: "done", HasLiteral: true}},
		}},
		"createThing": {ConstructKind: ConstructMutation, Concept: thingConcept, Write: &WriteSpec{
			Kind: "insert", NewRow: true, Fields: map[string]FieldValue{"status": {Literal: "new", HasLiteral: true}},
		}},
		"recordOther": {ConstructKind: ConstructMutation, Concept: "v1:t:other", Write: &WriteSpec{Kind: "insert", NewRow: true}},
		"findThing":   {ConstructKind: ConstructQuery},
		"decideThing": {ConstructKind: ConstructLogic, Calls: []string{"findThing", "finishThing"}},
		"sendThing":   {ConstructKind: ConstructBuiltin},
	}
}

func graphNode(t *testing.T, g *LoopGraph, name string) GraphAutomation {
	t.Helper()
	for _, a := range g.Automations {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no automation %q in the graph", name)
	return GraphAutomation{}
}

func graphEdge(g *LoopGraph, from, to string) *GraphEdge {
	for i := range g.Edges {
		if g.Edges[i].From == from && g.Edges[i].To == to {
			return &g.Edges[i]
		}
	}
	return nil
}

// corpusCode is the corpus runner's reading of a refusal's rule id.
var corpusCode = regexp.MustCompile(`\[([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\]\s*$`)

func TestLoopGraph_SelfEdge(t *testing.T) {
	as := graphAutomations(t, `@trigger(event="node.created", concept="v1:t:thing")
automation a {
  args {
    id any
  }
  advance := mutation advanceThing(id: args.id, s: "open")
}`)
	g := BuildLoopGraph(as, fakeSource{thingReg()}, 0)
	e := graphEdge(g, "a", "a")
	if e == nil || !e.Decided || e.Concept != thingConcept || e.Topic != "graph.node.created.v1:t:thing" {
		t.Fatalf("self-edge = %+v, want a decided edge on graph.node.created.v1:t:thing", e)
	}
	if strings.Join(e.Via, ",") != "advanceThing" {
		t.Errorf("via = %v, want [advanceThing]", e.Via)
	}
	if len(g.Cycles) != 1 || strings.Join(g.Cycles[0].Path, " -> ") != "a -> a" || len(g.Cycles[0].PermittedBy) != 0 {
		t.Fatalf("cycles = %+v, want one uncovered a -> a", g.Cycles)
	}
	if len(g.Problems) != 1 {
		t.Fatalf("problems = %+v, want one", g.Problems)
	}
	p := g.Problems[0]
	if p.Code != "loop_cycle" || p.Automation != "a" || p.Origin != "test:a" {
		t.Errorf("problem = %+v, want loop_cycle on a (test:a)", p)
	}
	if !strings.HasPrefix(p.Message, "automation cycle not covered by @loop: a -> a\n") {
		t.Errorf("message does not open with the cycle:\n%s", p.Message)
	}
	if m := corpusCode.FindStringSubmatch(p.Message); m == nil || m[1] != "loop_cycle" {
		t.Errorf("the corpus reads the code %v from:\n%s", m, p.Message)
	}
	if n := graphNode(t, g, "a"); n.Cycle != 0 || strings.Join(n.Writes, ",") != thingConcept {
		t.Errorf("node = %+v, want cycle 0 and writes [%s]", n, thingConcept)
	}
}

func TestLoopGraph_RefutedByKind(t *testing.T) {
	as := graphAutomations(t,
		`@trigger(schedule="0 */5 * * * *")
automation a {
  create := mutation createThing()
}`,
		`@trigger(event="node.updated", concept="v1:t:thing")
automation b {
  args {
    id any
  }
  record := mutation recordOther(id: args.id)
}`)
	g := BuildLoopGraph(as, fakeSource{thingReg()}, 0)
	if e := graphEdge(g, "a", "b"); e != nil {
		t.Fatalf("an insert publishes no graph.node.updated, yet a -> b: %+v", e)
	}
	if len(g.Edges) != 0 || len(g.Problems) != 0 {
		t.Errorf("edges %+v, problems %+v; want none", g.Edges, g.Problems)
	}
}

func TestLoopGraph_RefutedByTheFilter(t *testing.T) {
	as := graphAutomations(t,
		`@trigger(schedule="0 */5 * * * *")
automation a {
  args {
    id any
  }
  finish := mutation finishThing(id: args.id)
}`,
		`@trigger(event="node.created", concept="v1:t:thing")
@filter(row => row.status == "open")
automation b {
  args {
    id any
  }
  record := mutation recordOther(id: args.id)
}`)
	g := BuildLoopGraph(as, fakeSource{thingReg()}, 0)
	if e := graphEdge(g, "a", "b"); e != nil {
		t.Fatalf("finishThing writes status \"done\", which b's filter refuses, yet a -> b: %+v", e)
	}
}

// undecidedPair is a writer passing `s` to advanceThing and a reader whose
// filter reads the status that write sets.
func undecidedPair(t *testing.T, sArg string) []*Automation {
	return graphAutomations(t,
		`@trigger(event="tick.a")
automation a {
  args {
    id any
    x any
  }
  advance := mutation advanceThing(id: args.id, s: `+sArg+`)
}`,
		`@trigger(event="node.created", concept="v1:t:thing")
@filter(row => row.status == "open")
automation b {
  args {
    id any
  }
  record := mutation recordOther(id: args.id)
}`)
}

func TestLoopGraph_Undecided(t *testing.T) {
	g := BuildLoopGraph(undecidedPair(t, "args.x"), fakeSource{thingReg()}, 0)
	e := graphEdge(g, "a", "b")
	if e == nil {
		t.Fatal("an undecided filter must keep the edge")
	}
	if e.Decided {
		t.Errorf("edge %+v is decided; the call site passes an expression for s", e)
	}
	for _, want := range []string{"status", `its @filter row => row.status == "open" could not be decided`, "advanceThing sets status to args.s, known only at run time"} {
		if !strings.Contains(e.Reason, want) {
			t.Errorf("reason does not say %q:\n%s", want, e.Reason)
		}
	}
}

func TestLoopGraph_ResolvedAtTheCallSite(t *testing.T) {
	g := BuildLoopGraph(undecidedPair(t, `"open"`), fakeSource{thingReg()}, 0)
	e := graphEdge(g, "a", "b")
	if e == nil || !e.Decided {
		t.Fatalf("the call site passes s: \"open\", which b's filter holds for: edge = %+v", e)
	}
	if !strings.Contains(e.Reason, `its @filter row => row.status == "open" holds for this write`) {
		t.Errorf("reason = %s", e.Reason)
	}
	// And a literal the filter refuses removes it.
	if e := graphEdge(BuildLoopGraph(undecidedPair(t, `"held"`), fakeSource{thingReg()}, 0), "a", "b"); e != nil {
		t.Errorf("s: \"held\" refutes the filter, yet a -> b: %+v", e)
	}
}

func TestLoopGraph_FirstVersion(t *testing.T) {
	reader := `@trigger(event="node.created", concept="v1:t:thing")
@filter(row => args.firstVersion == true)
automation b {
  args {
    firstVersion bool
    id           any
  }
  record := mutation recordOther(id: args.id)
}`
	updater := `@trigger(event="tick.a")
automation a {
  args {
    id any
  }
  advance := mutation advanceThing(id: args.id, s: "open")
}`
	g := BuildLoopGraph(graphAutomations(t, updater, reader), fakeSource{thingReg()}, 0)
	if e := graphEdge(g, "a", "b"); e != nil {
		t.Fatalf("an update is never a first version, yet a -> b: %+v", e)
	}
	// The control: an insert of a new row is one.
	creator := `@trigger(event="tick.c")
automation c {
  create := mutation createThing()
}`
	g = BuildLoopGraph(graphAutomations(t, creator, reader), fakeSource{thingReg()}, 0)
	if e := graphEdge(g, "c", "b"); e == nil || !e.Decided {
		t.Fatalf("an insert of a new row is its first version: edge = %+v", e)
	}
}

// A filter's `args` binds only the fields the JUDGED automation's args block
// declares (bindEventArgs), and nothing with no block: an undeclared field is
// absent at run time whatever the write sets. So `args.status != "done"`
// fires on a write stamping "done", and that edge must stay; and a
// first-version filter on an automation that does not declare firstVersion
// never fires, so no write reaches it.
//
// A filter reading an undeclared argument is refused at compile now
// (args_undeclared), so from source the case cannot load; the
// automations below are compiled DECLARING the field and then have the
// declaration taken away in Go -- the shape an automation built in Go, which
// never passes the compile check, can still take, and the one the graph must
// still judge correctly.
func TestLoopGraph_UndeclaredArgsReadAbsent(t *testing.T) {
	finisher := `@trigger(event="tick.a")
automation a {
  finish := mutation finishThing()
}`
	reader := func(args string) string {
		return `@trigger(event="node.created", concept="v1:t:thing")
@filter(row => args.status != "done")
automation b {
` + args + `  record := mutation recordOther()
}`
	}
	if _, err := NewLoader(LoaderOptions{}).CompileSource(reader("  args {\n    id any\n  }\n"), "test"); err == nil ||
		!strings.Contains(err.Error(), "[args_undeclared]") {
		t.Fatalf("a filter reading an undeclared args.status compiled; want the args_undeclared refusal, got %v", err)
	}
	undeclare := func(a *Automation, field string) *Automation {
		t.Helper()
		kept := a.Args.Fields[:0]
		for _, f := range a.Args.Fields {
			if f.Name != field {
				kept = append(kept, f)
			}
		}
		a.Args.Fields = kept
		if len(kept) == 0 {
			a.Args = nil
		}
		return a
	}
	for name, args := range map[string]string{
		"no args block":                "  args {\n    status any\n  }\n",
		"an args block without status": "  args {\n    id any\n    status any\n  }\n",
	} {
		b := undeclare(graphAutomation(t, reader(args)), "status")
		g := BuildLoopGraph([]*Automation{graphAutomation(t, finisher), b}, fakeSource{thingReg()}, 0)
		if e := graphEdge(g, "a", "b"); e == nil || !e.Decided {
			t.Errorf("%s: args.status is absent at run time, so != \"done\" holds and b fires: edge = %+v", name, e)
		}
	}
	// The control: declared, args.status is the "done" the write stamps.
	g := BuildLoopGraph(graphAutomations(t, finisher, reader("  args {\n    status any\n  }\n")), fakeSource{thingReg()}, 0)
	if e := graphEdge(g, "a", "b"); e != nil {
		t.Errorf("b declares status, which reads \"done\", yet a -> b: %+v", e)
	}

	creator := `@trigger(event="tick.c")
automation c {
  create := mutation createThing()
}`
	firstOnly := undeclare(graphAutomation(t, `@trigger(event="node.created", concept="v1:t:thing")
@filter(row => args.firstVersion == true)
automation f {
  args {
    id any
    firstVersion any
  }
  record := mutation recordOther(id: args.id)
}`), "firstVersion")
	g = BuildLoopGraph([]*Automation{graphAutomation(t, creator), firstOnly}, fakeSource{thingReg()}, 0)
	if e := graphEdge(g, "c", "f"); e != nil {
		t.Errorf("f does not declare firstVersion, so its filter reads absent and never holds, yet c -> f: %+v", e)
	}
}

// loopSelfCycle is an automation whose own update may fire it again: the
// status it writes is known only at run time.
const loopSelfCycle = `@trigger(event="node.created", concept="v1:t:thing")
@filter(row => row.status != "done")
automation a {
  args {
    id any
    x  any
  }
  advance := mutation advanceThing(id: args.id, s: args.x)
}`

func withLoop(a *Automation) *Automation {
	a.Loop = &LoopConfig{MaxDepth: 3, Until: `row => row.status == "done"`}
	return a
}

func TestLoopGraph_Permitted(t *testing.T) {
	g := BuildLoopGraph([]*Automation{withLoop(graphAutomation(t, loopSelfCycle))}, fakeSource{thingReg()}, 0)
	if len(g.Problems) != 0 {
		t.Fatalf("a @loop covers the cycle, yet: %+v", g.Problems)
	}
	if len(g.Cycles) != 1 || strings.Join(g.Cycles[0].PermittedBy, ",") != "a" {
		t.Fatalf("cycles = %+v, want one permitted by a", g.Cycles)
	}
	if n := graphNode(t, g, "a"); n.Cycle != 0 || n.Loop == nil || n.Loop.MaxDepth != 3 {
		t.Errorf("node = %+v, want cycle 0 carrying the @loop", n)
	}
	// The control: the same automation without the @loop is refused.
	g = BuildLoopGraph([]*Automation{graphAutomation(t, loopSelfCycle)}, fakeSource{thingReg()}, 0)
	if len(g.Problems) != 1 || g.Problems[0].Code != "loop_cycle" {
		t.Fatalf("without @loop the cycle is refused: %+v", g.Problems)
	}
}

// twoCycles is a <-> b and b <-> c, on three concepts.
func twoCycles(t *testing.T) ([]*Automation, Registry) {
	reg := Registry{}
	for _, c := range []string{"one", "two", "three"} {
		reg["update"+strings.ToUpper(c[:1])+c[1:]] = Target{ConstructKind: ConstructMutation, Concept: "v1:t:" + c,
			Write: &WriteSpec{Kind: "update", Fields: map[string]FieldValue{"status": {Arg: "s"}}}}
	}
	as := graphAutomations(t,
		`@trigger(event="node.created", concept="v1:t:one")
@filter(row => row.status != "done")
automation a {
  args {
    id any
    x  any
  }
  toTwo := mutation updateTwo(id: args.id, s: args.x)
}`,
		`@trigger(event="node.created", concept="v1:t:two")
automation b {
  args {
    id any
    x  any
  }
  toOne := mutation updateOne(id: args.id, s: args.x)
  toThree := mutation updateThree(id: args.id, s: args.x)
}`,
		`@trigger(event="node.created", concept="v1:t:three")
@filter(row => row.status != "done")
automation c {
  args {
    id any
    x  any
  }
  toTwo := mutation updateTwo(id: args.id, s: args.x)
}`)
	return as, reg
}

func TestLoopGraph_TwoLoopFreeCyclesOneLoop(t *testing.T) {
	as, reg := twoCycles(t)
	withLoop(as[0]) // a
	g := BuildLoopGraph(as, fakeSource{reg}, 0)
	if len(g.Problems) != 1 {
		t.Fatalf("b <-> c passes through no @loop, so the cycle is refused: %+v", g.Problems)
	}
	p := g.Problems[0]
	if p.Automation != "b" || !strings.HasPrefix(p.Message, "automation cycle not covered by @loop: b -> c -> b\n") {
		t.Errorf("the refusal names the shortest uncovered cycle through b:\n%+v", p)
	}
	if len(g.Cycles) != 1 || strings.Join(g.Cycles[0].Members, ",") != "a,b,c" || len(g.Cycles[0].PermittedBy) != 0 {
		t.Errorf("cycles = %+v, want the one SCC {a, b, c}, not permitted", g.Cycles)
	}
	// The control: a @loop on c too, and every cycle passes through one.
	as, reg = twoCycles(t)
	withLoop(as[0])
	withLoop(as[2])
	g = BuildLoopGraph(as, fakeSource{reg}, 0)
	if len(g.Problems) != 0 || len(g.Cycles) != 1 || strings.Join(g.Cycles[0].PermittedBy, ",") != "a,c" {
		t.Fatalf("with @loop on a and c the SCC is permitted: cycles %+v, problems %+v", g.Cycles, g.Problems)
	}
}

func TestLoopGraph_Strata(t *testing.T) {
	reg := Registry{}
	for _, c := range []string{"one", "two", "three"} {
		reg["create"+strings.ToUpper(c[:1])+c[1:]] = Target{ConstructKind: ConstructMutation, Concept: "v1:t:" + c,
			Write: &WriteSpec{Kind: "insert", NewRow: true}}
	}
	source := `@trigger(event="tick.a")
automation a {
  s := mutation createOne()
}`
	reader := func(name, on, writes string) string {
		return `@trigger(event="node.created", concept="v1:t:` + on + `")
automation ` + name + ` {
  s := mutation ` + writes + `()
}`
	}
	g := BuildLoopGraph(graphAutomations(t, source, reader("b", "one", "createTwo"), reader("c", "two", "createThree")), fakeSource{reg}, 0)
	for name, want := range map[string]int{"a": 0, "b": 1, "c": 2} {
		if got := graphNode(t, g, name).Stratum; got != want {
			t.Errorf("chain: %s is at stratum %d, want %d", name, got, want)
		}
	}
	g = BuildLoopGraph(graphAutomations(t, source, reader("b", "one", "createTwo"), reader("c", "two", "createOne")), fakeSource{reg}, 0)
	if sb, sc := graphNode(t, g, "b").Stratum, graphNode(t, g, "c").Stratum; sb != sc || sb != 1 || graphNode(t, g, "a").Stratum != 0 {
		t.Errorf("an SCC {b, c} shares one stratum after a: a=%d b=%d c=%d", graphNode(t, g, "a").Stratum, sb, sc)
	}
}

func rComputedTopicAutomation(t *testing.T) *Automation {
	t.Helper()
	const stepJSON = `{"id": "s", "type": "event", "event": {"topic": {"$expr": "\"x.\" + args.kind"}, "payload": {"a": 1}}}`
	var step Step
	if err := json.Unmarshal([]byte(stepJSON), &step); err != nil {
		t.Fatalf("unmarshal r's step: %v", err)
	}
	a := &Automation{Name: "r", Trigger: &TriggerConfig{Event: "graph.node.created.v1:t:source2"}, Steps: []*Step{&step}}
	if err := PrepareExpressions(a); err != nil {
		t.Fatalf("PrepareExpressions: %v", err)
	}
	a.Origin = "test:" + a.Name
	return a
}

func TestLoopGraph_TopicEdges(t *testing.T) {
	as := graphAutomations(t,
		`@trigger(event="node.created", concept="v1:t:source")
automation p {
  publish "x.y" {a: 1}
}`,
		`@trigger(event="x.y")
automation q {
  s := mutation recordOther()
}`,
		`@trigger(event="system.startup")
automation s {
  s := mutation recordOther()
}`,
		`@trigger(event="x.z")
@filter(row => row.a == 2)
automation v {
  s := mutation recordOther()
}`,
		`@trigger(event="node.created", concept="v1:t:thing")
automation u {
  s := mutation recordOther()
}`)
	as = append(as, rComputedTopicAutomation(t))
	g := BuildLoopGraph(as, fakeSource{thingReg()}, 0)
	if e := graphEdge(g, "p", "q"); e == nil || !e.Decided || e.Topic != "x.y" {
		t.Errorf("a publish of x.y reaches the automation on x.y: %+v", e)
	}
	for _, to := range []string{"q", "s"} {
		e := graphEdge(g, "r", to)
		if e == nil || e.Decided || e.Topic != "" || !strings.Contains(e.Reason, "known only at run time") {
			t.Errorf("an expression topic reaches every raw-topic automation, undecided: r -> %s = %+v", to, e)
		}
	}
	if e := graphEdge(g, "r", "v"); e != nil {
		t.Errorf("v's filter refuses the payload r publishes whatever the topic, yet r -> v: %+v", e)
	}
	for _, to := range []string{"u", "p", "r"} {
		if e := graphEdge(g, "r", to); e != nil {
			t.Errorf("an expression topic is not a graph write, yet r -> %s: %+v", to, e)
		}
	}
	if pubs := graphNode(t, g, "r").Publishes; strings.Join(pubs, ",") != topicKnownAtRunTime {
		t.Errorf("r publishes %v, want [%s]", pubs, topicKnownAtRunTime)
	}
}

func TestLoopGraph_SubAutomations(t *testing.T) {
	as := graphAutomations(t,
		`@trigger(event="tick.a")
automation a {
  args {
    id any
  }
  s := automation subAdvance(id: args.id)
}`,
		`automation subAdvance {
  args {
    id any
  }
  advance := mutation advanceThing(id: args.id, s: "open")
  recurse := automation subBack(id: args.id)
}`,
		`automation subBack {
  args {
    id any
  }
  again := automation subAdvance(id: args.id)
}`,
		`@trigger(event="node.updated", concept="v1:t:thing")
automation b {
  s := mutation recordOther()
}`)
	g := BuildLoopGraph(as, fakeSource{thingReg()}, 0)
	if w := graphNode(t, g, "a").Writes; strings.Join(w, ",") != thingConcept {
		t.Errorf("a writes %v, want the sub-automation's %s", w, thingConcept)
	}
	e := graphEdge(g, "a", "b")
	if e == nil || strings.Join(e.Via, ",") != "subAdvance,advanceThing" {
		t.Fatalf("a reaches b through its sub-automation's write: %+v", e)
	}
	if !strings.Contains(e.Reason, "through subAdvance -> advanceThing (update)") {
		t.Errorf("reason = %s", e.Reason)
	}
	if e := graphEdge(g, "subBack", "b"); e == nil {
		t.Error("the write a mutually-recursive sub-automation reaches is still its write")
	}
}

func TestLoopGraph_Coverage(t *testing.T) {
	as := graphAutomations(t,
		`@trigger(event="tick.a")
automation a {
  args {
    id any
  }
  find := query findThing(id: args.id)
  advance := mutation advanceThing(id: args.id, s: "open")
  decide := logic decideThing(id: args.id)
  send := builtin sendThing(id: args.id)
  act := action doThing(id: args.id)
  lost := mutation noSuchThing(id: args.id)
  sub := automation subX(id: args.id)
  missing := automation noSuchAutomation(id: args.id)
}`,
		`automation subX {
  args {
    id any
  }
  find := query findThing(id: args.id)
}`)
	g := BuildLoopGraph(as, fakeSource{thingReg()}, 0)
	want := GraphCoverage{Automations: 2, Resolved: 5, Unresolved: 2, Opaque: 2}
	if g.Coverage != want {
		t.Errorf("coverage = %+v, want %+v", g.Coverage, want)
	}
	if o := graphNode(t, g, "a").Opaque; strings.Join(o, ",") != "action doThing,builtin sendThing" {
		t.Errorf("opaque = %v", o)
	}
	// With no function registry every construct call is unresolved: the
	// check did not run, and the coverage says so rather than reading clean.
	g = BuildLoopGraph(as, nil, 0)
	want = GraphCoverage{Automations: 2, Resolved: 1, Unresolved: 7, Opaque: 1}
	if g.Coverage != want {
		t.Errorf("coverage with no registry = %+v, want %+v", g.Coverage, want)
	}
}

const unfilteredRouteRequest = `@trigger(event="node.created", concept="v1:harbor:request")
automation routeRequest {
  args {
    id any
  }
  advance := mutation advanceRequest(requestId: args.id, status: "queued")
  persistRouted := mutation recordRequestEvent(requestId: args.id, kind: "routed", fromStatus: "submitted", note: "routed by submitter role")
}`

func TestLoopGraph_RefusalText(t *testing.T) {
	reg := Registry{
		"requestRouteStatus": {ConstructKind: ConstructLogic},
		"advanceRequest": {ConstructKind: ConstructMutation, Concept: "v1:harbor:request", Write: &WriteSpec{
			Kind: "update", Fields: map[string]FieldValue{"status": {Arg: "status"}, "approvedByUserId": {Arg: "approvedByUserId"}},
		}},
		"recordRequestEvent": {ConstructKind: ConstructMutation, Concept: "v1:harbor:requestEvent", Write: &WriteSpec{Kind: "insert"}},
	}
	as := graphAutomations(t, unfilteredRouteRequest)
	g := BuildLoopGraph(as, fakeSource{reg}, 0)
	want := "automation cycle not covered by @loop: routeRequest -> routeRequest\n" +
		"  routeRequest -> routeRequest: routeRequest writes v1:harbor:request through advanceRequest (update), which publishes graph.node.created.v1:harbor:request, and routeRequest triggers on it with no @filter\n" +
		"  Permit it with @loop(maxDepth=<n>, until=row => <done>) on one automation of the cycle, with its negation in that automation's @filter; or give an automation a @filter this write cannot satisfy -- a trigger for first versions only declares `firstVersion bool` in its args block and filters `@filter(row => args.firstVersion == true)` [loop_cycle]"
	if len(g.Problems) != 1 || g.Problems[0].Message != want {
		t.Fatalf("problems = %+v\nwant the message\n%s", g.Problems, want)
	}

	// An undecided edge ends with what could not be decided, and why.
	as = graphAutomations(t, `@trigger(event="node.created", concept="v1:harbor:request")
@filter(row => row.status == "submitted")
automation routeSubmitted {
  args {
    id     any
    status any
  }
  advance := mutation advanceRequest(requestId: args.id, status: args.status)
}`)
	g = BuildLoopGraph(as, fakeSource{reg}, 0)
	if len(g.Problems) != 1 {
		t.Fatalf("problems = %+v, want one", g.Problems)
	}
	line := strings.Split(g.Problems[0].Message, "\n")[1]
	if suffix := `; its @filter row => row.status == "submitted" could not be decided: advanceRequest sets status to args.status, known only at run time`; !strings.HasSuffix(line, suffix) {
		t.Errorf("the edge line\n%s\ndoes not end\n%s", line, suffix)
	}
}

// A @loop bound outside [1, depthCap] is refused by the graph as by the load.
func TestLoopGraph_LoopBoundOutsideTheCap(t *testing.T) {
	a := withLoop(graphAutomation(t, loopSelfCycle))
	a.Loop.MaxDepth = 17
	g := BuildLoopGraph([]*Automation{a}, fakeSource{thingReg()}, 16)
	var codes []string
	for _, p := range g.Problems {
		codes = append(codes, p.Code)
	}
	if strings.Join(codes, ",") != "loop_max_depth_range" {
		t.Fatalf("problems = %+v, want the one loop_max_depth_range", g.Problems)
	}
	if !strings.HasSuffix(g.Problems[0].Message, "[loop_max_depth_range]") {
		t.Errorf("message = %s", g.Problems[0].Message)
	}
	// No cap, no range check: the load's own prepare step owns it.
	if g := BuildLoopGraph([]*Automation{a}, fakeSource{thingReg()}, 0); len(g.Problems) != 0 {
		t.Errorf("depthCap 0 checks no range: %+v", g.Problems)
	}
}

// Distinct names produce the same graph in every input order.
func TestLoopGraph_Deterministic(t *testing.T) {
	as, reg := twoCycles(t)
	extra := graphAutomations(t, strings.Replace(loopSelfCycle, "automation a {", "automation d {", 1), `@trigger(event="tick.z")
automation z {
  publish "x.y" {}
}`)
	all := append(as, extra...)
	for k, v := range thingReg() {
		reg[k] = v
	}
	render := func(in []*Automation) string {
		b, err := json.Marshal(BuildLoopGraph(in, fakeSource{reg}, 0))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	first := render(all)
	reversed := make([]*Automation, len(all))
	for i, a := range all {
		reversed[len(all)-1-i] = a
	}
	for i := 0; i < 5; i++ {
		if got := render(all); got != first {
			t.Fatalf("run %d built a different graph", i)
		}
	}
	if got := render(reversed); got != first {
		t.Fatalf("the input order changed the graph:\n%s\nvs\n%s", first, got)
	}
}

func TestLoopGraphDisabledCycle(t *testing.T) {
	a := graphAutomation(t, loopSelfCycle)
	disabled := false
	a.Enabled = &disabled
	if g := BuildLoopGraph([]*Automation{a}, fakeSource{thingReg()}, 0); len(g.Problems) != 0 || len(g.Automations) != 0 {
		t.Fatalf("disabled automation is scheduled in graph: %+v", g)
	}
	a.Enabled = nil
	if g := BuildLoopGraph([]*Automation{a}, fakeSource{thingReg()}, 0); len(g.Problems) == 0 {
		t.Fatal("enabled self-cycle was admitted")
	}
}

func TestLoopCoveredMemberDoesNotCoverOthersSelfEdge(t *testing.T) {
	as := graphAutomations(t, `@trigger(event="a")
automation a {
  publish "b" { value: 1 }
}`, `@trigger(event="b")
automation b {
  publish "a" { value: 1 }
  publish "b" { value: 1 }
}`)
	as[0] = withLoop(as[0])
	if g := BuildLoopGraph(as, nil, 0); len(g.Problems) == 0 {
		t.Fatal("b's self edge escaped through a covered SCC member")
	}
}
