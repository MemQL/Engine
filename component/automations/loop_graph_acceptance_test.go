package automations

import "testing"

func TestUnboundedTopicFeedbackIsRefused(t *testing.T) {
	loader := NewLoader(LoaderOptions{})
	a, err := loader.CompileSource(`@trigger(event="queue.ready")
automation announce {
  publish "queue.ready" { value: 1 }
}`, "test")
	if err != nil {
		t.Fatal(err)
	}
	g := BuildLoopGraph([]*Automation{a}, nil, 0)
	if len(g.Problems) != 1 || g.Problems[0].Code != "loop_cycle" {
		t.Fatalf("unbounded self-publish: got problems %+v, want one loop_cycle", g.Problems)
	}
}

func TestSubAutomationLoopUsesTheLastRegisteredDefinition(t *testing.T) {
	a := graphAutomation(t, `@trigger(event="queue.ready")
automation receive {
  send := automation announce()
}`)
	quiet := graphAutomation(t, `automation announce {
  publish "queue.done" { value: 1 }
}`)
	quiet.Origin = "unified:first/automations.memql:announce"
	repeat := graphAutomation(t, `automation announce {
  publish "queue.ready" { value: 1 }
}`)
	repeat.Origin = "unified:second/automations.memql:announce"

	for _, tc := range []struct {
		name      string
		loaded    []*Automation
		wantCycle bool
	}{
		{"last registration repeats", []*Automation{a, quiet, repeat}, true},
		{"last registration finishes", []*Automation{a, repeat, quiet}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			graph := BuildLoopGraph(tc.loaded, nil, 0)
			if edge := graphEdge(graph, "receive", "receive"); (edge != nil) != tc.wantCycle {
				t.Errorf("feedback edge = %+v, want cycle %t", edge, tc.wantCycle)
			}
			if (len(graph.Problems) == 1) != tc.wantCycle {
				t.Errorf("problems = %+v, want cycle %t", graph.Problems, tc.wantCycle)
			}
		})
	}
}
