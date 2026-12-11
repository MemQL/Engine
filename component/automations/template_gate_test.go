package automations

import (
	"strings"
	"testing"
)

// TestTemplateIsAThirdWayToBeReachable pins @template's whole reason for
// existing (memql#5048).
//
// validateTriggerWiring refuses an automation with no event trigger and no
// schedule, because one that silently never runs is indistinguishable from
// one that works until the day you need it. A template is reachable -- it is
// invoked by name -- so the gate has to know about the third way in, and this
// is what says so.
func TestTemplateIsAThirdWayToBeReachable(t *testing.T) {
	l := NewLoader(LoaderOptions{})

	if err := l.validateTriggerWiring(&Automation{Name: "t", Template: true}); err != nil {
		t.Fatalf("a @template automation with no trigger was refused: %v", err)
	}
	// The control: WITHOUT the flag, the same automation is refused. Without
	// this, the assertion above could pass because the gate stopped working.
	err := l.validateTriggerWiring(&Automation{Name: "t"})
	if err == nil {
		t.Fatal("an automation with no trigger, no schedule and no @template was ACCEPTED; the gate is not running")
	}
	if !strings.Contains(err.Error(), "nothing can ever run it") {
		t.Errorf("unexpected refusal: %v", err)
	}
}

// TestTemplateMayNotAlsoBeTriggered pins the mirror rule.
//
// A template that also declares a trigger runs BOTH ways -- once per matching
// event and once per call that named it. That is a double execution with side
// effects, and it presents as a template that works.
func TestTemplateMayNotAlsoBeTriggered(t *testing.T) {
	l := NewLoader(LoaderOptions{})

	cases := []struct {
		name string
		auto *Automation
	}{
		{"event trigger", &Automation{Name: "t", Template: true, Trigger: &TriggerConfig{Event: "graph.node.created.v1:harbor:order"}}},
		{"schedule", &Automation{Name: "t", Template: true, Schedule: "0 */10 * * * *"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := l.validateTriggerWiring(tc.auto)
			if err == nil {
				t.Fatal("a @template automation carrying a trigger was accepted; it would run twice")
			}
			if !strings.Contains(err.Error(), "@template") {
				t.Errorf("the refusal does not name @template: %v", err)
			}
		})
	}
}
