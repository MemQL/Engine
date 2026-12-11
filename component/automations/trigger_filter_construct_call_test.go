package automations

// trigger_filter_construct_call_test.go -- the trigger filters an ordinary
// automation uses load clean (memql#5582).

import (
	"strings"
	"testing"
)

// TestTriggerFilterLoadsWithoutAConstructCall: the node kinds an ordinary
// trigger filter uses -- a function call, a method call, list membership, a
// ternary -- load clean.
func TestTriggerFilterLoadsWithoutAConstructCall(t *testing.T) {
	loader := NewLoader(LoaderOptions{Registry: conditionCheckRegistry(t)})
	for name, filter := range map[string]string{
		"a function call":    `row => lower(row.title) == "x"`,
		"a method call":      `row => row.title.includes("x")`,
		"list membership":    `row => row.priority in [1, 2, 3]`,
		"a ternary":          `row => row.archived ? row.priority > 5 : row.priority < 5`,
		"args, now, config":  `row => row.archived == true && args.limit > 0 && now != nil && config.flag == true`,
		"the shipped filter": `row => row.status == "stored"`,
	} {
		t.Run(name, func(t *testing.T) {
			src := filteredAutomation(conditionTicketID, filter)
			if strings.Contains(filter, "args.limit") {
				// A filter reads the args its automation declares
				// (memql#5426, args_undeclared).
				src = strings.Replace(src, "automation onRow {\n", "automation onRow {\n  args {\n    limit int\n  }\n", 1)
			}
			a, err := loader.compileMemQL(src, "test:onRow")
			if err != nil {
				t.Fatalf("@filter(%s): %v", filter, err)
			}
			if a.Trigger == nil || a.Trigger.FilterLambda == nil {
				t.Fatalf("@filter(%s): the filter was not prepared into a lambda", filter)
			}
		})
	}
}
