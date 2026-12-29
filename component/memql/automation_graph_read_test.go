package memql

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

type graphReadSource struct {
	rows  []map[string]any
	err   error
	calls int
}

func (s *graphReadSource) AutomationGraphRows() ([]map[string]any, error) {
	s.calls++
	return s.rows, s.err
}

func TestAutomationGraphRequiresReadOnAutomations(t *testing.T) {
	authtest.RolesDecide(t)
	installSeededCatalog(t)
	e := treeBuiltinEngine(t)
	source := &graphReadSource{rows: []map[string]any{{"name": "recordChange", "stratum": 0}}}
	e.SetAutomationGraphSource(source)
	fn, err := e.functions.Get("automationGraph")
	if err != nil || fn == nil {
		t.Fatalf("load automationGraph: %v", err)
	}
	if fn.RequiresCapability != (CapabilityRequirement{Verb: auth.VerbRead, Resource: "app:cluster/automations"}) {
		t.Fatalf("automationGraph capability = %+v", fn.RequiresCapability)
	}
	for _, role := range []string{"user", "viewer"} {
		rows, err := e.evaluateBuiltinFunctionExpression(asCaller(role), builtinCall("automationGraph"), 0)
		if err == nil || !strings.HasPrefix(err.Error(), CodeCapabilityNotHeld+": ") || !strings.Contains(err.Error(), "app:cluster/automations") || len(rows) != 0 {
			t.Fatalf("%s read = %v, %v; want capability refusal", role, rows, err)
		}
	}
	if source.calls != 0 {
		t.Fatalf("scheduler was queried %d times by callers without access", source.calls)
	}
	for _, role := range []string{"owner", "developer", "admin"} {
		rows, err := e.evaluateBuiltinFunctionExpression(asCaller(role), builtinCall("automationGraph"), 0)
		if err != nil || len(rows) != 1 || rows[0].ID != "recordChange" {
			t.Fatalf("%s read = %v, %v; want scheduler row", role, rows, err)
		}
	}
}

func TestAutomationGraphProjectsSchedulerRowsByName(t *testing.T) {
	rows := []map[string]any{
		{"name": "recordChange", "stratum": 0, "edgesOut": []map[string]any{{"to": "advanceRecord", "concept": "v1:harbor:record", "decided": true}}},
		{"name": " "},
		{"name": "advanceRecord", "stratum": 1, "writes": []string{"v1:harbor:record"}},
	}
	e := &MemQLEngine{}
	e.SetAutomationGraphSource(&graphReadSource{rows: rows})
	nodes, err := e.evaluateAutomationGraphExpression(t.Context())
	if err != nil || len(nodes) != 2 {
		t.Fatalf("graph read = %v, %v; want two named rows", nodes, err)
	}
	for i, index := range []int{2, 0} {
		node := nodes[i]
		want, err := json.Marshal(rows[index])
		if err != nil {
			t.Fatal(err)
		}
		if node.ID != rows[index]["name"] || node.Concept != "v1:platform:automationNode" || node.Type != memorynodes.NodeTypeObject || !bytes.Equal(node.Payload, want) {
			t.Errorf("node %d = %s %s %s %s; want automation node with row %s", i, node.ID, node.Concept, node.Type, node.Payload, want)
		}
	}
}

func TestAutomationGraphDistinguishesUnavailableFromEmpty(t *testing.T) {
	e := &MemQLEngine{}
	if _, err := e.evaluateAutomationGraphExpression(t.Context()); err == nil || !strings.Contains(err.Error(), "scheduler") {
		t.Fatalf("read without scheduler returned %v", err)
	}
	unavailable := errors.New("automation graph unavailable")
	e.SetAutomationGraphSource(&graphReadSource{err: unavailable})
	if _, err := e.evaluateAutomationGraphExpression(t.Context()); !errors.Is(err, unavailable) {
		t.Fatalf("scheduler error = %v, want %v", err, unavailable)
	}
	e.SetAutomationGraphSource(&graphReadSource{})
	if rows, err := e.evaluateAutomationGraphExpression(t.Context()); err != nil || len(rows) != 0 {
		t.Fatalf("ready scheduler with no automations returned %v, %v", rows, err)
	}
}
