package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

const AutomationNodeConcept = "v1:platform:automationNode"

// AutomationGraphSource supplies one static graph row per registered automation.
// The source can share rows between callers. It returns an error until the graph is ready.
type AutomationGraphSource interface {
	AutomationGraphRows() ([]map[string]any, error)
}

// SetAutomationGraphSource connects the answering node's scheduler at startup.
func (e *MemQLEngine) SetAutomationGraphSource(s AutomationGraphSource) {
	e.automationGraphSource = s
}

func (e *MemQLEngine) evaluateAutomationGraphExpression(_ context.Context) ([]memorynodes.MemoryNode, error) {
	if e == nil || e.automationGraphSource == nil {
		return nil, fmt.Errorf("automationGraph: this node runs no automation scheduler, so it has no automation graph to report")
	}
	rows, err := e.automationGraphSource.AutomationGraphRows()
	if err != nil {
		return nil, err
	}
	nodes := make([]memorynodes.MemoryNode, 0, len(rows))
	for _, row := range rows {
		// The row id IS the name: there is one row per registered automation,
		// and a builtin's reply is one id-keyed map, so a row with no name
		// would collapse into the next one that has none.
		name, _ := row["name"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		raw, err := json.Marshal(row)
		if err != nil {
			return nil, fmt.Errorf("automationGraph: %s: %w", name, err)
		}
		nodes = append(nodes, memorynodes.MemoryNode{
			ID:      name,
			Concept: AutomationNodeConcept,
			Type:    memorynodes.NodeTypeObject,
			Payload: raw,
		})
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	return nodes, nil
}
