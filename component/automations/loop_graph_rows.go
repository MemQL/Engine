package automations

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/MemQL/Engine/component/language/ast"
)

// LoopGraphRows returns a stable row for each automation. Empty lists encode as [];
// optional properties appear only when the definition supplies them.
func LoopGraphRows(g *LoopGraph) []map[string]any {
	if g == nil {
		return []map[string]any{}
	}
	edgesFrom := map[string][]GraphEdge{}
	for _, e := range g.Edges {
		edgesFrom[e.From] = append(edgesFrom[e.From], e)
	}
	problems := map[string]string{}
	for _, p := range g.Problems {
		// One problem per automation reads cleanly; a second is the same
		// cycle named from another place, and the first says what to do.
		if _, seen := problems[p.Automation]; !seen {
			problems[p.Automation] = p.Message
		}
	}

	out := make([]map[string]any, 0, len(g.Automations))
	for _, a := range g.Automations {
		row := map[string]any{
			"name":      a.Name,
			"stratum":   a.Stratum,
			"template":  a.Template,
			"writes":    stringList(a.Writes),
			"publishes": stringList(a.Publishes),
			"opaque":    stringList(a.Opaque),
			"edgesOut":  edgeRows(edgesFrom[a.Name]),
		}
		if a.Trigger != "" {
			row["trigger"] = a.Trigger
			// The pair a sentence is built from ("an update to request"),
			// put back through the declared inverse of the fold that made
			// the topic, so no client parses a topic to describe one.
			if kind, concept, ok := ast.SplitTriggerTopic(a.Trigger); ok {
				row["triggerKind"] = kind
				if concept != "" {
					row["triggerConcept"] = concept
				}
			}
		}
		if a.Schedule != "" {
			row["schedule"] = a.Schedule
		}
		if a.Filter != "" {
			row["triggerFilter"] = a.Filter
		}
		if a.Loop != nil {
			row["loop"] = map[string]any{"maxDepth": a.Loop.MaxDepth, "until": a.Loop.Until}
		}
		if a.Mode != nil {
			mode := map[string]any{"kind": a.Mode.Kind}
			// 0 is "the default" for queued and parallel (ModeConfig), which
			// is a different statement from a max of 0, so it is left out.
			if a.Mode.Max > 0 {
				mode["max"] = a.Mode.Max
			}
			row["mode"] = mode
		}
		if a.Cycle >= 0 && a.Cycle < len(g.Cycles) {
			row["cycle"] = cycleRow(g.Cycles[a.Cycle])
		}
		if p, ok := problems[a.Name]; ok {
			row["problem"] = p
		}
		if file := automationFile(a.Origin, a.Name); file != "" {
			row["origin"] = file
		}
		out = append(out, row)
	}
	return out
}

// edgeRows is one automation's outgoing edges, by target, then concept, then
// topic, so a re-read draws the same curves in the same order.
func edgeRows(edges []GraphEdge) []map[string]any {
	sorted := append([]GraphEdge(nil), edges...)
	sort.SliceStable(sorted, func(i, j int) bool {
		p, q := sorted[i], sorted[j]
		if p.To != q.To {
			return p.To < q.To
		}
		if p.Concept != q.Concept {
			return p.Concept < q.Concept
		}
		return p.Topic < q.Topic
	})
	out := make([]map[string]any, 0, len(sorted))
	for _, e := range sorted {
		out = append(out, map[string]any{
			"to":      e.To,
			"concept": e.Concept,
			"topic":   e.Topic,
			"via":     stringList(e.Via),
			"decided": e.Decided,
			"reason":  e.Reason,
		})
	}
	return out
}

// cycleRow is one strongly connected component that holds a cycle. `permitted`
// is said outright rather than left to be inferred from an empty permittedBy:
// operator break-glass can load a refused cycle, and the page must distinguish
// it from an explicitly bounded cycle.
func cycleRow(c GraphCycle) map[string]any {
	members := append([]string(nil), c.Members...)
	sort.Strings(members)
	permittedBy := append([]string(nil), c.PermittedBy...)
	sort.Strings(permittedBy)
	return map[string]any{
		"members":     stringList(members),
		"permittedBy": stringList(permittedBy),
		"path":        stringList(c.Path),
		"permitted":   len(c.PermittedBy) > 0,
	}
}

// stringList is in, never nil, so it marshals as [] rather than null.
func stringList(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// ---------------------------------------------------------------------------
// The scheduler's rows
// ---------------------------------------------------------------------------

// The two reasons there is no graph to serve. Each is an ERROR rather than an
// empty list, because an empty list is an answer -- "this node loaded no
// automations" -- and neither of these is that.
var (
	errGraphNotRegistered = errors.New("automation graph: this node's scheduler has not registered its automations yet; read again in a moment")
	errGraphNoFunctions   = errors.New("automation graph: loader has no function registry")
)

// setGraphAutomations publishes the batch only after the scheduler has loaded it.
// A failed load also releases Ready waiters, but never publishes a graph.
func (s *Scheduler) setGraphAutomations(automations []*Automation) {
	read := sync.OnceValues(func() ([]map[string]any, error) {
		if s.loader == nil || s.loader.functions == nil {
			return nil, errGraphNoFunctions
		}
		var enabled []*Automation
		names := make(map[string]bool)
		for _, a := range automations {
			if !a.IsEnabled() {
				continue
			}
			// Public row IDs and edge endpoints use names. More than one
			// enabled definition under a name cannot be represented.
			if names[a.Name] {
				return nil, fmt.Errorf("automation graph: multiple enabled definitions use the name %q", a.Name)
			}
			names[a.Name] = true
			enabled = append(enabled, a)
		}
		g := BuildLoopGraph(enabled, s.loader.freshFunctionSource(), 0)
		return LoopGraphRows(g), nil
	})
	s.mu.Lock()
	s.graphRows = read
	s.mu.Unlock()
}

// AutomationGraphRows returns the graph for this scheduler's last successful
// registration. The rows are shared across reads and must be treated as immutable.
func (s *Scheduler) AutomationGraphRows() ([]map[string]any, error) {
	select {
	case <-s.readyCh:
	default:
		return nil, errGraphNotRegistered
	}
	s.mu.RLock()
	read := s.graphRows
	s.mu.RUnlock()
	if read == nil {
		return nil, errGraphNotRegistered
	}
	return read()
}
