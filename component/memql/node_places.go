package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// ALL NODES OF AN INSTANCE HAVE TO DECIDE THE SAME WAY who may do what (auth.PlacesEnv). Each
// says how it does in the `mesh` report on its own row, and each looks at what the others say.
// Nobody is refused anything for it: while the setting is being changed the nodes differ for a
// while, one after another.

const (
	conceptClusterNode = "v1:cluster:node"
	// meshPlaces is the field of a node's report that says how it decides, and is not there
	// in one of a version that does not say.
	meshPlaces = "places"
	// nodeIsHeard is for how long a node counts that has said nothing. It reports every minute.
	nodeIsHeard = 3 * time.Minute
	// nodesAnswerWithin is for how long the question about the others may take. Nothing waits
	// for its answer.
	nodesAnswerWithin = 2 * time.Second
)

// SayHowPlacesDecide adds to a node's report how this one decides.
func SayHowPlacesDecide(report map[string]any) {
	report[meshPlaces] = howPlacesDecide(auth.PlacesDecide())
}

func howPlacesDecide(places bool) string {
	if places {
		return "on"
	}
	return "off"
}

// NodesThatDecideDifferently is which nodes that are there say that they decide otherwise
// than this one, sorted. One that does not say is unknown and not among them. This node is
// left to the caller, who knows its id: its own row may be from before it was started again.
func (e *MemQLEngine) NodesThatDecideDifferently(ctx context.Context) ([]string, error) {
	return NodesThatDecideDifferently(ctx, e.authorityReader(ctx))
}

// NodesThatDecideDifferently is the engine's, over a database.
func NodesThatDecideDifferently(ctx context.Context, db bun.IDB) ([]string, error) {
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	ctx, cancel := context.WithTimeout(ctx, nodesAnswerWithin)
	defer cancel()
	var rows []memorynodes.MemoryNode
	if err := db.NewSelect().Model(&rows).DistinctOn("id").
		Where("concept = ?", conceptClusterNode).
		Where(`"createdAt" > ?`, time.Now().Add(-nodeIsHeard)).
		OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
		return nil, fmt.Errorf("read how the other nodes decide: %w", err)
	}
	var differ []string
	for _, row := range rows {
		var node struct {
			Health   string         `json:"health"`
			LastSeen time.Time      `json:"lastSeen"`
			Mesh     map[string]any `json:"mesh"`
		}
		if json.Unmarshal(row.Payload, &node) != nil || node.Health == "stopped" || node.Health == "offline" || time.Since(node.LastSeen) > nodeIsHeard {
			continue
		}
		if says, _ := node.Mesh[meshPlaces].(string); says != "" && says != howPlacesDecide(auth.PlacesDecide()) {
			differ = append(differ, strings.TrimPrefix(row.ID, conceptClusterNode+":"))
		}
	}
	return differ, nil
}
