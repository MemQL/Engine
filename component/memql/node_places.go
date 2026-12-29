package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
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
	// meshWaysBack is the field that says that a sign-in at the node ends the ways back
	// (way_back.go). It is not there in one of a version that knows of none.
	meshWaysBack = "waysBack"
	// nodeIsHeard is for how long a node counts that has said nothing. It reports every minute.
	nodeIsHeard = 3 * time.Minute
	// nodesAnswerWithin is for how long the question about the others may take. Nothing waits
	// for its answer.
	nodesAnswerWithin = 2 * time.Second
)

// SayHowPlacesDecide adds to a node's report how this one decides, and that it knows of ways back.
func SayHowPlacesDecide(report map[string]any) {
	report[meshPlaces] = howPlacesDecide(auth.PlacesDecide())
	report[meshWaysBack] = true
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
	nodes, err := nodesThatAreThere(ctx, db)
	if err != nil {
		return nil, err
	}
	var differ []string
	for _, node := range nodes {
		if says, _ := node.Mesh[meshPlaces].(string); says != "" && says != howPlacesDecide(auth.PlacesDecide()) {
			differ = append(differ, node.id)
		}
	}
	return differ, nil
}

// olderSignInNode reports whether a sign-in node is there whose report says that it knows of no
// ways back. One that has not reported yet, in its first minute, is unknown and none.
func olderSignInNode(ctx context.Context, db bun.IDB) (bool, error) {
	nodes, err := nodesThatAreThere(ctx, db)
	return slices.ContainsFunc(nodes, func(node nodeThatIsThere) bool {
		return node.NodeType == "identity" && len(node.Mesh) > 0 && node.Mesh[meshWaysBack] != true
	}), err
}

type nodeThatIsThere struct {
	id       string
	NodeType string         `json:"nodeType"`
	Health   string         `json:"health"`
	LastSeen time.Time      `json:"lastSeen"`
	Mesh     map[string]any `json:"mesh"`
}

// nodesThatAreThere are the nodes that were heard lately, sorted by id.
func nodesThatAreThere(ctx context.Context, db bun.IDB) ([]nodeThatIsThere, error) {
	ctx, cancel := context.WithTimeout(ctx, nodesAnswerWithin)
	defer cancel()
	var rows []memorynodes.MemoryNode
	if err := db.NewSelect().Model(&rows).DistinctOn("id").
		Where("concept = ?", conceptClusterNode).
		Where(`"createdAt" > ?`, time.Now().Add(-nodeIsHeard)).
		OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
		return nil, fmt.Errorf("read what the other nodes say: %w", err)
	}
	var nodes []nodeThatIsThere
	for _, row := range rows {
		var node nodeThatIsThere
		if json.Unmarshal(row.Payload, &node) != nil || node.Health == "stopped" || node.Health == "offline" || time.Since(node.LastSeen) > nodeIsHeard {
			continue
		}
		node.id = strings.TrimPrefix(row.ID, conceptClusterNode+":")
		nodes = append(nodes, node)
	}
	return nodes, nil
}
