//go:build !bff && !identity

package node

// compiledNodeType is the node type an UNTAGGED build runs as, and
// compiledNodeTypeTagged says that it is a DEFAULT rather than a decision --
// which is what lets MEMQL_NODE_TYPE select the type here and nowhere else
// (memql#5115).
//
// The constraint is a DENY list of live node types, and its staleness is
// SILENT in the direction that matters. Retiring a node type without editing
// this line does not make `-tags <retired>` an error; it makes the retired name
// a spelling of this file. That is not hypothetical here: `identity` was once
// missing from it, so it compiled as bff for its whole life (memql#5057,
// memql#5115).
var (
	compiledNodeType       = NodeTypeBFF
	compiledNodeTypeTagged = false
)
