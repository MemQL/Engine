package memql

// WHAT THE PROGRAM SHIPS COUNTS AS IT SHIPS IT, UNTIL A ROW SAYS OTHERWISE.
//
// The rows of a new installation are written one by one, in no order, by every
// node at once, and any of them can read in between; a new version of the program
// ships more than the last one wrote; and a sweep of the seeds can fail to write
// one. A role or a right that has no row is not something the cluster has decided:
// one that was retired or switched off has a row, and the row says so.
//
// So a catalog is resolved from the rows together with the program's own seeds.
// It has every role and every right the program ships, whatever is still to be
// written, and beside them all that the rows add or take away. It says which of
// the seeds had no row, for the log (noteCatalogRead).

import (
	"encoding/json"
	"slices"
	"sort"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// completedRbacCatalog resolves the rows read together with what the program
// ships. The counts are of the rows read. swept says that this node's own sweep
// of the seeds was through BEFORE they were.
func (e *MemQLEngine) completedRbacCatalog(roles, capabilities []memorynodes.MemoryNode, swept bool) *rbacCatalog {
	read := buildRbacCatalog(roles, capabilities)
	shippedRoles, shippedCapabilities := e.shippedRbacRows()

	var noRole, noCapability []memorynodes.MemoryNode
	for _, row := range shippedRoles {
		// Asked of the slugs that roles carry as their own: a role somebody made
		// may name this one among its aliases.
		if _, stands := read.names[normalizeCatalogSlug(stringFromAny(rankRowPayload(row)["slug"]))]; !stands {
			noRole = append(noRole, row)
		}
	}
	written := make(map[string]bool, len(capabilities))
	for i := range capabilities {
		written[capabilities[i].ID] = true
	}
	for _, row := range shippedCapabilities {
		// Asked of the rows, whatever they say: a right that was taken away has one.
		if !written[row.ID] {
			noCapability = append(noCapability, row)
		}
	}

	cat := buildRbacCatalog(slices.Concat(noRole, roles), slices.Concat(noCapability, capabilities))
	cat.roleCount, cat.capabilityCount = read.roleCount, read.capabilityCount
	cat.unwrittenRoles, cat.unwrittenCapabilities, cat.swept = rowIds(noRole), rowIds(noCapability), swept
	return cat
}

// shippedRbacRows is what the program ships of the two concepts: its global
// seeds, as the rows the seed materializer writes them as, in the order of their
// ids. Nothing on an engine that has loaded no tree.
func (e *MemQLEngine) shippedRbacRows() (roles, capabilities []memorynodes.MemoryNode) {
	return rbacRowsOf(e.seeds.All())
}

// rbacRowsOf is shippedRbacRows for the seeds it is given.
func rbacRowsOf(seeds []*SeedDefinition) (roles, capabilities []memorynodes.MemoryNode) {
	for _, def := range seeds {
		if def == nil || def.Scope != "global" {
			continue
		}
		// By the bare name, as the materializer has it: a seed is written
		// through create<Concept>, and createRole and createCapability write
		// these two.
		concept, rows := conceptRbacRole, &roles
		switch def.UseConcept {
		case "role":
		case "capability":
			concept, rows = conceptRbacCapability, &capabilities
		default:
			continue
		}
		payload, err := json.Marshal(nestedBlockToMap(def.Body))
		if err != nil {
			continue
		}
		*rows = append(*rows, memorynodes.MemoryNode{
			ID: concept + ":" + BareShortId(def.Body.fields["id"].str), Concept: concept, Payload: payload,
		})
	}
	for _, rows := range [][]memorynodes.MemoryNode{roles, capabilities} {
		sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	}
	return roles, capabilities
}

func rowIds(rows []memorynodes.MemoryNode) []string {
	var ids []string
	for i := range rows {
		ids = append(ids, rows[i].ID)
	}
	return ids
}
