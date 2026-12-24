// Package authtest has what the tests of more than one package ask of component/auth.
package authtest

import "github.com/MemQL/Engine/component/auth"

// Node is how a node knows the roles, and which of them a terminal lends to a badge there
// (auth.NoTerminalLends), each by a name that a token may have for it.
type Node struct {
	Catalog auth.CapabilityCatalog // nil: it has not read the roles, and the built-in table answers
	Lent    []string
	NotLent []string
}

// Nodes are one that has not read the roles of its instance, and one that has. Nobody makes a
// role that reaches the owner's, but a catalog takes a rank as a row has it
// (auth.UsableBadgeCeiling), so this one has two that do.
var Nodes = map[string]Node{
	"by the built-in table": {
		Lent:    []string{"developer", "admin", "writer", "reader", unread},
		NotLent: []string{"owner", "Owner", " OWNER "},
	},
	"by a catalog": {
		Catalog: ranked{ranks: map[string]int{"chair": 450, "owner": 400, "co-owner": 400, "first-mate": 399, "user": 100}},
		Lent:    []string{"first-mate", "user", unread},
		NotLent: []string{"owner", "OWNER", " OWNER ", "co-owner", "Chair"},
	},
}

// unread is a role that neither of them knows.
const unread = "support-lead"

// ranked is a catalog that has roles by their rank, and is asked for no more.
type ranked struct {
	auth.CapabilityCatalog
	ranks map[string]int
}

func (r ranked) Rank(slug string) (int, bool) { rank, ok := r.ranks[slug]; return rank, ok }
func (r ranked) Active(string) bool           { return true }
