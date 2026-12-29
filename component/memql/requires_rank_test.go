package memql

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth/authtest"
)

// The floor of a call is a role that ranks above 0. Everybody stands at or above any other
// name, whether nothing answers to it, or a role that ranks nothing or less. So a construct
// that asks for one is called by nobody, by itself and inside a query that is built of others.
func TestARankThatEverybodyClearsLetsNobodyCall(t *testing.T) {
	authtest.RolesDecide(t)
	engine := &MemQLEngine{}
	engine.rbacCatalog.Store(buildRbacCatalog(roleNodes(
		roleRow{id: "clerk", slug: "clerk", rank: 10, active: true},
		roleRow{id: "guest", slug: "guest", rank: 0, active: true},
		roleRow{id: "leaver", slug: "leaver", rank: 20, active: false},
		roleRow{id: "screen", slug: "screen", rank: -5, active: true},
	), nil))
	asks := func(caller, floor string) []error {
		return []error{
			engine.refuseBelowRequiredRank(asCaller(caller), &Function{RequiresRank: floor}, "desk.notes"),
			engine.refusePlanBelowRequiredRank(asCaller(caller), &QueryPlan{RequiredRanks: map[string]string{"desk.notes": floor}}),
		}
	}
	callers := []string{"owner", "developer", "admin", "writer", "viewer", "clerk", "guest", "leaver", "screen", "nobody", ""}
	for _, floor := range []string{"screen", "guest", "leaver", "clerks"} {
		for _, caller := range callers {
			for _, err := range asks(caller, floor) {
				require.ErrorContains(t, err, `"desk.notes" declares @requiresRank("`+floor+`"), which names no role that ranks above 0`, "%q asks as %q", floor, caller)
			}
		}
	}
	// A role that does rank above 0 lets in those who stand at it or higher.
	for _, caller := range callers {
		for _, err := range asks(caller, "clerk") {
			switch caller {
			case "guest", "leaver", "screen", "nobody", "":
				require.ErrorContains(t, err, `requires the "clerk" role or above`, caller)
			default:
				require.NoError(t, err, caller)
			}
		}
	}
}
