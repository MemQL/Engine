package memql

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// A row that a builtin hands back names its maker as one does that is read from
// the store: alone, inside a larger statement, and in one that goes by the maker.
func TestARowThatABuiltinHandsBackNamesItsMakerToWhoeverIsTold(t *testing.T) {
	authtest.RolesDecide(t)
	open := registerProbeConcept(t, "v1:makersprobe:forEverybody", &langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic})
	own := registerProbeConcept(t, "v1:makersprobe:ones", &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"})
	for _, tc := range []struct {
		role auth.Role
		told bool
	}{
		{auth.RoleOwner, true}, {auth.RoleDeveloper, true}, {auth.RoleAdmin, true}, {auth.RoleWriter, false}, {auth.RoleReader, false},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			ctx := rankActorCtx("ben", tc.role)
			var handed []memorynodes.MemoryNode
			for _, kind := range []string{open, own} {
				row := rowOf(t, kind, kind+":one", map[string]any{"ownerUserId": "ben"})
				row.CreatedBy = "ann"
				handed = append(handed, row)
			}
			named := map[string]string{own + ":one": "ann", open + ":one": ""}
			if tc.told {
				named[open+":one"] = "ann"
			}
			makers := func(set map[string]memorynodes.MemoryNode) map[string]string {
				out := map[string]string{}
				for id, row := range set {
					out[id] = row.CreatedBy
				}
				return out
			}
			require.Equal(t, named, makers(nodesToMap(filterRowAuthzBuiltinNodes(ctx, handed))))
			require.Equal(t, "ann", handed[0].CreatedBy, "what the builtin holds stays as it was")
			require.Equal(t, named, makers(filterRowAuthzSet(ctx, nodesToMap(handed))))
			if !tc.told {
				delete(named, open+":one")
			}
			require.Equal(t, named, makers(filterRowAuthzSet(contextAskingWhoMade(ctx), nodesToMap(handed))))
		})
	}
}
