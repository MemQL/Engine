package memql

// rowauthz_across_accounts_db_test.go -- what a mounted folder opens is asked of the instance
// that it is mounted on (rowauthz_across_accounts.go). A node that starts reads the roles of
// that instance from the database.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A role that was made on the instance is a row there and nowhere else. The log names what a
// folder opens to it, by the rank that the row has when the node starts: nothing once the role
// stands among the administrators, or is retired.
func TestWhatAFolderOpensIsReadFromTheRolesInTheDatabase(t *testing.T) {
	instance, _, db, _, _ := twoReplicaEngines(t)
	mountBundle(t, "front", map[string]string{"seeds.memql": invitesSeed("cap-clerk-create-admission", "clerk", "")})
	for _, tc := range []struct {
		name  string
		role  map[string]any
		opens bool
	}{
		{name: "nobody has the role"},
		{"below the administrators", map[string]any{"rank": 150, "active": true}, true},
		{"moved up among them", map[string]any{"rank": 200, "active": true}, false},
		{"moved down again", map[string]any{"rank": 60, "active": true}, true},
		{"retired", map[string]any{"rank": 60, "active": false}, false},
	} {
		if tc.role != nil {
			tc.role["slug"], tc.role["name"] = "clerk", "Clerk"
			seedAuthorityFixture(t, instance, conceptRbacRole, "clerk", tc.role)
		}
		node := newQuietEngineOn(t, db)
		log := listensTo(node)
		require.NoError(t, node.Init(loadedConceptRegistry(t)), tc.name)
		told := log.with("show the rows of one account to people of another")
		if !tc.opens {
			require.Empty(t, told, tc.name)
			continue
		}
		require.Len(t, told, 1, tc.name)
		require.Contains(t, told[0], `shown="`+strings.Join(overInvitations, " in front/seeds.memql, ")+` in front/seeds.memql"`, tc.name)
	}
}
