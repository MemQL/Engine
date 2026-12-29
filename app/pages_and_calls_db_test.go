package app

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/sdk/go/client"
)

// A CALL DECIDES BY THE ROWS THERE ARE, wherever a page goes on.
//
// A client goes on with a page by sending the place where the last one ended. The place is
// about the statement it is sent with. What a call reads to decide something starts at the
// first row, so a call decides the same with it and without, also where it stands in a
// page beside other rows.
func TestACallDecidesTheSameWhereverAPageGoesOn(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	group := func(name string) string {
		return fmt.Sprint(replyOf(t, n.owner.overTheStream(t, rendered("builtin", "groupCreate", map[string]any{"name": name, "accountId": "self"})))["groupId"])
	}
	team := group("Team")
	group("Another")
	asked := func(statement, cursor string) *client.PageResult {
		ctx, cancel := context.WithTimeout(context.Background(), 3*patient)
		defer cancel()
		page, err := n.admin.queries.ExecutePaginated(ctx, statement, cursor)
		require.NoError(t, err, statement)
		require.NotEmpty(t, page.Rows, statement)
		return page
	}
	behindTheNewest := asked(`paginate(concept=="v1:identity:group", 1)`, "").NextCursor
	require.NotEmpty(t, behindTheNewest, "the page has no place where it goes on")
	replyOf(t, n.owner.overTheStream(t, rendered("builtin", "groupMemberAdd", map[string]any{"groupId": team, "userId": n.developer.user})))

	denies := rendered("builtin", "grantSet", map[string]any{"subjectKind": "group", "subjectId": team, "verb": "update", "resourceType": "data", "effect": "deny"})
	for _, statement := range []string{denies, fmt.Sprintf(`paginate(%s || concept=="v1:identity:group", 5)`, denies)} {
		for _, cursor := range []string{"", behindTheNewest} {
			said, err := json.Marshal(asked(statement, cursor).Rows)
			require.NoError(t, err)
			assert.Contains(t, string(said), "grant_subject_outranks_caller", "%s, where the page goes on at %q: a developer is in the group, and an administrator asked", statement, cursor)
		}
	}
	assert.Empty(t, n.stored(t, "v1:rbac:grant"), "what was written")
}
