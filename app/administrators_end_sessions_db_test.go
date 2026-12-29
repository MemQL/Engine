package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// An administrator ends one session of somebody they outrank, over either
// route, with the operation beside the list of a person's sessions. The session
// row itself is identity's to write, whoever asks.
func TestAdministratorsEndTheSessionsOfPeopleTheyOutrank(t *testing.T) {
	bothWays(t, administratorsEndTheSessionsOfPeopleTheyOutrank)
}

func administratorsEndTheSessionsOfPeopleTheyOutrank(t *testing.T) {
	n := startRuleNode(t)
	// How a session ended, "" while it stands.
	ended := func(sid string) string {
		t.Helper()
		found, revoked, reason, err := n.store.SessionRevocation(context.Background(), sid)
		require.NoError(t, err)
		require.True(t, found, sid)
		require.Equal(t, revoked, reason != "", sid)
		return reason
	}
	for _, p := range n.everyone() {
		for _, of := range []*rulePerson{n.owner, n.admin, n.reader} {
			// The owner reaches everybody. A developer and an admin reach whom
			// they outrank, and themselves.
			may := p.role == "owner" || p.role == "developer" && of.role != "owner" || p.role == "admin" && (of.role == "reader" || p == of)
			if auth.PlacesDecide() {
				may = p == n.owner || p == n.admin && of != n.owner // a manager, and themselves
			}
			for _, ask := range []func(*testing.T, string) ruleAnswer{p.overTheStream, p.overHTTP} {
				other := n.signIn(t, n.cluster, of.user)
				id := langparser.QuoteString(other.sid)

				got := ask(t, `mutation revokeAuthSession(sessionId: `+id+`, revokedReason: "admin")`)
				assert.NotEmpty(t, got.refused, "%s, as the %s: the row of a session of the %s", got.route, p.role, of.role)
				assert.Empty(t, ended(other.sid), "%s, as the %s: the row of a session of the %s", got.route, p.role, of.role)

				got = ask(t, `builtin revokeUserSession(sessionId: `+id+`)`)
				assert.Equal(t, may, got.refused == "", "%s, as the %s: a session of the %s: %s%s", got.route, p.role, of.role, got.refused, got.text)
				want := ""
				if may {
					want = "admin"
				}
				assert.Equal(t, want, ended(other.sid), "%s, as the %s: a session of the %s", got.route, p.role, of.role)
			}
		}
	}
}
