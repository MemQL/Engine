package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memql "github.com/MemQL/Engine/component/memql"
)

// WHAT THE SERVER KEEPS OF A PERSON FOR ITSELF: who brought them in, and how they left the
// team. No client is told it with a row, whoever asks and in whatever way, and a question about
// it finds nobody. Asked of a node over both of its routes, and of what it sends to those who
// listen.
func TestWhatIsKeptOnTheServerLeavesItWithNoRow(t *testing.T) {
	n := startRuleNode(t)
	const mark = "kept-on-the-server"
	kept := map[string]any{
		"broughtInBy": "v1:identity:user:" + mark, "leavesAt": "2098-07-06T05:04:03Z", "removedAt": "2098-07-06T05:04:03Z", "removedBy": mark,
		"removedByPlace": "owner", "removedPlace": "manager", "removedRoles": []string{mark}, "removedPermissions": []string{mark}, "erasedAt": "2098-07-06T05:04:03Z",
	}
	for _, field := range memql.KeptOnServer("v1:identity:user") {
		require.Contains(t, kept, field, "a value for a new field")
	}
	withoutPlace := n.someone(t, "viewer")
	withoutPlace.as = "somebody without a place"
	people := append(n.everyone(), withoutPlace)
	for _, p := range people {
		raw, err := json.Marshal(kept)
		require.NoError(t, err)
		_, err = n.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || ?::jsonb WHERE concept = 'v1:identity:user' AND id LIKE ?`, string(raw), "%:"+memql.BareShortId(p.user))
		require.NoError(t, err)
	}
	_, err := n.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload - 'place' WHERE concept = 'v1:identity:user' AND id LIKE ?`, "%:"+memql.BareShortId(withoutPlace.user))
	require.NoError(t, err)
	n.app.engine.InvalidateCacheForConcept(personKind)

	nothingIn := func(t *testing.T, text string, rows []map[string]any, why string) {
		t.Helper()
		assert.NotContains(t, text, mark, why)
		assert.NotContains(t, text, "2098-07-06", why)
		for _, row := range rows {
			nested, _ := row["payload"].(map[string]any)
			for field := range kept {
				assert.Empty(t, row[field], "%s: %s", why, field)
				assert.NotContains(t, nested, field, why)
			}
		}
	}

	everything := aWayToListen{name: "every row", asks: []*memqlv1.SubscribeMsg{{Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS}}}
	listeners := map[*rulePerson]*listener{}
	for _, p := range n.everyone() {
		listeners[p] = p.listens(t, everything)
	}

	for _, p := range people {
		own := fmt.Sprintf(`concept==v1:identity:user && id==%q`, p.user)
		for _, statement := range []string{
			own,
			`paginate(concept==v1:identity:user, 50)`,
			fmt.Sprintf(`asOf(%s, "2099-01-01T00:00:00Z")`, own),
			fmt.Sprintf(`id==%q`, p.user),
			`query identity.currentUser()`,
			`mutation updateMyName(displayName: "Another Name", firstName: "Another", lastName: "Name")`,
			`mutation updateMyPreferences(preferences: {language: "en"})`,
			`mutation scheduleMyAccountDeletion()`,
			`mutation cancelMyScheduledDeletion()`,
		} {
			for _, got := range p.everyRoute(t, statement) {
				if p == n.owner && strings.Contains(statement, "scheduleMyAccountDeletion") && got.refused != "" {
					continue // the last owner stays
				}
				require.Empty(t, got.refused, "%s, as %s: %s", got.route, p.who(), statement)
				if p != withoutPlace || strings.HasPrefix(statement, "mutation") {
					assert.NotEmpty(t, got.rows, "%s, as %s: %s", got.route, p.who(), statement)
				}
				nothingIn(t, got.text, got.rows, fmt.Sprintf("%s, as %s: %s", got.route, p.who(), statement))
			}
		}
		// A question tells as much as an answer, also one that is wrong.
		for _, asks := range []string{
			own + ` && payload.broughtInBy==%q`, own + ` && payload.broughtInBy!=%q`, own + ` && payload.removedBy==%q`,
			own + ` && payload.removedRoles in [%q]`, own + ` && (payload.active==true || payload.removedBy==%q)`,
		} {
			for _, name := range []string{mark, "somebody-else"} {
				statement := fmt.Sprintf(asks, name)
				for _, got := range p.everyRoute(t, statement) {
					require.Empty(t, got.refused, statement)
					assert.Empty(t, got.rows, "%s, as %s: %s", got.route, p.who(), statement)
				}
			}
		}
		for _, field := range []string{"leavesAt", "removedPlace"} {
			statement := fmt.Sprintf(`sort(paginate(concept==v1:identity:user, 50), %q, "asc")`, field)
			for _, got := range p.everyRoute(t, statement) {
				require.Empty(t, got.refused, statement)
				assert.Empty(t, got.rows, "%s, as %s: %s", got.route, p.who(), statement)
			}
		}
		for _, got := range p.everyRoute(t, fmt.Sprintf(`builtin conceptRowsSearch(conceptId: "v1:identity:user", search: %q)`, mark)) {
			assert.NotContains(t, got.text, memql.BareShortId(p.user), "%s, as %s, in a search", got.route, p.who())
		}
	}
	for _, p := range n.administrators() {
		for _, got := range p.everyRoute(t, fmt.Sprintf(`query identity.userById(userId: %q)`, n.writer.user)) {
			require.Empty(t, got.refused)
			require.NotEmpty(t, got.rows)
			nothingIn(t, got.text, got.rows, "userById, as "+p.who())
		}
	}
	for _, l := range listeners {
		until(t, func() string {
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, happened := range []string{"created", "updated"} {
				heard := false
				for _, news := range l.sent[happened] {
					heard = heard || news["displayName"] == "Another Name"
				}
				if !heard {
					return "the " + l.role + " was not told of their own name"
				}
			}
			return ""
		})
		l.mu.Lock()
		for _, news := range l.sent {
			nothingIn(t, l.ofNews(t, news).text, news, "listening, as "+l.who())
		}
		l.mu.Unlock()
	}
}
