package app

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// WHO MADE A ROW THAT EVERYBODY READS.
//
// A kind that is open to everybody signed in holds the deployment's own
// configuration and is about no person. The one name in such a row is that of
// whoever wrote it, and it is told to those who may read people. Everybody else is
// shown the row without it, and a question about it finds them no row, whether the
// name in the question is the right one or not.
//
// Asked of a node over both of its routes, and of what it sends to those who
// listen.
func TestWhoMadeARowForEverybodyIsToldToWhoeverReadsPeople(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	aRole := func(t *testing.T, slug string, rank int) {
		t.Helper()
		ok, reply := decided(t, n.owner.overTheStream(t, fmt.Sprintf(
			`builtin roleCreate(slug: %q, name: "Made by hand", rank: %d, grants: [{verb: "read", resource: "data"}])`, slug, rank)))
		require.True(t, ok, "%v", reply)
	}
	aRole(t, "made-by-hand", 60)
	for _, statement := range []string{
		`mutation setGlobalVariable(id: "made-by-hand", name: "MADE_BY_HAND", value: "one")`,
		`mutation setPartitionVariable(id: "made-by-hand", name: "MADE_BY_HAND", value: "two")`,
	} {
		require.Empty(t, n.owner.overTheStream(t, statement).refused, statement)
	}
	maker := n.makerOf(t, "v1:rbac:role", "slug", "made-by-hand")
	require.Equal(t, maker, n.makerOf(t, "v1:rbac:capability", "roleSlug", "made-by-hand"))
	require.Equal(t, maker, n.makerOf(t, "v1:platform:globalVariable", "name", "MADE_BY_HAND"))
	require.Equal(t, maker, n.makerOf(t, "v1:platform:partitionVariable", "name", "MADE_BY_HAND"))
	told := func(p *rulePerson) bool { return p.role == "owner" || p.role == "developer" || p.role == "admin" }

	for _, tc := range []struct {
		what string
		asks string
	}{
		{"one row", `concept==v1:rbac:role && payload.slug=="made-by-hand"`},
		{"a setting", `concept==v1:platform:globalVariable && payload.name=="MADE_BY_HAND"`},
		{"a setting of the account", `concept==v1:platform:partitionVariable && payload.name=="MADE_BY_HAND"`},
		{"what a role may do", `concept==v1:rbac:capability && payload.roleSlug=="made-by-hand"`},
		{"every row of a kind", `paginate(concept==v1:rbac:role, 50)`},
		{"rows of several kinds", `concept==v1:rbac:role && payload.slug=="made-by-hand" || concept==v1:platform:globalVariable && payload.name=="MADE_BY_HAND"`},
		{"rows of whatever kind", `payload.slug=="made-by-hand" || payload.name=="MADE_BY_HAND"`},
		{"a row as it was", `asOf(concept==v1:rbac:role && payload.slug=="made-by-hand", "2099-01-01T00:00:00Z")`},
		{"a named query", `query rbac.activeRoles()`},
		{"a search", `builtin conceptRowsSearch(conceptId: "v1:rbac:role", search: "made-by-hand")`},
	} {
		t.Run(tc.what, func(t *testing.T) {
			for _, p := range n.everyone() {
				for _, got := range p.everyRoute(t, tc.asks) {
					require.Empty(t, got.refused, "%s, as the %s: %s", got.route, p.role, tc.asks)
					assert.Contains(t, got.text, "made-by-hand", "%s, as the %s: %s", got.route, p.role, tc.asks)
					if !told(p) {
						assert.NotContains(t, got.text, maker, "%s, as the %s: %s", got.route, p.role, tc.asks)
					}
				}
			}
		})
	}
	t.Run("the name itself, for whoever reads people", func(t *testing.T) {
		for _, p := range n.everyone() {
			for _, got := range p.everyRoute(t, `concept==v1:rbac:role && payload.slug=="made-by-hand"`) {
				assert.Equal(t, told(p), strings.Contains(got.text, `"createdBy":"`+maker+`"`), "%s, as the %s: %s", got.route, p.role, got.text)
			}
		}
	})

	for _, tc := range []struct {
		what         string
		asks         string // with %s where a name goes
		right, wrong bool   // whether the row is found with its maker's name there, and with another
	}{
		{"by the name", `concept==v1:rbac:role && createdBy==%s`, true, false},
		{"by the name, a setting", `concept==v1:platform:globalVariable && createdBy==%s`, true, false},
		{"by the name, of whatever kind", `createdBy==%s && (payload.slug=="made-by-hand" || payload.name=="MADE_BY_HAND")`, true, false},
		{"by the name, of several kinds", `(concept==v1:rbac:role || concept==v1:rbac:capability) && createdBy==%s`, true, false},
		{"by a list of names", `concept==v1:rbac:role && createdBy in ["nobody", %s]`, true, false},
		{"by the name or by a text", `concept==v1:rbac:role && (payload.slug=="made-by-hand" || createdBy==%s)`, true, true},
		{"by another name", `concept==v1:rbac:role && createdBy!=%s`, false, true},
		{"by none of these names", `concept==v1:rbac:role && createdBy not in ["nobody", %s]`, false, true},
		{"how many", `count(concept==v1:rbac:role && createdBy==%s)`, true, false},
		{"in the order of the names", `sort(paginate(concept==v1:rbac:role, 50), "createdBy", "asc")`, true, true},
		{"in the order of the names, of several kinds", `sort(paginate(concept==v1:rbac:role || concept==v1:rbac:capability, 200), "createdBy", "desc")`, true, true},
		{"in the order of the names, a named query", `sort(query rbac.activeRoles(), "createdBy", "asc")`, true, true},
		{"refined by the name", `refine(paginate(concept==v1:rbac:role, 50), row => row.createdBy == %s)`, true, false},
		{"refined by another name", `refine(paginate(concept==v1:rbac:role, 50), row => row.createdBy != %s)`, false, true},
	} {
		t.Run(tc.what, func(t *testing.T) {
			for _, p := range n.everyone() {
				for name, finds := range map[string]bool{maker: tc.right, "somebody.else@example.test": tc.wrong} {
					statement := strings.ReplaceAll(tc.asks, "%s", langparser.QuoteString(name))
					for _, got := range p.everyRoute(t, statement) {
						require.Empty(t, got.refused, "%s, as the %s: %s", got.route, p.role, statement)
						number := aCount(asked{got, statement})
						if told(p) {
							assert.Equal(t, finds, number > 0 || strings.Contains(got.text, "made-by-hand"), "%s, as the %s: %s: %s", got.route, p.role, statement, got.text)
							continue
						}
						assert.Zero(t, number, "%s, as the %s: %s", got.route, p.role, statement)
						for _, says := range []string{"v1:rbac:", "v1:platform:", `"slug"`, `"hasMore":true`, `"cursor"`} {
							assert.NotContains(t, got.text, says, "%s, as the %s: %s", got.route, p.role, statement)
						}
					}
				}
			}
		})
	}

	t.Run("what a node sends to those who listen", func(t *testing.T) {
		everything := aWayToListen{name: "every row", asks: []*memqlv1.SubscribeMsg{{Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS}}}
		var listeners []*listener
		for _, p := range n.everyone() {
			listeners = append(listeners, p.listens(t, everything))
		}
		aRole(t, "made-while-listening", 61)
		for _, l := range listeners {
			var heard string
			until(t, func() string {
				l.mu.Lock()
				defer l.mu.Unlock()
				for _, news := range l.sent["created"] {
					if news["slug"] == "made-while-listening" {
						heard = l.ofNews(t, []map[string]any{news}).text
						return ""
					}
				}
				return "the " + l.role + " was not told of the new role"
			})
			assert.Equal(t, told(l.rulePerson), strings.Contains(heard, `"actor":"`+maker+`"`), "as the %s: %s", l.role, heard)
			assert.Equal(t, told(l.rulePerson), strings.Contains(heard, maker), "as the %s: %s", l.role, heard)
		}
	})

	t.Run("somebody who is given the right, and loses it", func(t *testing.T) {
		for statement, tells := range map[string]string{
			`concept==v1:rbac:role && payload.slug=="made-by-hand"`:                         maker,
			`concept==v1:rbac:role && createdBy==` + langparser.QuoteString(maker):          "made-by-hand",
			`sort(query rbac.activeRoles(), "createdBy", "asc")`:                            "made-by-hand",
			`refine(paginate(concept==v1:rbac:role, 50), row => row.createdBy != "nobody")`: "made-by-hand",
		} {
			told := func() (told []bool) {
				for _, got := range n.writer.everyRoute(t, statement) {
					require.Empty(t, got.refused, statement)
					told = append(told, strings.Contains(got.text, tells))
				}
				return told
			}
			require.Equal(t, []bool{false, false}, told(), statement)
			ok, reply := decided(t, n.owner.overTheStream(t, fmt.Sprintf(
				`builtin grantSet(subjectKind: "user", subjectId: %q, verb: "read", resourceType: "principal", effect: "allow")`, n.writer.user)))
			require.True(t, ok, "%v", reply)
			assert.Equal(t, []bool{true, true}, told(), "with the right to read people: %s", statement)
			ok, reply = decided(t, n.owner.overTheStream(t, fmt.Sprintf(`builtin grantRevoke(grantId: %q)`, reply["grantId"])))
			require.True(t, ok, "%v", reply)
			assert.Equal(t, []bool{false, false}, told(), "without it again: %s", statement)
		}
	})
}

// makerOf is who wrote the row of this kind whose field holds this text, as it is
// stored.
func (n *ruleNode) makerOf(t *testing.T, kind, field, text string) string {
	t.Helper()
	var row concept.MemoryNode
	require.NoError(t, n.db.NewSelect().Model(&row).Where("concept = ? AND payload->>? = ?", kind, field, text).
		OrderExpr(`"createdAt" DESC`).Limit(1).Scan(context.Background()), "%s %s", kind, text)
	require.NotEmpty(t, row.CreatedBy)
	return row.CreatedBy
}
