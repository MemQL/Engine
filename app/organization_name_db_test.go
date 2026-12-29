package app

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/MemQL/Engine/component/auth"
)

// A MANAGER GIVES THE ORGANIZATION ITS NAME, however a node gets what they ask: over a stream,
// over HTTP and from another node. The rest of its record is the Owner's, and nobody comes to
// the name with a badge or through a program.
func TestAManagerNamesTheOrganizationHoweverTheyAsk(t *testing.T) {
	n := startRuleNode(t)
	manager, member, badge, ownersBadge := n.someone(t, "admin"), n.someone(t, "viewer"), n.someone(t, "admin"), n.someone(t, "admin")
	badge.takesABadge(t, n.someone(t, "admin"))
	ownersBadge.takesABadge(t, n.owner)
	is := func() map[string]any { return n.stored(t, clientAccount)[clientAccount+":"+primaryAccount] }
	asks := func(p *rulePerson, says map[string]any, may bool, more ...func(*testing.T, string) ruleAnswer) {
		t.Helper()
		for _, way := range append(more, p.overTheStream, p.overHTTP) {
			before := n.versionsOf(t, clientAccount)
			says["accountId"] = primaryAccount
			got := way(t, rendered("mutation", "updateClientAccount", says))
			if may {
				assert.Empty(t, got.refused, "%s, as the %s: %v", got.route, p.who(), says)
				assert.Equal(t, says["name"], is()["name"], "%s, as the %s", got.route, p.who())
				continue
			}
			assert.NotEmpty(t, got.refused, "%s, as the %s: %v", got.route, p.who(), says)
			assert.Equal(t, before, n.versionsOf(t, clientAccount), "%s, as the %s: %v", got.route, p.who(), says)
		}
	}
	elsewhere := *manager
	elsewhere.role = string(auth.RoleManager) // a node says of somebody what they are to it
	from := func(class string) func(*testing.T, string) ruleAnswer {
		return func(t *testing.T, statement string) ruleAnswer { return elsewhere.forAnotherNode(t, class, statement) }
	}
	asks(manager, map[string]any{"name": "By a Manager"}, true, from(auth.ForwardedClassUser))
	asks(manager, map[string]any{"name": "Another", "domain": "a.example"}, false, from(auth.ForwardedClassUser))
	asks(manager, map[string]any{"notes": "Another"}, false, from(auth.ForwardedClassUser))
	asks(member, map[string]any{"name": "Another"}, false)
	asks(badge, map[string]any{"name": "Another"}, false)
	asks(ownersBadge, map[string]any{"name": "Another"}, false)
	asks(n.aProgramOf(t, manager), map[string]any{"name": "Another"}, false, from(auth.ForwardedClassAppSession), from(auth.ForwardedClassPat))
	assert.Equal(t, "By a Manager", is()["name"])
	asks(n.owner, map[string]any{"name": "By the Owner", "domain": "a.example"}, true)
}
