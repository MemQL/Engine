package app

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// WHAT SOMEBODY WRITES SAYS THAT THEY WROTE IT, over the stream as over HTTP.
//
// A terminal stays connected when somebody holds their badge to it. What comes over that
// connection is theirs from then on, and once whoever has the terminal is back it is that
// person's again.
func TestWhatSomebodyWritesAtATerminalSaysThatTheyWroteIt(t *testing.T) {
	n := startRuleNode(t)
	at := n.someone(t, "writer")
	keeper := at.signedIn
	calls := func(over func(*testing.T, string) ruleAnswer, name string) (whom, by string) {
		t.Helper()
		require.Empty(t, over(t, rendered("mutation", "updateMyName", map[string]any{"firstName": name, "displayName": name})).refused)
		var row concept.MemoryNode
		require.NoError(t, n.db.NewSelect().Model(&row).Where("concept = ? AND payload->>'firstName' = ?", personKind, name).Scan(context.Background()))
		return row.ID, row.CreatedBy
	}
	isTheKeepers := func(whom, by string) {
		t.Helper()
		assert.Equal(t, keeper.user, whom)
		assert.Equal(t, n.stored(t, personKind)[keeper.user]["primaryEmail"], by, "who wrote it")
	}

	isTheKeepers(calls(at.overTheStream, "before"))
	at.takesABadge(t, n.owner)
	for name, over := range map[string]func(*testing.T, string) ruleAnswer{"at the terminal": at.overTheStream, "over HTTP": at.overHTTP} {
		whom, by := calls(over, name)
		assert.Equal(t, n.owner.user, whom, name)
		assert.Equal(t, memqlengine.BareShortId(n.owner.user), memqlengine.BareShortId(by), "%s: who wrote it", name)
	}
	at.goesOnWith(t, keeper)
	isTheKeepers(calls(at.overTheStream, "after"))
}

// isCutOff waits for the node to end this person's stream because their sign-in no longer
// holds.
func (p *rulePerson) isCutOff(t *testing.T, about string) {
	t.Helper()
	select {
	case <-p.conn.Dispatcher().Done():
		assert.Equal(t, codes.Unauthenticated, status.Code(p.conn.Dispatcher().RecvErr()), about)
	case <-time.After(patient):
		t.Errorf("%s: the stream is still open", about)
	}
}

// WHO MAY DO WHAT IS CHANGED BY WHOEVER IS STILL IN.
//
// An administrator makes a person, a group and a grant, the last one in a page beside
// other rows. Then they are suspended or their session is ended, while they are connected,
// and over the same stream they ask for one more. They are told what happened, nothing is
// stored, and the stream ends.
func TestWhoeverIsOutChangesNothingAboutWhoMayDoWhat(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	for what, statement := range map[string]func(string) string{
		"a person": func(name string) string {
			return rendered("mutation", "createUser", map[string]any{"userId": name, "displayName": name, "primaryEmail": name + "@example.test", "role": "viewer"})
		},
		"a group": func(name string) string {
			return rendered("builtin", "groupCreate", map[string]any{"name": name, "accountId": primaryAccount})
		},
		"a grant, in a page": func(name string) string {
			return fmt.Sprintf(`paginate(%s || concept=="v1:identity:group", 5)`, rendered("builtin", "grantSet", map[string]any{
				"subjectKind": "user", "subjectId": memqlengine.BareShortId(n.person(t, "reader")), "verb": "read", "resourceType": "data", "effect": "deny"}))
		},
	} {
		for _, out := range []struct {
			how        string
			code, says string
			does       func(*rulePerson)
		}{
			{"suspended", "account_not_active", "account not active", func(p *rulePerson) { n.suspend(t, p, true) }},
			{"signed out", "session_revoked", "session revoked", func(p *rulePerson) { n.revoke(t, p.sid) }},
		} {
			about := fmt.Sprintf("%s, by an administrator who is %s", what, out.how)
			by := n.someone(t, "admin")
			stored := func() (versions int64) {
				for _, kind := range []string{personKind, "v1:identity:group", "v1:rbac:grant"} {
					versions += n.versionsOf(t, kind)
				}
				return versions
			}
			one, more := statement("before-"+by.sid), statement("after-"+by.sid)
			before := stored()
			require.Empty(t, by.overTheStream(t, one).refused, about)
			require.Greater(t, stored(), before, "%s: before that", about)

			out.does(by)
			before = stored()
			got := by.overTheStream(t, more)
			assert.Contains(t, got.refused, out.says, about)
			assert.Contains(t, got.text, out.code, "%s: what the client is told", about)
			assert.Equal(t, before, stored(), "%s: what was stored", about)
			by.isCutOff(t, about)
		}
	}
}
