package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

const (
	personKind    = "v1:identity:user"
	clientAccount = "v1:accounts:account"
)

// asked is when each person asked for the deletion of their account, empty for
// whoever asked for none.
func (n *ruleNode) asked(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for id, row := range n.stored(t, personKind) {
		out[id], _ = row["deletionScheduledAt"].(string)
	}
	return out
}

// asks stores a request of this person as of a time. The owner made theirs
// before they owned the cluster. No write makes one for them now, so it goes on
// their row as it stands.
func (n *ruleNode) asks(t *testing.T, user, when string) {
	t.Helper()
	if user != n.owner.user {
		n.change(t, user, map[string]any{"deletionScheduledAt": when})
		return
	}
	_, err := n.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{deletionScheduledAt}', to_jsonb(?::text))
		WHERE concept = ? AND id = ? AND "createdAt" = (SELECT max("createdAt") FROM "MemoryNodes" WHERE concept = ? AND id = ?)`,
		when, personKind, user, personKind, user)
	require.NoError(t, err)
	n.app.engine.InvalidateCacheForConcept(personKind)
}

// owns stores an active client account of this person's, the way a handover
// leaves it.
func (n *ruleNode) owns(t *testing.T, user, client string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"name": "Client", "ownerUserId": user, "status": "active", "domainStatus": "unverified"})
	require.NoError(t, err)
	_, err = n.db.NewInsert().Model(&concept.MemoryNode{
		ID: clientAccount + ":" + client, Concept: clientAccount, Type: concept.NodeTypeObject, CreatedAt: time.Now(),
		CreatedBy: "system:test", Schema: json.RawMessage(`{}`), Payload: payload,
	}).Exec(context.Background())
	require.NoError(t, err)
	n.app.engine.InvalidateCacheForConcept(clientAccount)
}

// refusedWith holds a refusal to the two codes its caller is told, and the
// node's log to having it as a refusal.
func refusedWith(t *testing.T, got ruleAnswer, status, code, what string) {
	t.Helper()
	assert.Contains(t, got.text, status, "%s: what the caller is told", what)
	assert.Contains(t, got.text, code, "%s: what the caller is told", what)
	assert.Contains(t, got.refused, "failure_kind=refusal", "%s: what the log says", what)
}

// A person asks for the deletion of their own account and calls it off again,
// over either route, and it is nobody else's to ask for.
func TestAPersonAsksForTheDeletionOfTheirOwnAccountAndCallsItOff(t *testing.T) {
	n := startRuleNode(t)
	people := []*rulePerson{n.developer, n.admin, n.writer, n.someone(t, "user")}
	for i, p := range people {
		somebodyElse := langparser.QuoteString(people[(i+1)%len(people)].user)
		for _, route := range []struct {
			name string
			ask  func(*testing.T, string) ruleAnswer
		}{{"over the stream", p.overTheStream}, {"over HTTP", p.overHTTP}} {
			t.Run("the "+p.role+" "+route.name, func(t *testing.T) {
				before, since := n.stored(t, personKind), time.Now().Add(-time.Second)

				got := route.ask(t, `mutation scheduleMyAccountDeletion()`)
				require.Empty(t, got.refused)
				at, err := time.Parse(time.RFC3339Nano, n.asked(t)[p.user])
				require.NoError(t, err)
				assert.WithinRange(t, at, since, time.Now().Add(time.Second))
				require.Empty(t, route.ask(t, `mutation cancelMyScheduledDeletion()`).refused)
				assert.Empty(t, n.asked(t)[p.user], "called off")

				// Neither names a person, so somebody else's id changes nothing about them.
				for _, statement := range []string{
					`mutation scheduleMyAccountDeletion(userId: ` + somebodyElse + `)`,
					`mutation cancelMyScheduledDeletion(userId: ` + somebodyElse + `)`,
				} {
					require.Empty(t, route.ask(t, statement).refused, statement)
				}

				// All of it moved one field of one row.
				after := n.stored(t, personKind)
				delete(before[p.user], "deletionScheduledAt")
				delete(after[p.user], "deletionScheduledAt")
				assert.Equal(t, before, after)
			})
		}
	}
}

// The cluster's owner keeps their account while nobody else owns the cluster.
// They are told when they ask, over either route, and not by a deletion that
// never comes. A request from before they owned it is theirs to call off.
func TestTheOwnerIsToldThatTheirAccountStays(t *testing.T) {
	n := startRuleNode(t)
	for _, ask := range []func(*testing.T, string) ruleAnswer{n.owner.overTheStream, n.owner.overHTTP} {
		for _, earlier := range []string{"", time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)} {
			if earlier != "" {
				n.asks(t, n.owner.user, earlier)
			}
			before := n.stored(t, personKind)
			got := ask(t, `mutation scheduleMyAccountDeletion()`)
			refusedWith(t, got, "FailedPrecondition", "last_owner", got.route)
			assert.Contains(t, got.refused, "Hand the ownership to somebody else first", "%s: what the log says", got.route)
			assert.Equal(t, before, n.stored(t, personKind), "%s: the rows", got.route)

			// What is theirs to change is still theirs to change.
			require.Empty(t, ask(t, `mutation updateMyName(firstName: "Ana", displayName: "Ana")`).refused, got.route)
			assert.Equal(t, earlier, n.asked(t)[n.owner.user], "%s: an earlier request stays as it is", got.route)
			require.Empty(t, ask(t, `mutation cancelMyScheduledDeletion()`).refused, got.route)
			assert.Empty(t, n.asked(t)[n.owner.user], "%s: called off", got.route)
		}
	}
}

// Whoever owns a client account that is active hands it on before they go: an
// account has an owner. They are told when they ask, over either route, and
// their request is not stored. Once the account is closed they ask like anybody
// else.
func TestTheOwnerOfAClientAccountIsToldToHandItOn(t *testing.T) {
	n := startRuleNode(t)
	for i, role := range []string{"writer", "user"} {
		user := n.person(t, role)
		for _, ask := range []func(*rulePerson, *testing.T, string) ruleAnswer{(*rulePerson).overTheStream, (*rulePerson).overHTTP} {
			client := fmt.Sprintf("client-%d-%d", i, len(n.stored(t, clientAccount)))
			n.owns(t, user, client)
			// A stream ends when another account is its person's to act in, so
			// they connect after each such change.
			p := n.connect(t, role, user)
			before := n.stored(t, personKind)

			got := ask(p, t, `mutation scheduleMyAccountDeletion()`)
			refusedWith(t, got, "FailedPrecondition", "account_owner_required", got.route)
			assert.Contains(t, got.refused, "transfer the person's active accounts", "%s: what the log says", got.route)
			assert.Contains(t, got.refused, user, "%s: what the log says", got.route)
			assert.NotContains(t, got.text, user, "%s: what the caller is told", got.route)
			assert.Equal(t, before, n.stored(t, personKind), "%s: the rows", got.route)

			// What is theirs to change is still theirs to change.
			require.Empty(t, ask(p, t, `mutation updateMyName(firstName: "Ana", displayName: "Ana")`).refused, got.route)

			require.Empty(t, n.owner.overHTTP(t, `mutation archiveClientAccount(accountId: "`+client+`")`).refused)
			p = n.connect(t, role, user)
			require.Empty(t, ask(p, t, `mutation scheduleMyAccountDeletion()`).refused, got.route)
			require.NotEmpty(t, n.asked(t)[user], "%s: with the account closed", got.route)
			require.Empty(t, ask(p, t, `mutation cancelMyScheduledDeletion()`).refused, got.route)
		}
	}
}

// The mutations that name a person are the server's own steps. Whoever calls one
// is refused, whomever they name, and nobody's row changes, their own included.
func TestNobodyAsksForSomebodyElsesDeletion(t *testing.T) {
	n := startRuleNode(t)
	waiting := n.someone(t, "writer")
	require.Empty(t, waiting.overHTTP(t, `mutation scheduleMyAccountDeletion()`).refused)
	before := n.stored(t, personKind)
	for _, p := range append(n.everyone(), n.someone(t, "user"), n.someone(t, "viewer")) {
		before[p.user] = n.stored(t, personKind)[p.user]
		for _, whom := range []*rulePerson{p, waiting} {
			for _, name := range []string{"scheduleAccountDeletion", "cancelScheduledDeletion", "bumpUserDataExport"} {
				for _, got := range p.everyRoute(t, `mutation `+name+`(userId: `+langparser.QuoteString(whom.user)+`)`) {
					// Whoever only reads writes nothing at all, and is told so first.
					want := `is server-only and cannot be called by a client`
					if p.role == "reader" || p.role == "viewer" {
						want = `holds no create capability on the data plane`
					}
					assert.Contains(t, got.refused, want, "%s, as the %s: %s", got.route, p.role, name)
				}
			}
		}
	}
	assert.Equal(t, before, n.stored(t, personKind))
}

// An administrator calls off the pending deletion of somebody they outrank,
// suspended or not, over either route, and it leaves an entry. They ask for
// nobody's. Whoever is refused is told so with a code, and the entry names the
// person as they are.
func TestAdministratorsCallOffADeletionThatIsPending(t *testing.T) {
	n := startRuleNode(t)
	type somebody struct{ user, role, state string }
	var people []somebody
	for _, p := range n.everyone() {
		people = append(people, somebody{p.user, p.role, "active"})
		// A cluster has one active owner, so this other one signs in no more
		// from the start, like the rest of the suspended.
		user := n.person(t, "reader")
		n.change(t, user, map[string]any{"role": p.role, "active": false,
			"suspendedAt": time.Now().UTC().Format(time.RFC3339), "suspendedReason": "left"})
		people = append(people, somebody{user, p.role, "suspended"})
	}
	entries := func() (list []map[string]any) {
		var nodes []concept.MemoryNode
		require.NoError(t, n.db.NewSelect().Model(&nodes).Where("concept = 'v1:identity:auditEvent'").
			OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
		for _, node := range nodes {
			var entry map[string]any
			require.NoError(t, json.Unmarshal(node.Payload, &entry))
			if entry["action"] == "user_deletion_cancelled_admin" {
				list = append(list, entry)
			}
		}
		return list
	}
	for _, p := range append(n.everyone(), n.someone(t, "user")) {
		administers := p == n.owner || p == n.developer || p == n.admin
		for _, of := range people {
			may := p == n.owner || p == n.developer && of.role != "owner" && (of.role != "developer" || of.user == p.user) ||
				p == n.admin && (of.role == "writer" || of.role == "reader" || of.user == p.user)
			for _, ask := range []func(*testing.T, string) ruleAnswer{p.overTheStream, p.overHTTP} {
				when := time.Now().UTC().Add(-29 * 24 * time.Hour).Format(time.RFC3339)
				n.asks(t, of.user, when)
				before, row := len(entries()), n.stored(t, personKind)[of.user]
				callOff := func() ruleAnswer {
					return ask(t, `builtin cancelUserDeletion(userId: `+langparser.QuoteString(of.user)+`)`)
				}

				got := callOff()
				what := fmt.Sprintf("%s, as the %s: the %s %s's", got.route, p.role, of.state, of.role)
				assert.Equal(t, may, got.refused == "", "%s: %s%s", what, got.refused, got.text)
				if may {
					row["deletionScheduledAt"] = ""
				}
				assert.Equal(t, row, n.stored(t, personKind)[of.user], "%s: the row", what)
				if !administers {
					continue // the capability refused them, before the operation asked
				}
				outcome, reason := "success", ""
				if !may {
					outcome, reason = "blocked", "target_outranks_caller"
					refusedWith(t, got, "PermissionDenied", reason, what)
				}
				written := entries()
				if assert.Len(t, written, before+1, what) {
					entry := written[before]
					assert.Equal(t, outcome, entry["outcome"], what)
					assert.Equal(t, reason, fmt.Sprint(cmp.Or(entry["failureReason"], any(""))), what)
					assert.Equal(t, memqlengine.BareShortId(p.user), memqlengine.BareShortId(fmt.Sprint(entry["actorUserId"])), what)
					assert.Equal(t, memqlengine.BareShortId(of.user), memqlengine.BareShortId(fmt.Sprint(entry["targetId"])), what)
					assert.Equal(t, row["primaryEmail"], entry["targetEmail"], what)
				}
				if may {
					refusedWith(t, callOff(), "FailedPrecondition", "no_deletion_pending", what)
				}
			}
		}
	}
	for _, got := range n.admin.everyRoute(t, `builtin cancelUserDeletion(userId: "nobody")`) {
		refusedWith(t, got, "NotFound", "user_not_found", got.route)
	}
}

// A pending deletion is called off once. Of several who call it off at the same
// moment one does, and the others are told that there is none pending, or that
// the person changed since they were read.
func TestADeletionIsCalledOffOnce(t *testing.T) {
	n := startRuleNode(t)
	person := n.person(t, "writer")
	statement := `builtin cancelUserDeletion(userId: ` + langparser.QuoteString(person) + `)`
	for range 5 {
		n.change(t, person, map[string]any{"deletionScheduledAt": time.Now().UTC().Format(time.RFC3339)})
		answers := make([]ruleAnswer, 0, 8)
		var mu sync.Mutex
		var asked sync.WaitGroup
		for _, ask := range []func(*testing.T, string) ruleAnswer{
			n.owner.overTheStream, n.owner.overHTTP, n.developer.overTheStream, n.developer.overHTTP,
			n.admin.overTheStream, n.admin.overHTTP,
		} {
			asked.Go(func() {
				got := ask(t, statement)
				mu.Lock()
				defer mu.Unlock()
				answers = append(answers, got)
			})
		}
		asked.Wait()
		done := 0
		for _, got := range answers {
			if got.refused == "" {
				done++
				continue
			}
			assert.Contains(t, got.text, "FailedPrecondition", got.refused)
			assert.Regexp(t, "no_deletion_pending|user_version_changed", got.text)
		}
		assert.Len(t, answers, 6)
		assert.Equal(t, 1, done, "how many called it off")
	}
}
