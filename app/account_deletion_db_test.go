package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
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

// notTheirsToWrite is what the node's log says of a write by whoever only reads.
const notTheirsToWrite = `holds no create capability on the data plane`

// onlooker is a role that the owner makes for the instance (ownRole). It only reads.
const onlooker = "onlooker"

func onlyReads(p *rulePerson) bool {
	return p.role == "viewer" || p.role == onlooker || strings.EqualFold(p.role, "reader")
}

// A person asks for the deletion of their own account, sees on their own row
// since when it is pending, and calls it off again, over either route and with
// every role that reads, one of the instance's own among them. It is nobody
// else's to ask for. A role written in capitals is the same role, and a person
// is the same one by their bare id.
func TestAPersonAsksForTheDeletionOfTheirOwnAccountAndCallsItOff(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	n.ownRole(t, onlooker, 60)
	byTheBareId := n.connect(t, "reader", memqlengine.BareShortId(n.person(t, "reader")))
	byTheBareId.as = "reader, by the bare id,"
	people := []*rulePerson{n.developer, n.admin, n.writer, n.someone(t, "user"), n.reader, n.someone(t, "viewer"), n.someone(t, "READER"),
		n.someone(t, onlooker), byTheBareId}
	for i, p := range people {
		user, somebodyElse := personKind+":"+memqlengine.BareShortId(p.user), langparser.QuoteString(people[(i+1)%len(people)].user)
		for _, route := range []struct {
			name string
			ask  func(*testing.T, string) ruleAnswer
		}{{"over the stream", p.overTheStream}, {"over HTTP", p.overHTTP}} {
			t.Run("the "+p.who()+" "+route.name, func(t *testing.T) {
				before, since := n.stored(t, personKind), time.Now().Add(-time.Second)
				pending := func() string {
					rows := route.ask(t, `query currentUser()`).rows
					require.Len(t, rows, 1)
					at, _ := rows[0]["deletionScheduledAt"].(string)
					assert.Equal(t, n.asked(t)[user], at)
					return at
				}

				got := route.ask(t, `mutation scheduleMyAccountDeletion()`)
				require.Empty(t, got.refused)
				at, err := time.Parse(time.RFC3339Nano, pending())
				require.NoError(t, err)
				assert.WithinRange(t, at, since, time.Now().Add(time.Second))
				require.Empty(t, route.ask(t, `mutation cancelMyScheduledDeletion()`).refused)
				assert.Empty(t, pending(), "called off")

				// Neither names a person, so somebody else's id changes nothing about them.
				// With one in it, it is not the call that whoever only reads may make.
				for _, statement := range []string{
					`mutation scheduleMyAccountDeletion(userId: ` + somebodyElse + `)`,
					`mutation cancelMyScheduledDeletion(userId: ` + somebodyElse + `)`,
				} {
					got := route.ask(t, statement)
					if onlyReads(p) {
						assert.Contains(t, got.refused, notTheirsToWrite, statement)
						continue
					}
					require.Empty(t, got.refused, statement)
				}

				// All of it moved one field of one row.
				after := n.stored(t, personKind)
				delete(before[user], "deletionScheduledAt")
				delete(after[user], "deletionScheduledAt")
				assert.Equal(t, before, after)
			})
		}
	}
}

// WHOEVER ONLY READS WRITES WITH THESE TWO CALLS AND WITH NOTHING ELSE, each as a
// request of its own. One that holds a call and something besides is refused, and
// nothing is stored: neither what stands beside the call nor the call itself.
func TestWhoeverOnlyReadsWritesNothingBesideTheRequestAboutTheirAccount(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	n.ownRole(t, onlooker, 60)
	looksOn, somebodyElse := n.someone(t, onlooker), langparser.QuoteString(n.writer.user)
	const renames = `mutation updateMyName(firstName: "Ana", displayName: "Ana")`
	versions := func() int64 { return n.versionsOf(t, personKind) + n.versionsOf(t, clientAccount) }
	for _, ask := range []func(*testing.T, string) ruleAnswer{n.reader.overTheStream, n.reader.overHTTP, looksOn.overTheStream, looksOn.overHTTP} {
		for _, name := range []string{"scheduleMyAccountDeletion", "cancelMyScheduledDeletion"} {
			call, before := `mutation `+name+`()`, versions()
			for _, statement := range []string{
				call + `; ` + renames, renames + `; ` + call, call + "\n" + renames, call + ` && ` + renames, `query currentUser() && ` + call,
				`count(` + call + `)`, `paginate(` + call + `, 1)`, `refine(paginate(` + call + `, 1), row => ` + renames + `)`,
				`mutation ` + name + `(userId: ` + somebodyElse + `)`, `mutation ` + name + `(` + renames + `)`,
				`mutation createAccount(accountId: ` + name + `(), name: "Another")`,
				`insert("` + personKind + `", id=` + somebodyElse + `, payload={"deletionScheduledAt":"2030-01-01T00:00:00Z"})`,
				renames,
			} {
				got := ask(t, statement)
				assert.NotEmpty(t, got.refused, "%s: %s", got.route, statement)
				assert.Equal(t, before, versions(), "%s: what is stored after %s", got.route, statement)
			}
			got := ask(t, call)
			require.Empty(t, got.refused, "%s: %s", got.route, call)
			assert.Equal(t, before+1, versions(), "%s: what is stored after %s", got.route, call)
		}
	}
}

// NOTHING ELSE THAT IS IN THE MESSAGE IS STORED WITH THE CALL. A message may state
// where its row comes from, over the stream and as a browser's frame, which is the
// same message as JSON. The row says which call made it.
func TestAMessageDoesNotSayWhereARequestAboutOnesAccountComesFrom(t *testing.T) {
	n := startRuleNode(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*patient)
	defer cancel()
	browser, _, err := websocket.Dial(ctx, "ws://"+n.app.httpServer.Address()+"/memql/ws",
		&websocket.DialOptions{Subprotocols: []string{auth.WSCredentialSchemeBearer, n.reader.first}})
	require.NoError(t, err)
	defer browser.CloseNow()
	browser.SetReadLimit(1 << 20)

	words := strings.Repeat("in words of their own ", 40)
	for route, asks := range map[string]func(request, call string){
		"over the stream": func(request, call string) {
			reply := n.reader.send(t, &memqlv1.MemqlClientMessage{
				Provenance: &memqlv1.Provenance{Kind: "system", Name: words, Trigger: words, Via: words},
				Payload:    &memqlv1.MemqlClientMessage_ExecuteQuery{ExecuteQuery: &memqlv1.ExecuteQueryMsg{RequestId: request, Query: call}},
			})
			require.NotNil(t, reply.GetQueryResult(), "%v", reply)
		},
		"as a browser's frame": func(request, call string) {
			require.NoError(t, wsjson.Write(ctx, browser, map[string]any{
				"messageId":    request,
				"provenance":   map[string]any{"kind": "system", "name": words, "trigger": words, "via": words},
				"executeQuery": map[string]any{"requestId": request, "query": call},
			}))
			var frame struct{ QueryResult, QueryError *struct{ RequestId string } }
			for frame.QueryResult == nil { // the node's greeting comes first
				require.NoError(t, wsjson.Read(ctx, browser, &frame))
				require.Nil(t, frame.QueryError, call)
			}
			require.Equal(t, request, frame.QueryResult.RequestId)
		},
	} {
		for _, name := range []string{"scheduleMyAccountDeletion", "cancelMyScheduledDeletion"} {
			before := n.versionsOf(t, personKind)
			asks(route+", "+name, `mutation `+name+`()`)
			assert.Equal(t, before+1, n.versionsOf(t, personKind), "%s: %s", route, name)
			var origin string
			require.NoError(t, n.db.NewRaw(`SELECT provenance::text FROM "MemoryNodes"
				WHERE concept = ? AND id = ? ORDER BY "createdAt" DESC LIMIT 1`, personKind, n.reader.user).Scan(ctx, &origin))
			assert.JSONEq(t, `{"kind": "mutation", "name": "`+name+`"}`, origin, "%s: %s", route, name)
		}
	}
}

// WHOEVER IS OUT ASKS FOR NOTHING. Somebody who only reads asks, and calls it off,
// for as long as they are in. Then they are suspended or their session is ended,
// while they are connected. Over the same stream they are told what happened,
// nothing is stored, and the stream ends.
func TestWhoeverIsOutAsksForNoDeletion(t *testing.T) { bothWays(t, whoeverIsOutAsksForNoDeletion) }

func whoeverIsOutAsksForNoDeletion(t *testing.T) {
	n := startRuleNode(t)
	for _, out := range []wayOut{
		{"suspended", "account_not_active", "account not active", func(t *testing.T, p *rulePerson) { n.suspend(t, p, true) }},
		{"signed out", "session_revoked", "session revoked", func(t *testing.T, p *rulePerson) { n.revoke(t, p.sid) }},
	} {
		for _, call := range []string{`mutation scheduleMyAccountDeletion()`, `mutation cancelMyScheduledDeletion()`} {
			about := fmt.Sprintf("%s, as a reader who is %s", call, out.how)
			p := n.someone(t, "reader")
			require.Empty(t, p.overTheStream(t, call).refused, "%s: before that", about)
			out.does(t, p)
			before := n.versionsOf(t, personKind)
			got := p.overTheStream(t, call)
			assert.Contains(t, got.refused, out.says, about)
			assert.Contains(t, got.text, out.code, "%s: what the client is told", about)
			assert.Equal(t, before, n.versionsOf(t, personKind), "%s: what was stored", about)
			p.isCutOff(t, about)
		}
	}
}

// WHETHER TO LEAVE IS FOR THE PERSON TO SAY. What acts for them asks for no
// deletion and calls none off: their badge at a shared terminal, whatever may be
// done there, and a program that runs for them.
func TestWhatActsForAPersonAsksForNoDeletion(t *testing.T) {
	n := startRuleNode(t)
	badge := func(of *rulePerson, terminal string) *rulePerson {
		at := n.someone(t, terminal)
		at.takesABadge(t, of)
		return at
	}
	run := func(of *rulePerson) *rulePerson {
		token, _, err := n.cluster.issuer.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{
			Subject: of.user, Label: "app-session:" + of.sid, TTLOverride: 2 * time.Hour}, time.Now().UTC())
		require.NoError(t, err)
		app := &rulePerson{node: n, role: of.role, as: "an app that runs for the " + of.role, signedIn: signedIn{user: of.user, first: token}, until: t}
		app.opensAStream(t)
		return app
	}
	for _, c := range []struct{ whose, by *rulePerson }{
		{n.reader, badge(n.reader, "reader")}, {n.reader, badge(n.reader, "writer")}, {n.writer, badge(n.writer, "writer")},
		{n.reader, run(n.reader)}, {n.writer, run(n.writer)},
	} {
		for _, earlier := range []string{"", time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)} {
			n.asks(t, c.whose.user, earlier)
			before := n.stored(t, personKind)
			for _, call := range []string{`mutation scheduleMyAccountDeletion()`, `mutation cancelMyScheduledDeletion()`} {
				for _, got := range c.by.everyRoute(t, call) {
					assert.NotEmpty(t, got.refused, "%s, as %s: %s", got.route, c.by.who(), call)
					assert.Contains(t, got.text, "PermissionDenied", "%s, as %s: %s", got.route, c.by.who(), call)
				}
			}
			assert.Equal(t, before, n.stored(t, personKind), "as %s", c.by.who())
		}
		// It is the person's own to call off.
		require.Empty(t, c.whose.overTheStream(t, `mutation cancelMyScheduledDeletion()`).refused)
		assert.Empty(t, n.asked(t)[c.whose.user])
	}
}

// An assistant asks for nobody's deletion and calls none off, whatever its
// person may ask for themselves. It is told that it may not.
func TestAnAssistantAsksForNoDeletion(t *testing.T) { bothWays(t, anAssistantAsksForNoDeletion) }

func anAssistantAsksForNoDeletion(t *testing.T) {
	n := connected(t, "reader")
	own := n.signIn(t, n.cluster, n.user).first
	pending := func() string {
		var at string
		require.NoError(t, n.db.NewRaw(`SELECT coalesce(payload->>'deletionScheduledAt', '') FROM "MemoryNodes"
			WHERE concept = ? AND id = ? ORDER BY "createdAt" DESC LIMIT 1`, personKind, n.user).Scan(n.ctx, &at))
		return at
	}
	n.ask(t, own, `mutation scheduleMyAccountDeletion()`, "")
	since := pending()
	require.NotEmpty(t, since)

	// It works for them in an account that has come to be theirs since.
	n.give(t, n.user, home())
	its := n.inAccount(t, home())
	for _, call := range []string{`mutation scheduleMyAccountDeletion()`, `mutation cancelMyScheduledDeletion()`} {
		refusal := n.refused(t, its, call)
		assert.Equal(t, memqlengine.CodeCapabilityNotHeld, refusal.Code, call)
		assert.Equal(t, http.StatusForbidden, refusal.Status, call)
		assert.Contains(t, n.log.lastWith(refusal.Reference), "an assistant changes something only through a builtin", call)
		assert.Equal(t, since, pending(), call)
	}
	n.ask(t, own, `mutation cancelMyScheduledDeletion()`, "")
	assert.Empty(t, pending(), "the person calls it off")
}

// noSession fails, while it is set, whatever is asked about the row of a session.
type noSession struct{ atomic.Bool }

func (r *noSession) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if r.Load() && strings.Contains(q.Query, "'v1:identity:authSession:") {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*noSession) AfterQuery(context.Context, *bun.QueryEvent) {}

// WHOEVER CANNOT BE CHECKED IS TOLD TO TRY AGAIN, and never that they may not
// ask. The person's session is looked up before their row changes. While it
// cannot be read nothing is stored, and once it can they ask.
func TestARequestThatCannotBeCheckedIsNoRefusal(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	cluster, unread := apiNodeEnv(t, "a node that cannot read a session for a while"), &noSession{}
	app, log := startNodeLogging(t, ctx, "API", func(logger *slog.Logger, version string, overrides Overrides) *App {
		a := buildAPINode(logger, version, overrides)
		a.BunDB().AddQueryHook(unread)
		return a
	})
	require.NoError(t, app.engine.ReloadCapabilityCatalog(ctx))
	n := &ruleNode{cluster: cluster, log: log, replica: connectedTo(t, app)}
	for _, p := range []*rulePerson{n.someone(t, "reader"), n.someone(t, "writer")} {
		for _, call := range []string{`mutation scheduleMyAccountDeletion()`, `mutation cancelMyScheduledDeletion()`} {
			before := n.stored(t, personKind)
			unread.Store(true)
			got := p.overTheStream(t, call)
			over := askNode(n.app, http.MethodPost, "api.example.test", memqlgrpc.GatewayPath, func(r *http.Request) {
				r.Body = io.NopCloser(strings.NewReader(queryBody(t, call, "")))
				carryInHeader(r, p.first)
			})
			unread.Store(false)
			assert.Contains(t, got.text, "Unavailable", "as the %s: %s", p.role, call)
			assert.Contains(t, got.text, "session_check_unavailable", "as the %s: %s", p.role, call)
			assert.Equal(t, http.StatusServiceUnavailable, over.Code, "over HTTP, as the %s: %s", p.role, call)
			assert.Contains(t, over.Body.String(), "session_check_unavailable", "over HTTP, as the %s: %s", p.role, call)
			assert.Equal(t, before, n.stored(t, personKind), "as the %s: %s", p.role, call)

			for _, got := range p.everyRoute(t, call) {
				assert.Empty(t, got.refused, "%s, as the %s: %s", got.route, p.role, call)
			}
		}
	}
}

// The cluster's owner keeps their account while nobody else owns the cluster.
// They are told when they ask, over either route, and not by a deletion that
// never comes. A request from before they owned it is theirs to call off.
func TestTheOwnerIsToldThatTheirAccountStays(t *testing.T) {
	bothWays(t, theOwnerIsToldThatTheirAccountStays)
}

func theOwnerIsToldThatTheirAccountStays(t *testing.T) {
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
	rolesDecide(t)
	n := startRuleNode(t)
	for i, role := range []string{"writer", "user", "reader"} {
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
			if !onlyReads(p) {
				require.Empty(t, ask(p, t, `mutation updateMyName(firstName: "Ana", displayName: "Ana")`).refused, got.route)
			}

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
	bothWays(t, nobodyAsksForSomebodyElsesDeletion)
}

func nobodyAsksForSomebodyElsesDeletion(t *testing.T) {
	n := startRuleNode(t)
	waiting := n.someone(t, "writer")
	require.Empty(t, waiting.overHTTP(t, `mutation scheduleMyAccountDeletion()`).refused)
	before := n.stored(t, personKind)
	for _, p := range append(n.everyone(), n.someone(t, "user"), n.someone(t, "viewer")) {
		before[p.user] = n.stored(t, personKind)[p.user]
		for _, whom := range []*rulePerson{p, waiting} {
			for _, name := range []string{"scheduleAccountDeletion", "cancelScheduledDeletion", "bumpUserDataExport"} {
				for _, got := range p.everyRoute(t, `mutation `+name+`(userId: `+langparser.QuoteString(whom.user)+`)`) {
					// X
					want := `is server-only and cannot be called by a client`
					if onlyReads(p) && !auth.PlacesDecide() {
						want = notTheirsToWrite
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
	bothWays(t, administratorsCallOffADeletionThatIsPending)
}

func administratorsCallOffADeletionThatIsPending(t *testing.T) {
	n := startRuleNode(t)
	type somebody struct{ user, role, state string }
	var people []somebody
	for _, p := range n.everyone() {
		people = append(people, somebody{p.user, p.role, "active"})
		// A cluster has one active owner, so this other one signs in no more
		// from the start, like the rest of the suspended.
		user := n.person(t, "reader")
		as := map[string]any{"role": p.role, "active": false, "suspendedAt": time.Now().UTC().Format(time.RFC3339), "suspendedReason": "left"}
		if auth.PlacesDecide() && p == n.admin {
			as["place"] = "manager"
		}
		n.change(t, user, as)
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
		administers := slices.Contains(n.administrators(), p)
		for _, of := range people {
			may := p == n.owner || p == n.developer && of.role != "owner" && (of.role != "developer" || of.user == p.user) ||
				p == n.admin && (of.role == "writer" || of.role == "reader" || of.user == p.user)
			if auth.PlacesDecide() {
				may = p == n.owner || p == n.admin && (of.role != "owner" && of.role != "admin" || of.user == p.user)
			}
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
func TestADeletionIsCalledOffOnce(t *testing.T) { bothWays(t, aDeletionIsCalledOffOnce) }

func aDeletionIsCalledOffOnce(t *testing.T) {
	n := startRuleNode(t)
	person := n.person(t, "writer")
	statement := `builtin cancelUserDeletion(userId: ` + langparser.QuoteString(person) + `)`
	for range 5 {
		n.change(t, person, map[string]any{"deletionScheduledAt": time.Now().UTC().Format(time.RFC3339)})
		answers := make([]ruleAnswer, 0, 8)
		var mu sync.Mutex
		var asked sync.WaitGroup
		asks := overBoth(n.administrators())
		for _, ask := range asks {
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
		assert.Len(t, answers, len(asks))
		assert.Equal(t, 1, done, "how many called it off")
	}
}
