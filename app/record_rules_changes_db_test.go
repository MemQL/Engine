package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/language/ast"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
	"github.com/MemQL/Engine/sdk/go/client"
)

// WHO IS TOLD OF A CHANGE, ASKED OF EVERY KIND THERE IS.
//
// A client that listens is sent each row as the server writes it, so being told
// of a change is one more way of reading. A person of each role listens in every
// way a client has, while the server makes rows of each kind the node loaded and
// then changes them. What each of them is sent has to be what the declarations
// say, as it is for what they ask.

// aWayToListen is what one connection subscribes to.
type aWayToListen struct {
	name string
	asks []*memqlv1.SubscribeMsg
	// namesAlone is a way that is sent which rows changed, and nothing of them.
	namesAlone bool
	// ofTheNode is a way that is sent what happens on the node, which is no row
	// of anybody's, and the rows too where it asks for everything. It is there
	// for the owner and an administrator alone.
	ofTheNode bool
}

// waysToListen are all of them. A node knows the kinds of subscription by
// number, so a new one is asked for the day it has one.
func (r *recordRules) waysToListen(t *testing.T) []aWayToListen {
	t.Helper()
	const rows = memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS
	each := aWayToListen{name: "each kind by its name"}
	for _, c := range r.kinds {
		each.asks = append(each.asks, &memqlv1.SubscribeMsg{Kind: rows, Concept: c.Name, Actions: []memqlv1.GraphNodeAction{
			memqlv1.GraphNodeAction_GRAPH_NODE_ACTION_CREATED, memqlv1.GraphNodeAction_GRAPH_NODE_ACTION_UPDATED, memqlv1.GraphNodeAction_GRAPH_NODE_ACTION_DELETED,
		}})
	}
	namesAlone, err := structpb.NewStruct(map[string]any{"idOnly": true})
	require.NoError(t, err)
	ways := []aWayToListen{
		each,
		{name: "every kind at once", asks: []*memqlv1.SubscribeMsg{{Kind: rows}}},
		{name: "every kind, by the names of its rows", asks: []*memqlv1.SubscribeMsg{{Kind: rows, Config: namesAlone}}, namesAlone: true},
	}
	for _, number := range slices.Sorted(maps.Keys(memqlv1.SubscriptionKind_name)) {
		if kind := memqlv1.SubscriptionKind(number); kind != rows {
			ways = append(ways, aWayToListen{name: kind.String(), asks: []*memqlv1.SubscribeMsg{{Kind: kind, Filter: "#"}}, ofTheNode: true})
		}
	}
	return ways
}

// noRow is what happened where it happened to no row.
const noRow = "no row"

// listener is one person on one of these connections.
type listener struct {
	*rulePerson
	way    aWayToListen
	ofRows bool // whether the node said that it sends this one rows

	mu    sync.Mutex
	sent  map[string][]map[string]any // what came, by what happened to the row
	names map[string]bool             // "<what happened> <kind>:<bare id>" of each row in it
	lost  bool                        // the connection ended, or something was dropped on it
}

func (p *rulePerson) listens(t *testing.T, way aWayToListen) *listener {
	t.Helper()
	l := &listener{rulePerson: p, way: way, sent: map[string][]map[string]any{}, names: map[string]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*patient)
	defer cancel()
	conn, err := client.Connect(ctx, client.ConnectConfig{Endpoint: p.node.app.grpcServer.Address(), Token: p.first, Logger: p.node.app.Logger})
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	go func() {
		for message := range conn.Dispatcher().Events() {
			if event := message.GetEvent(); event != nil {
				l.hears(event)
			}
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.lost = true
	}()
	for _, ask := range way.asks {
		reply, err := conn.Dispatcher().SendAndWait(ctx, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: ask}})
		require.NoError(t, err)
		said := reply.GetEvent().GetPayload().AsMap()
		if !l.isTold() {
			assert.Equal(t, "PermissionDenied", said["code"], "%s, as the %s: %v", way.name, p.who(), said)
			continue
		}
		require.Equal(t, "subscribed", said["status"], "%s, as the %s: %v", way.name, p.who(), said)
		patterns, _ := said["patterns"].([]any)
		l.ofRows = l.ofRows || slices.ContainsFunc(patterns, func(pattern any) bool {
			return events.Match(fmt.Sprint(pattern), events.TopicNodeCreated(cmp.Or(ask.GetConcept(), personKind)))
		})
	}
	require.True(t, l.ofRows || way.ofTheNode, "%s, as the %s: this is for rows, and the node sends none", way.name, p.who())
	return l
}

// isTold says whether the node takes this subscription from the person.
func (l *listener) isTold() bool {
	return !l.way.ofTheNode || l.role == "owner" || l.role == "admin"
}

func (l *listener) hears(event *memqlv1.EventNotification) {
	fields := event.GetPayload().AsMap()
	what := noRow
	if topic, _ := fields["topic"].(string); strings.HasPrefix(topic, events.TopicGraphNode+".") {
		what = strings.Split(topic, ".")[2]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lost = l.lost || event.GetGapBefore()
	l.sent[what] = append(l.sent[what], fields)
	l.names[fmt.Sprintf("%s %v:%v", what, fields["concept"], fields["id"])] = true
}

// due is rows with the words for what happened to each.
type due map[*madeRow][]string

// misses is a row that has not come yet with each of its words, or nothing.
func (l *listener) misses(rows due) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for row, words := range rows {
		for _, what := range words {
			name := fmt.Sprintf("%s %s:%s", what, row.kind.Name, memqlengine.BareShortId(row.id))
			if !l.lost && !l.names[name] {
				return fmt.Sprintf("%s: the %s was not told %s", l.way.name, l.who(), name)
			}
		}
	}
	return ""
}

// within waits as long as this for a time when nothing is missing, and gives what
// still is.
func within(wait time.Duration, misses func() string) string {
	for deadline := time.Now().Add(wait); ; time.Sleep(time.Millisecond) {
		if missing := misses(); missing == "" || time.Now().After(deadline) {
			return missing
		}
	}
}

// until waits for a time when nothing is missing.
func until(t *testing.T, misses func() string) {
	t.Helper()
	require.Empty(t, within(3*patient, misses))
}

// take is what came since it was asked last.
func (l *listener) take() (heard map[string][]map[string]any, lost bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	heard, l.sent, l.names = l.sent, map[string][]map[string]any{}, map[string]bool{}
	return heard, l.lost
}

// happened is what a client can be told that happened to a row. A node says of
// each version of a row that it was created, and of one that an update wrote that
// it was updated too. It keeps every row, so it says of none that it was deleted,
// and here the news of each version goes out a second time under that word.
var (
	happened  = []string{"created", "updated", "deleted"}
	aVersion  = []string{"created", "deleted"}
	anUpdated = happened
)

// ofNews is an answer that can be judged, of what a listener was sent.
func (l *listener) ofNews(t *testing.T, told []map[string]any) asked {
	t.Helper()
	text, err := json.Marshal(told)
	require.NoError(t, err)
	return asked{ruleAnswer{route: "the stream", text: string(text)}, "listening to " + l.way.name}
}

// judgeNews holds what is told of one row against what is due: of what kind the
// row is, all of the row unless this way is sent names alone, and who made the
// change where the kind says so to this person.
func (r *recordRules) judgeNews(t *testing.T, l *listener, what string, news map[string]any, saw *tally) {
	t.Helper()
	at := slices.IndexFunc(r.kinds, func(c *concept.Concept) bool { return c.Name == news["concept"] })
	if !assert.GreaterOrEqual(t, at, 0, "%s: the %s was told that a row was %s, and not of what kind: %v", l.way.name, l.who(), what, news) {
		return
	}
	kind := r.kinds[at]
	_, whole := news["payload"].(map[string]any)
	assert.Equal(t, !l.way.namesAlone, whole, "%s: whether the %s, who was told that a %s was %s, was sent all of it: %v", l.way.name, l.who(), kind.Name, what, news)
	for _, name := range []string{"actor", itsMaker} {
		if _, said := news[name]; !said {
			continue
		}
		assert.True(t, whole && r.toldWhoMade(l.rulePerson, &madeRow{kind: kind}), "%s: the %s was told who made a %s that was %s: %v", l.way.name, l.who(), kind.Name, what, news)
		saw.note("who made a change to " + kind.Name)
	}
}

func TestAChangeIsToldToWhomItsKindNames(t *testing.T) {
	aChangeIsToldToWhomItsKindNames(t, ownedByOne)
}

func aChangeIsToldToWhomItsKindNames(t *testing.T, apart bool) {
	r := newRecordRulesOf(t, apart)
	client, ofTheClient := r.aClient(t)
	r.takeStock(t)
	r.held[ofTheClient.id] = ofTheClient
	var listeners []*listener
	for _, way := range r.waysToListen(t) {
		for _, p := range append(slices.Clone(r.askers), client) {
			listeners = append(listeners, p.listens(t, way))
		}
	}

	var news sync.Map // what the node said of each row by itself, by the word and the row's id
	for word, kind := range map[string]events.Kind{"created": events.KindNodeCreated, "updated": events.KindNodeUpdated} {
		t.Cleanup(r.app.eventBus.Subscribe(events.TopicGraphNode+"."+word+".#", func(event events.Event) {
			if word == "created" {
				again := event.Clone()
				concept, _ := events.ConceptFromGraphNodeTopic(event.Topic)
				again.Topic = events.TopicNodeDeleted(concept)
				r.app.eventBus.Publish(again)
			}
			if event.Kind == kind {
				news.Store(fmt.Sprint(word, " ", event.Payload["id"]), event.Payload["payload"])
			}
		}))
	}
	// waits is until, for what is asked of each kind: where somebody was not told of
	// one, the others are not waited for as long.
	patience := 3 * patient
	waits := func(t *testing.T, misses func() string) {
		t.Helper()
		missing := within(patience, misses)
		if missing != "" {
			patience = patient / 10
		}
		require.Empty(t, missing)
	}
	server := auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test"))
	// does has the server carry a statement out about a row, and takes the row as
	// the node says that it is now: an account that names no owner is given one.
	does := func(t *testing.T, row *madeRow, word, statement string) error {
		t.Helper()
		news.Delete(word + " " + row.id)
		if _, err := r.app.engine.Execute(server, statement); err != nil {
			return err
		}
		var fields any
		waits(t, func() string {
			said, ok := news.Load(word + " " + row.id)
			if fields = said; !ok {
				return fmt.Sprintf("the node did not say that %s was %s: %s", row.id, word, statement)
			}
			return ""
		})
		stored := nodesOwn(row.kind, row.id, fields.(map[string]any))
		row.fields, row.whose = stored.fields, stored.whose
		return nil
	}
	write := func(t *testing.T, row *madeRow) error {
		t.Helper()
		return does(t, row, "created", bareInsert(t, row.kind.Name, row.id, row.fields))
	}
	// change changes a row with a mutation of its kind's own that updates one, and
	// writes it once more where none of them takes it. It gives the words for that.
	change := func(t *testing.T, row *madeRow) []string {
		t.Helper()
		for _, fn := range r.updatesOf(row.kind) {
			if does(t, row, "updated", rendered("mutation", callName(fn), r.argsFor(t, fn, row.id, row.whose, row))) == nil {
				return anUpdated
			}
		}
		require.NoError(t, write(t, row))
		return aVersion
	}

	at := slices.IndexFunc(r.kinds, func(c *concept.Concept) bool {
		return c.RowAuthz != nil && c.RowAuthz.Tier == langparser.RowAuthzPublic
	})
	require.GreaterOrEqual(t, at, 0, "there is no kind that everybody signed in reads")
	open, last := r.kinds[at], 0
	at = slices.IndexFunc(r.calls, func(fn *memqlengine.Function) bool { return callName(fn) == "identity.searchUsers" })
	require.GreaterOrEqual(t, at, 0, "there is no query that finds people")
	people := r.calls[at]
	saw := newTally()
	// hear judges what everybody was sent, and that they were told of each of these
	// rows that is theirs. It first writes a row that all of them read and waits for
	// it, so that what somebody should not have been sent has had the time to come.
	// What comes later still is judged the next time.
	hear := func(t *testing.T, rows due) {
		t.Helper()
		last++
		everybodys := &madeRow{kind: open, id: fmt.Sprintf("%s:last%d", open.Name, last), fields: r.rows[open.Name][0].fields}
		r.held[everybodys.id] = everybodys
		require.NoError(t, write(t, everybodys))
		for _, l := range listeners {
			if l.ofRows {
				theirs := maps.Clone(rows)
				maps.DeleteFunc(theirs, func(row *madeRow, _ []string) bool { return !r.reads(l.rulePerson, row) })
				theirs[everybodys] = aVersion
				waits(t, func() string { return l.misses(theirs) })
			}
			heard, lost := l.take()
			require.False(t, lost, "%s: the connection of the %s ended, or something was dropped on it, so this says nothing", l.way.name, l.who())
			if !l.isTold() {
				assert.Empty(t, heard, "%s: the %s was sent something", l.way.name, l.who())
				continue
			}
			for what, told := range heard {
				if !slices.Contains(append(happened, noRow), what) {
					t.Errorf("a node says that a row was %s, and this test does not know the word", what)
				}
				var with *memqlengine.Function
				if what == noRow && r.mayCall(l.rulePerson, people) {
					with = people // who connects is told to people who find everybody, and no more of them than they find
				}
				if len(r.judge(t, l.rulePerson, l.way.name+", "+what, with, l.ofNews(t, told), nil)) > 0 {
					saw.note(l.way.name + ", " + what)
				}
				for _, one := range told {
					if what != noRow {
						r.judgeNews(t, l, what, one, saw)
					}
				}
			}
		}
	}

	for _, c := range r.kinds {
		t.Run(c.Name, func(t *testing.T) {
			wrote, updated := 0, 0
			for some := range slices.Chunk(r.samples(c), 4) {
				rows := due{}
				for _, row := range some {
					if c.Name == clientAccount && slices.ContainsFunc(r.askers, func(p *rulePerson) bool { return row.whose == p.user }) {
						// Who is given an account acts in it from then on, and the
						// node ends the connections they had. Whoever listens here
						// stays who they are.
						continue
					}
					err := write(t, row)
					if err != nil && row.whose == "" && strings.Contains(err.Error(), "missing properties") {
						continue // each row of this kind names somebody
					}
					require.NoError(t, err)
					rows[row] = aVersion
				}
				hear(t, rows)
				for row := range rows {
					if rows[row] = change(t, row); len(rows[row]) == len(anUpdated) {
						updated++
					}
				}
				hear(t, rows)
				wrote += len(rows)
			}
			require.NotZero(t, wrote, "no row of this kind was written, so nobody was asked about it")
			if len(r.updatesOf(c)) > 0 {
				require.NotZero(t, updated, "none of the mutations that update this kind took a row, so nobody was asked about one that is updated")
			}
		})
	}
	t.Run("a row of a client's own account", func(t *testing.T) {
		require.NoError(t, write(t, ofTheClient))
		hear(t, due{ofTheClient: aVersion})
		hear(t, due{ofTheClient: change(t, ofTheClient)})
	})
	t.Run("somebody who is placed in an account", func(t *testing.T) {
		hear(t, due{r.placed(t, r.owner, r.person(t, "viewer")): aVersion})
	})
	for _, l := range listeners {
		for _, what := range happened {
			if l.ofRows {
				saw.want(t, l.way.name+", "+what)
			}
		}
	}
	for _, c := range r.kinds {
		if c.RowAuthz.Tier != langparser.RowAuthzGatedQueries && c.RowAuthz.Owner != langparser.RowAuthzSelfOwnedField {
			saw.want(t, "who made a change to "+c.Name)
		}
	}
}

// updatesOf are the mutations of a kind that update a row. Another one writes the
// row once more, which is told as a row that was created.
func (r *recordRules) updatesOf(c *concept.Concept) []*memqlengine.Function {
	return slices.DeleteFunc(r.mutationsOf(c), func(fn *memqlengine.Function) bool {
		return fn.MutationTemplate == nil || fn.MutationTemplate.Kind != ast.MutationKindUpdate
	})
}

// aClient makes an account of a client's own with one person in it, who is
// connected, and gives a row that is recorded under it and not yet written.
func (r *recordRules) aClient(t *testing.T) (*rulePerson, *madeRow) {
	t.Helper()
	user, account := r.person(t, "viewer"), r.aClientsAccount(t, "")
	r.places(t, account, user, auth.AccountMember)
	client := r.connect(t, "viewer", user)
	client.as = "client"
	at := slices.IndexFunc(r.kinds, func(c *concept.Concept) bool { return c.Name == groupKind })
	return client, &madeRow{kind: r.kinds[at], id: groupKind + ":a-clients-own", fields: map[string]any{
		"name": "Night shift", "kind": "custom", "status": "active", "accountId": account, "ownerUserId": "",
	}}
}

// placed has somebody place a person in the primary account, and gives the row
// that says so.
func (r *recordRules) placed(t *testing.T, by *rulePerson, user string) *madeRow {
	t.Helper()
	is := replyOf(t, by.overTheStream(t, fmt.Sprintf(`builtin accountAccess(accountId: %q)`, primaryAccount)))
	reply := replyOf(t, by.overTheStream(t, fmt.Sprintf(`builtin accountAccessUpdate(accountId: %q, revision: %q, operation: "members", userIds: [%q], role: "member")`,
		primaryAccount, is["revision"], memqlengine.BareShortId(user))))
	id := membershipKind + ":" + groups.AccountGroupID(primaryAccount) + "-" + memqlengine.BareShortId(user)
	row := r.rowOf(t, membershipKind, id)
	require.NotNil(t, row, "%s was not placed: %v", user, reply)
	return row
}
