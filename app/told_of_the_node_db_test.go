package app

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	"github.com/MemQL/Engine/core/logger"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// WHAT HAPPENS ON THE NODE is told to whoever is the owner or an administrator at
// that moment: who signs in and leaves, with their name and address, is no row of
// anybody's. Somebody whose role has changed goes on with a token of the role they
// have now, on the connection they hold and with the subscriptions they took on it.
// They are told of the rows that role reads, and no more of what is no row.
func TestOnlyWhoeverIsAnAdministratorNowIsToldOfTheNode(t *testing.T) {
	bothWays(t, onlyWhoeverIsAnAdministratorNowIsToldOfTheNode)
}

func onlyWhoeverIsAnAdministratorNowIsToldOfTheNode(t *testing.T) {
	n := startRuleNode(t)
	was := n.someone(t, "admin")
	const signedIn = events.TopicSessionOpened
	still, theirs := n.admin.hears(t, everything), was.hears(t, everything)
	before := n.someone(t, "writer")
	for _, heard := range []*allThatHappens{still, theirs} {
		until(t, func() string { return heard.misses(signedIn, before.user) })
	}

	n.change(t, was.user, map[string]any{"role": "viewer", "place": "member"})
	rotated := was.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_RotateAuth{
		RotateAuth: &memqlv1.RotateAuthMsg{AccessToken: n.refresh(t, n.cluster, was.signedIn)},
	}}).GetRotateAuthResult()
	require.True(t, rotated.GetOk(), "%s: %s", rotated.GetError(), rotated.GetErrorDescription())

	// Their own row is told to them, on the same subscription. What is told on one comes
	// in the order it happened, so with it everything before it has come.
	nowCalled := func(name string) {
		n.change(t, was.user, map[string]any{"firstName": name})
		until(t, func() string {
			if slices.ContainsFunc(theirs.all(), func(fields map[string]any) bool { return fields["firstName"] == name }) {
				return ""
			}
			return "they were not told that they are called " + name + " now"
		})
	}
	nowCalled("An")
	theirs.forget() // what was on its way when their role changed
	for range 3 {
		somebody := n.someone(t, "writer")
		until(t, func() string { return still.misses(signedIn, somebody.user) })
	}
	nowCalled("Ana")
	require.Empty(t, theirs.thatAreNoRow(), "somebody who is a viewer now was told what happens on the node")
}

// A CHANGE OF A KIND THE NODE DOES NOT KNOW is told to nobody. Another node of the
// instance may run a later release and know it, and the changes of the cluster's own
// kinds go to every node. A statement over the kind is refused here for everybody, and
// being told of a change is one more way of reading.
func TestNobodyIsToldOfAKindTheNodeDoesNotKnow(t *testing.T) {
	bothWays(t, nobodyIsToldOfAKindTheNodeDoesNotKnow)
}

func nobodyIsToldOfAKindTheNodeDoesNotKnow(t *testing.T) {
	n := startRuleNode(t)
	const later = "v1:cluster:laterrecord"
	for _, p := range n.everyone() {
		for _, answer := range p.everyRoute(t, `concept=="`+later+`"`) {
			require.Contains(t, answer.refused, later, "%s: the %s was answered %s", answer.route, p.role, answer.text)
		}
	}
	n.tellsNobody(t, events.NewEvent(events.TopicNodeUpdated(later), events.KindNodeUpdated, map[string]any{
		"concept": later, "id": later + ":one", "payload": map[string]any{"ownerUserId": n.writer.user, "text": "about it"},
	}))
}

// A CHANGE THAT DOES NOT NAME ITS KIND is told to nobody, the person whose row it is
// among them. The node's log says where it came by, once each time it is published,
// however many listen.
func TestNobodyIsToldOfAChangeThatDoesNotNameItsKind(t *testing.T) {
	bothWays(t, nobodyIsToldOfAChangeThatDoesNotNameItsKind)
}

func nobodyIsToldOfAChangeThatDoesNotNameItsKind(t *testing.T) {
	n := startRuleNode(t)
	said := &keptLines{}
	logger.SetSink(said)
	t.Cleanup(func() { logger.SetSink(nil) })
	topic := events.TopicNodeUpdated(personKind)
	n.tellsNobody(t, events.NewEvent(topic, events.KindNodeUpdated, map[string]any{
		"id": n.writer.user, "payload": map[string]any{"firstName": "Ana"},
	}))
	warned := said.with("names no concept")
	require.Len(t, warned, len(n.everyone()), "it was published once for each of them")
	for _, line := range warned {
		require.Equal(t, map[string]any{"topic": topic}, line.Attributes)
	}
}

// keptLines is the lines that the parts of a node with a logger of their own write.
type keptLines struct {
	mu    sync.Mutex
	lines []logger.Line
}

func (k *keptLines) Write(line logger.Line) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lines = append(k.lines, line)
}

// with is every line kept whose message holds s.
func (k *keptLines) with(s string) (out []logger.Line) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, line := range k.lines {
		if strings.Contains(line.Message, s) {
			out = append(out, line)
		}
	}
	return out
}

// tellsNobody sends an event about a row while a person of each role listens to
// everything they may ask for. It waits until each was told of what everybody reads,
// which happened after it.
func (n *ruleNode) tellsNobody(t *testing.T, event events.Event) {
	t.Helper()
	const open, last = "v1:rbac:capability", "last"
	for _, p := range n.everyone() {
		asks := []memqlv1.SubscriptionKind{memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS}
		if p == n.owner || p == n.admin {
			asks = append(asks, everything)
		}
		heard := p.hears(t, asks...)
		n.app.eventBus.PublishSync(event)
		n.app.eventBus.PublishSync(events.NewEvent(events.TopicNodeUpdated(open), events.KindNodeUpdated, map[string]any{
			"concept": open, "id": open + ":" + last, "payload": map[string]any{"label": last},
		}))
		until(t, func() string { return heard.misses(events.TopicNodeUpdated(open), open+":"+last) })
		for _, fields := range heard.all() {
			require.NotEqual(t, event.Topic, fields["topic"], "the %s was told %v", p.role, fields)
		}
	}
}

// A MISSED PRECONDITION OF AN AUTOMATION is no row, and says which row the automation
// was to run for. What that row holds is told by its own change, to those who read it.
func TestAMissedPreconditionTellsWhichRowItWas(t *testing.T) {
	bothWays(t, aMissedPreconditionTellsWhichRowItWas)
}

func aMissedPreconditionTellsWhichRowItWas(t *testing.T) {
	line := dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render()
	memqldsl.RegisterTree("reminders", fstest.MapFS{"memql.toml": {Data: []byte(line)}, "automations.memql": {Data: []byte(`
/// Greets somebody whose name has changed, while the desk is open.
@trigger(event="node.updated", concept="` + personKind + `")
automation greetByTheNewName {
  args { event any }
  precondition theDeskIsOpen {
    check: event.payload.deskIsOpen == true
    literal: deskIsOpen
  }
  return 1
}
`)}})
	t.Cleanup(func() { memqldsl.UnregisterTree("reminders") })
	n := startRuleNode(t)
	const name = "Ana of the desk"
	heard := map[*rulePerson]*allThatHappens{n.owner: n.owner.hears(t, everything), n.admin: n.admin.hears(t, everything)}
	n.change(t, n.writer.user, map[string]any{"firstName": name})
	for p, all := range heard {
		var missed map[string]any
		until(t, func() string {
			for _, fields := range all.all() {
				if fields["topic"] == events.TopicPreconditionMissed {
					missed = fields
					return ""
				}
			}
			return "the " + p.role + " was not told of the missed precondition"
		})
		require.Equal(t, map[string]any{"concept": personKind, "id": memql.BareShortId(n.writer.user)}, missed["triggerPayload"], "to the %s", p.role)
		require.NotContains(t, fmt.Sprint(missed), name, "to the %s", p.role)
	}
}

const everything = memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL

// allThatHappens is what one connection is sent of what it asked for.
type allThatHappens struct {
	mu   sync.Mutex
	came []map[string]any
}

// hears asks for all that there is of each kind of subscription, on the person's own
// connection.
func (p *rulePerson) hears(t *testing.T, kinds ...memqlv1.SubscriptionKind) *allThatHappens {
	t.Helper()
	heard := &allThatHappens{}
	go func() {
		for message := range p.conn.Dispatcher().Events() {
			if event := message.GetEvent(); event != nil {
				heard.mu.Lock()
				heard.came = append(heard.came, event.GetPayload().AsMap())
				heard.mu.Unlock()
			}
		}
	}()
	for _, kind := range kinds {
		said := p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: &memqlv1.SubscribeMsg{
			Kind: kind,
		}}}).GetEvent().GetPayload().AsMap()
		require.Equal(t, "subscribed", said["status"], "%s, as the %s: %v", kind, p.role, said)
	}
	return heard
}

// misses says that nothing has come yet on a topic about a person or a row, or nothing.
func (a *allThatHappens) misses(topic, whom string) string {
	for _, fields := range a.all() {
		for _, about := range []string{"subject", "id"} {
			if id, _ := fields[about].(string); fields["topic"] == topic && id != "" && strings.HasSuffix(whom, id) {
				return ""
			}
		}
	}
	return fmt.Sprintf("nothing was told on %s about %s", topic, whom)
}

func (a *allThatHappens) all() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.came)
}

func (a *allThatHappens) forget() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.came = nil
}

// thatAreNoRow is what came of the node itself.
func (a *allThatHappens) thatAreNoRow() []map[string]any {
	var out []map[string]any
	for _, fields := range a.all() {
		if topic, _ := fields["topic"].(string); !strings.HasPrefix(topic, events.TopicGraphNode+".") {
			out = append(out, fields)
		}
	}
	return out
}
