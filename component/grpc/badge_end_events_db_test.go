package memql

// WHAT GOES OUT ON A STREAM ONCE ITS BADGE OR ITS ROLE TEST HAS ENDED: no event, whether it tells
// of a row or not, and none that was judged before. Its requests are refused from then on too
// (badge_gate_test.go). A badge's stream stays open, so that the terminal goes on with its own token.
// An event that was judged for the badge's person does not go out to the terminal either, and the
// first notification after a change of the rights says that events may be missing.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/verifier"
)

// wire is a client's end of a stream as the interceptors have it, below the types of the messages.
type wire struct{ *bindingStream }

func (w wire) SendMsg(m any) error { return w.Send(m.(*memqlv1.MemqlServerMessage)) }

func (w wire) RecvMsg(m any) error {
	msg, err := w.Recv()
	if err == nil {
		proto.Merge(m.(proto.Message), msg)
	}
	return err
}

// listener is a client that opened a stream with a token and is told of what happens.
type listener struct {
	*bindingStream
	bus   *events.Bus
	ended chan error
	count int
}

func newListener(t *testing.T, p *placedPeople, v *verifier.Verifier, token string) *listener {
	t.Helper()
	ctx, hangUp := context.WithCancel(metadata.NewIncomingContext(auth.ContextWithClientOrigin(context.Background()),
		metadata.Pairs("authorization", "Bearer "+token)))
	l := &listener{bus: events.NewBus(), ended: make(chan error, 1),
		bindingStream: &bindingStream{captureStream: &captureStream{ctx: ctx}, extra: make(chan *memqlv1.MemqlClientMessage)}}
	t.Cleanup(l.bus.Close)
	t.Cleanup(hangUp)
	svc := &service{engine: p.engine, logger: testLogger(), eventBus: l.bus, verifier: v,
		identityResolver: auth.NewIdentityResolver(&engineQueryRunner{engine: p.engine}, testLogger())}
	go func() {
		l.ended <- verifier.StreamInterceptor(v, testLogger())(svc, wire{l.bindingStream},
			&grpc.StreamServerInfo{FullMethod: memqlv1.MemqlService_Stream_FullMethodName}, memqlv1.MemqlService_ServiceDesc.Streams[0].Handler)
	}()
	return l
}

func (l *listener) says(t *testing.T, msg *memqlv1.MemqlClientMessage) {
	t.Helper()
	select {
	case l.extra <- msg:
	case err := <-l.ended:
		require.FailNow(t, "the stream has ended", "%v", err)
	}
}

// listens asks for every event there is, and listensToRows for those that tell of a row.
func (l *listener) listens(t *testing.T) {
	t.Helper()
	l.subscribes(t, memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL)
}

func (l *listener) listensToRows(t *testing.T) {
	t.Helper()
	l.subscribes(t, memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS)
}

func (l *listener) subscribes(t *testing.T, kind memqlv1.SubscriptionKind) {
	t.Helper()
	l.says(t, &memqlv1.MemqlClientMessage{MessageId: "listen", Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: &memqlv1.SubscribeMsg{
		SubscriptionId: "every-event", Kind: kind}}})
	require.Eventually(t, func() bool { return l.bus.SubscriberCount() > 0 }, generous, time.Millisecond, "the stream takes the subscription")
}

// hears is the answer to a client that gives up a request: a notification that is no event's. Like
// each of them it says that events are missing if nobody has said so yet, and the next one does not.
func (l *listener) hears(t *testing.T) *memqlv1.EventNotification {
	t.Helper()
	l.count++
	request := fmt.Sprintf("request-%d", l.count)
	l.says(t, &memqlv1.MemqlClientMessage{MessageId: request, Payload: &memqlv1.MemqlClientMessage_CancelRequest{CancelRequest: &memqlv1.CancelRequestMsg{RequestId: request}}})
	answer := func() *memqlv1.EventNotification {
		return l.sentWhere(func(msg *memqlv1.MemqlServerMessage) bool { return msg.GetCorrelateTo() == request }).GetEvent()
	}
	require.Eventually(t, func() bool { return answer() != nil }, generous, time.Millisecond, "nobody answers")
	return answer()
}

func (l *listener) goesOnWith(t *testing.T, token string) {
	t.Helper()
	l.count++
	request := fmt.Sprintf("token-%d", l.count)
	l.says(t, &memqlv1.MemqlClientMessage{MessageId: request, Payload: &memqlv1.MemqlClientMessage_RotateAuth{RotateAuth: &memqlv1.RotateAuthMsg{AccessToken: token}}})
	require.Eventually(t, func() bool {
		answer := l.sentWhere(func(msg *memqlv1.MemqlServerMessage) bool { return msg.GetCorrelateTo() == request })
		return answer.GetRotateAuthResult().GetOk()
	}, generous, time.Millisecond, "the stream goes on with another token")
}

// happens is two events, by their names: somebody stores a file, which is a row that they alone
// read, and somebody signs in, which is no row and is for whoever runs the node.
func (l *listener) happens(whose string) (file, visit string) {
	l.count++
	const files = "v1:common:attachment"
	file, visit = fmt.Sprintf("file-%d", l.count), fmt.Sprintf("visit-%d", l.count)
	l.bus.PublishSync(graphEvent(files, files+":"+file, map[string]any{
		"uploadedBy": whose, "fileName": file, "blobUrl": "a", "mimeType": "text/plain", "status": "ready"}))
	l.bus.PublishSync(events.Event{Topic: events.TopicSessionOpened, Kind: events.KindSessionOpened, Timestamp: time.Now(), Payload: map[string]any{"id": visit}})
	return file, visit
}

// changes is the event of a stored row, by the row's name.
func (l *listener) changes(kind string, row map[string]any) (name string) {
	l.count++
	name = fmt.Sprintf("row-%d", l.count)
	l.bus.PublishSync(graphEvent(kind, kind+":"+name, row))
	return name
}

func (l *listener) sentWhere(is func(*memqlv1.MemqlServerMessage) bool) *memqlv1.MemqlServerMessage {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, msg := range l.sent {
		if is(msg) {
			return msg
		}
	}
	return nil
}

// told is the notification of the event with this name, or nil while there is none.
func (l *listener) told(name string) *memqlv1.EventNotification {
	return l.sentWhere(func(msg *memqlv1.MemqlServerMessage) bool {
		return strings.HasSuffix(msg.GetEvent().GetPayload().GetFields()["id"].GetStringValue(), name)
	}).GetEvent()
}

func (l *listener) isTold(t *testing.T, name string) *memqlv1.EventNotification {
	t.Helper()
	require.Eventually(t, func() bool { return l.told(name) != nil }, generous, time.Millisecond, "nobody is told of %s", name)
	return l.told(name)
}

// isToldNothingFrom is what follows the moment at which the stream's credential ends: the same goes
// on happening, and nothing of it goes out.
func (l *listener) isToldNothingFrom(t *testing.T, end time.Time, whose string) {
	t.Helper()
	time.Sleep(time.Until(end))
	var names []string
	for range 10 {
		file, visit := l.happens(whose)
		names = append(names, file, visit)
		time.Sleep(50 * time.Millisecond)
	}
	out := slices.DeleteFunc(names, func(name string) bool { return l.told(name) == nil })
	assert.Empty(t, out, "events went out after the end")
}

// expiryOf is the moment from which a token is good for nothing.
func expiryOf(t *testing.T, token string) time.Time {
	t.Helper()
	end, _ := said(t, token)["exp"].(float64)
	require.NotZero(t, end)
	return time.Unix(int64(end), 0)
}

func TestNoEventGoesOutOnceTheBadgeOfAStreamHasEnded(t *testing.T) {
	authtest.BothWays(t, noEventGoesOutOnceTheBadgeOfAStreamHasEnded)
}

func noEventGoesOutOnceTheBadgeOfAStreamHasEnded(t *testing.T) {
	p := newPlacedPeople(t)
	standing := auth.InstalledStandingSource()
	auth.SetStandingSource(p.engine)
	t.Cleanup(func() { auth.SetStandingSource(standing) })
	own, badge, v := newRotateAuthFixtureWithBadge(t)
	const terminal, person = "v1:identity:user:a-viewer", "v1:identity:user:a-admin"
	l := newListener(t, p, v, own(terminal, "a-viewer@example.test", "viewer"))
	l.goesOnWith(t, badge(person, "admin", time.Hour))
	if auth.PlacesDecide() {
		l.listensToRows(t) // with a badge nobody is a Manager there
	} else {
		l.listens(t)
	}
	file, visit := l.happens(person)
	l.isTold(t, file)
	if !auth.PlacesDecide() {
		l.isTold(t, visit)
	}

	// They hold the badge to the terminal once more, and walk away.
	last := badge(person, "admin", time.Second)
	l.goesOnWith(t, last)
	l.isToldNothingFrom(t, expiryOf(t, last), person)

	l.goesOnWith(t, own(terminal, "a-viewer@example.test", "viewer"))
	file, _ = l.happens(terminal)
	assert.True(t, l.isTold(t, file).GetGapBefore(), "the terminal is not told that events are missing")
	file, _ = l.happens(terminal)
	assert.False(t, l.isTold(t, file).GetGapBefore(), "none is missing since the last one")
}

// slowRead is a database that takes its time: once it is armed, it holds the first statement that
// names this until it may go on.
type slowRead struct {
	names       string
	armed       atomic.Bool
	asked, goOn chan struct{}
}

func (r *slowRead) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if strings.Contains(q.Query, r.names) && r.armed.CompareAndSwap(true, false) {
		close(r.asked)
		<-r.goOn
	}
	return ctx
}

func (*slowRead) AfterQuery(context.Context, *bun.QueryEvent) {}

// AN EVENT GOES OUT TO WHOM IT WAS JUDGED FOR, OR TO NOBODY. An account changes that the badge's
// person is told of and the terminal is not. While the database is asked about it the badge ends, or
// the terminal goes on with its own token. The next notification says that an event is missing.
func TestAnEventGoesOutOnlyToWhomItWasJudgedFor(t *testing.T) {
	authtest.RolesDecide(t)
	const terminal, person, accounts = "v1:identity:user:a-viewer", "v1:identity:user:a-admin", "v1:accounts:account"
	for _, tc := range []struct {
		what  string
		badge time.Duration
		back  bool
	}{
		{"the badge has ended", 3 * time.Second, false},
		{"the terminal is back on its own token", time.Hour, true},
	} {
		t.Run(tc.what, func(t *testing.T) {
			p := newPlacedPeople(t)
			slow := &slowRead{names: "'" + accounts + "'", asked: make(chan struct{}), goOn: make(chan struct{})}
			goOn := sync.OnceFunc(func() { close(slow.goOn) })
			defer goOn()
			p.db.AddQueryHook(slow)
			own, badge, v := newRotateAuthFixtureWithBadge(t)
			l := newListener(t, p, v, own(terminal, "a-viewer@example.test", "viewer"))
			l.listensToRows(t)
			changes := func(account string) {
				l.bus.PublishSync(graphEvent(accounts, accounts+":"+account, map[string]any{
					"name": "A client", "ownerUserId": "v1:identity:user:another-user", "status": "active", "domainStatus": "unverified"}))
			}
			l.goesOnWith(t, badge(person, "admin", time.Hour))
			changes("client-one")
			l.isTold(t, "client-one")

			last := badge(person, "admin", tc.badge)
			l.goesOnWith(t, last)
			slow.armed.Store(true)
			changes("client-two")
			select {
			case <-slow.asked:
			case <-time.After(generous):
				require.FailNow(t, "the database is asked nothing about it")
			}
			if tc.back {
				l.goesOnWith(t, own(terminal, "a-viewer@example.test", "viewer"))
			} else {
				time.Sleep(time.Until(expiryOf(t, last)))
			}
			l.hears(t) // so whatever a change of the reader says is said

			goOn()
			missing := false
			for asked := time.Now(); !missing && l.told("client-two") == nil && time.Since(asked) < generous; time.Sleep(time.Millisecond) {
				missing = l.hears(t).GetGapBefore()
			}
			assert.Nil(t, l.told("client-two"), "it goes out")
			assert.True(t, missing, "nobody says that it is missing")

			if !tc.back {
				l.goesOnWith(t, own(terminal, "a-viewer@example.test", "viewer"))
			}
			changes("client-three")
			file, _ := l.happens(terminal)
			l.isTold(t, file)
			assert.Nil(t, l.told("client-three"), "the terminal is told of such an account itself")
		})
	}
}

// EVENTS MAY BE MISSING WHEN A STREAM GOES ON WITH OTHER RIGHTS, because what happened until then was
// judged by the ones before. They are somebody else's, or the same person has others by then: a
// renewed token brings the role that they have now, and with a badge their place in an account counts
// for no more than the role that the terminal lends. Events are missing after a badge that had ended,
// too, whoever goes on, because nobody was told of anything. The first notification from then on says
// so, also when another one has said it before the change. Somebody whose token is renewed in time and
// brings nothing new has missed nothing.
func TestAStreamThatGoesOnWithOtherRightsSaysThatEventsMayBeMissing(t *testing.T) {
	authtest.RolesDecide(t)
	d := newClientDesk(t)
	user := func(who string) string { return "v1:identity:user:" + who }
	reader, token := "a-admin", d.own(user("a-admin"), "a-admin@example.test", "admin")
	l := newListener(t, d.placedPeople, d.stream.verifier, token)
	l.goesOnWith(t, token)
	assert.False(t, l.hears(t).GetGapBefore(), "the token is renewed before the stream is asked for anything else")
	l.listensToRows(t)

	// Somebody stores a file, which they alone read. Or a page of the client's account changes. Its
	// owner and its administrators read that, but not with a badge at the terminal of a user, and not
	// as an administrator of the instance.
	file := func(who string) string { name, _ := l.happens(user(who)); return name }
	page := func(string) string { return l.changes(deskPage, d.page("a page")) }

	const long, short = time.Hour, 3 * time.Second
	for _, step := range []struct {
		what          string
		who, role     string        // whoever goes on, and the role that they have by then
		lends         string        // the terminal's role, if they hold their badge to it
		badge         time.Duration // a short one has ended when the stream goes on after it
		happens       func(who string) string
		missing, said bool // whether that is missing, and whether they are told that something may be
	}{
		{"somebody holds their badge to the terminal", "a-user", "user", "admin", long, file, true, true},
		{"they hold it there once more", "a-user", "user", "admin", long, file, false, false},
		{"somebody else holds theirs to it", "another-user", "user", "admin", long, file, true, true},
		{"the terminal goes on with its own token", "a-admin", "admin", "", 0, file, true, true},
		{"its token is renewed", "a-admin", "admin", "", 0, file, false, false},
		{"somebody holds their badge to it", "a-user", "user", "admin", short, file, true, true},
		{"they hold it there once more, when it has ended", "a-user", "user", "admin", short, file, true, true},
		{"the terminal goes on when it has ended", "a-admin", "admin", "", 0, file, true, true},
		{"its token is renewed, and its person is a user by now", "a-admin", "user", "", 0, page, true, true},
		{"its person holds their own badge to it", "a-admin", "user", "user", long, file, false, true},
		{"they go back to their own session before the badge ends", "a-admin", "user", "", 0, page, true, true},
		{"a viewer holds their badge to it", "a-viewer", "viewer", "user", long, file, true, true},
		{"they hold it there once more, and it is an administrator's terminal by now", "a-viewer", "viewer", "admin", long, page, true, true},
	} {
		end := expiryOf(t, token)
		ended := time.Until(end) < short
		if ended {
			time.Sleep(time.Until(end))
		}
		if d.stored(t, user(step.who), "role") != step.role {
			d.place(t, step.who, step.role, true)
		}
		before := step.happens(step.who)
		if ended {
			time.Sleep(250 * time.Millisecond) // nobody is told of anything
		} else {
			l.isTold(t, file(reader)) // and what came before it is judged
		}
		l.hears(t) // so whatever is missing until now is said

		if reader = step.who; step.lends == "" {
			token = d.own(user(reader), reader+"@example.test", step.role)
		} else {
			token = d.badge(user(reader), step.lends, step.badge)
		}
		l.goesOnWith(t, token)
		assert.Equal(t, step.said, l.isTold(t, step.happens(reader)).GetGapBefore(), "%s: whether the first notification says that events may be missing", step.what)
		assert.Equal(t, step.missing, l.told(before) == nil, "%s: whether one is missing", step.what)
		assert.False(t, l.isTold(t, step.happens(reader)).GetGapBefore(), "%s: none is missing since the last one", step.what)
	}
}

// roleTest is somebody's trial of a role, until it ends.
type roleTest struct {
	as  string
	end time.Time
}

func (r roleTest) VerifyRoleTest(context.Context, string) (*verifier.VerifiedClaims, error) {
	if !time.Now().Before(r.end) {
		return nil, errors.New("the role test has ended")
	}
	return &verifier.VerifiedClaims{UserId: r.as, Class: auth.RoleTestClass, Role: "admin", Source: verifier.SourceRoleTest, ExpiresAt: r.end,
		ClaimsMap: map[string]any{"sub": r.as, "role": "admin", "class": auth.RoleTestClass, "exp": r.end.Unix(), "role_test_session": "a-test"}}, nil
}

func TestNoEventGoesOutOnceTheRoleTestOfAStreamHasEnded(t *testing.T) {
	authtest.RolesDecide(t)
	p := newPlacedPeople(t)
	const persona = "v1:identity:user:role-test-example"
	p.write(t, "v1:identity:user", "role-test-example", map[string]any{
		"displayName": "A persona", "primaryEmail": "persona@example.test", "role": "admin", "active": true})
	_, v := newRotateAuthFixture(t)
	end := time.Now().Truncate(time.Second).Add(4 * time.Second)
	v.SetRoleTestVerifier(roleTest{as: persona, end: end})
	l := newListener(t, p, v, "mql_test_example")
	l.listens(t)
	file, visit := l.happens(persona)
	l.isTold(t, file)
	l.isTold(t, visit)
	l.isToldNothingFrom(t, end, persona)
}
