package memql

// OPEN STREAMS. A stream lives for minutes or hours, and a memo kept for its
// life would keep what was read about its person for that long. So a stream's
// own memo holds nothing. Each event is answered from a child of it at most two
// seconds old (recentAccountScopeMemo). Where an organization owns the kind, only
// whom the person outranks is asked there, and the rest of a memo made for the
// event. A place or a role given or taken on any replica is seen within seconds,
// whoever the stream's person is, and a read that failed is the answer for one
// window only.
//
// The tests that cross replicas seed and change rows through engine A and read
// through engine B, two engines over one Postgres sharing no memory.

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// recentAccountScopeMemo hands every event of one window the same child, and
// replaces it once it is older than the window.
func TestTheStreamMemosChildLastsOneWindow(t *testing.T) {
	e := &MemQLEngine{}
	stream := &accountScopeMemo{engine: e}
	now := time.Now()

	first := recentAccountScopeMemo(stream, now)
	require.NotNil(t, first)
	require.NotSame(t, stream, first, "the child is a memo of its own")
	require.Same(t, e, first.engine, "the child answers through the stream's engine")
	require.Same(t, first, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge/2)), "within the window")
	require.Same(t, first, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge)), "at exactly the window it is still at most that old")
	second := recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge+time.Millisecond))
	require.NotSame(t, first, second, "older than the window, the child is replaced")
	require.Same(t, second, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge+time.Millisecond)))
	require.NotSame(t, second, recentAccountScopeMemo(stream, now), "a time before the child's is no age the child can vouch for")
	require.Nil(t, recentAccountScopeMemo(nil, now))

	// Concurrent askers of one window share one child.
	fresh := &accountScopeMemo{engine: e}
	var wg sync.WaitGroup
	children := make([]*accountScopeMemo, 16)
	for i := range children {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			children[i] = recentAccountScopeMemo(fresh, now)
		}(i)
	}
	wg.Wait()
	for _, child := range children {
		require.Same(t, children[0], child)
	}
}

// streamReplicas is two engines over one isolated schema, with the hierarchy
// fixture written through the first.
func streamReplicas(t *testing.T) (a, b *MemQLEngine) {
	t.Helper()
	a, b, _, _, _ = twoReplicaEngines(t)
	seedHierarchy(t, a)
	return a, b
}

// ownStream is the context of a stream a person's own sign-in opened, as the
// fan-out builds it: the person's own session (auth.CarryOwnSession) over base,
// and the memos of a stream (SubscriptionRankContext). role is what their
// sign-in read off their user row.
func ownStream(t *testing.T, e *MemQLEngine, base context.Context, user string, role auth.Role) (context.Context, *auth.AccessContext) {
	t.Helper()
	own := ownSessionContext(t, context.Background(), user, role)
	ac, _ := auth.AccessFromContext(own)
	require.True(t, auth.RoleIsOwnSession(own), "precondition: the sign-in is the person's own session")
	return e.SubscriptionRankContext(auth.CarryOwnSession(base, own)), ac
}

// streamMemo is the memo a stream's context carries for its life.
func streamMemo(t *testing.T, stream context.Context) *accountScopeMemo {
	t.Helper()
	memo, _ := stream.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	require.NotNil(t, memo, "the stream carries no account memo")
	return memo
}

// windowBegan says when the window began that the stream's last event was in.
// With longAgo the next event begins another one. With this moment it still
// belongs to that one, however long the test took.
func windowBegan(t *testing.T, stream context.Context, at time.Time) {
	t.Helper()
	memo := streamMemo(t, stream)
	memo.recentMu.Lock()
	defer memo.recentMu.Unlock()
	memo.recentAt = at
}

func longAgo() time.Time { return time.Now().Add(-subscriptionBoundaryMaxAge - time.Second) }

// holdsNothing is that no answer stays on the stream's own context.
func holdsNothing(t *testing.T, stream context.Context, who string) {
	t.Helper()
	assert.Nil(t, stream.Value(rankScopeMemoKey{}), "%s: the stream's own context holds whom they outrank", who)
	memo := streamMemo(t, stream)
	assert.Nil(t, memo.scope, "%s: the stream's own memo holds an account scope", who)
	assert.Zero(t, len(memo.marked)+len(memo.members)+len(memo.clientRoles)+len(memo.primaryStaff), "%s: the stream's own memo holds what was read of a person", who)
	memo.access.Range(func(key, _ any) bool {
		t.Errorf("%s: the stream's own memo holds %v", who, key)
		return true
	})
}

// streamedRow is a stored row, as its event has it.
func streamedRow(t *testing.T, e *MemQLEngine, concept, id string) memorynodes.MemoryNode {
	t.Helper()
	row, found, err := authorityRow(context.Background(), e.database(), concept, id)
	require.NoError(t, err)
	require.True(t, found, "%s %s is not stored", concept, id)
	return row
}

// clientStreams is three of a client's own people, a Viewer, a Developer and the
// owner, each with a stream open on b, and the rows whose events come: one of a
// kind that names one account and one of a kind that has a list of them, for the
// account that the three are in and for another one. None of them owns such a row,
// and no organization owns the kinds (RegisterOrganizationOwned).
type clientStreams struct {
	a, b    *MemQLEngine
	who     []string
	streams map[string]context.Context
	actors  map[string]*auth.AccessContext
	rows    map[string]memorynodes.MemoryNode
}

func newClientStreams(t *testing.T) *clientStreams {
	t.Helper()
	mountBoundaryReads(t)
	a, b, _ := boundaryFixture(t)
	c := &clientStreams{a: a, b: b, who: []string{"member", "developer-a", "client-owner"},
		streams: map[string]context.Context{}, actors: map[string]*auth.AccessContext{}, rows: map[string]memorynodes.MemoryNode{}}
	c.change(t, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"developer-a"}, "role": "developer"})
	for _, account := range []string{"client", "other"} {
		board, item := "board-of-"+account, "item-of-"+account
		seedRowIn(t, a, catalogBoard, board, "ownerUserId", userRef("stranger"), account, map[string]any{"title": "A board", "status": "live"})
		seedRowIn(t, a, catalogItem, item, "ownerUserId", userRef("stranger"), "", map[string]any{"title": "An item", "status": "open", "accountIds": []string{conceptAccount + ":" + account}})
		c.rows[board], c.rows[item] = streamedRow(t, a, catalogBoard, board), streamedRow(t, a, catalogItem, item)
	}
	c.open(t)
	return c
}

// open gives everybody a new stream.
func (c *clientStreams) open(t *testing.T) {
	t.Helper()
	for _, who := range c.who {
		c.streams[who], c.actors[who] = ownStream(t, c.b, context.Background(), who, clientOwnerRole)
	}
}

// change has somebody change who is in an account, on the replica without the streams.
func (c *clientStreams) change(t *testing.T, by string, role auth.Role, account string, args map[string]any) {
	t.Helper()
	_, err := accessChange(t, c.a, by, role, account, args)
	require.NoError(t, err)
}

// sent is the accounts whose rows somebody is sent on their open stream, and read those
// whose rows they read in a request of their own.
func (c *clientStreams) sent(t *testing.T, who string) []string {
	t.Helper()
	return c.accounts(t, func(_ string, row memorynodes.MemoryNode) bool {
		return AdmitSubscriptionRow(c.streams[who], c.actors[who], row.Concept, row.ID, row.Payload) == SubscriptionAdmit
	})
}

func (c *clientStreams) read(t *testing.T, who string) []string {
	t.Helper()
	return c.accounts(t, func(id string, row memorynodes.MemoryNode) bool {
		return idsVisibleTo(t, c.b, ownSession(t, c.b, who, clientOwnerRole), rawRead(row.Concept))[id]
	})
}

// accounts is the accounts whose two rows are there. One is never there alone.
func (c *clientStreams) accounts(t *testing.T, there func(id string, row memorynodes.MemoryNode) bool) []string {
	t.Helper()
	var out []string
	for _, account := range []string{"client", "other"} {
		board, item := "board-of-"+account, "item-of-"+account
		is := there(board, c.rows[board])
		require.Equal(t, is, there(item, c.rows[item]), "of %s, one of the two rows is there alone", account)
		if is {
			out = append(out, account)
		}
	}
	return out
}

// AN OPEN STREAM GOES BY WHERE ITS READER IS NOW. It is open while the group that
// places its person in another account is archived on the other replica, while they
// are given a place there, and while the one in their own account is taken. An event
// of the window that began before the change may still be answered by the older place.
// The first one after it is answered as a read is.
func TestAnOpenStreamGoesByWhereItsReaderIsNow(t *testing.T) {
	c := newClientStreams(t)
	seedGroup(t, c.a, "guests", "Guests", "custom", "other")
	for _, who := range c.who {
		seedMembership(t, c.a, "guests", who, "active")
	}
	client, other := "client", "other"
	for _, step := range []struct {
		what   string
		change func()
		in     []string
	}{
		{"at first", func() {}, []string{client, other}},
		{"their group in the other account is archived", func() {
			c.change(t, "primary-owner", auth.RoleOwner, other, map[string]any{"operation": "archiveGroup", "groupId": "guests"})
		}, []string{client}},
		{"they have the same place in the other account", func() {
			c.change(t, "primary-owner", auth.RoleOwner, other, map[string]any{"operation": "members", "userIds": []string{"member", "client-owner"}, "role": "viewer"})
			c.change(t, "primary-owner", auth.RoleOwner, other, map[string]any{"operation": "members", "userIds": []string{"developer-a"}, "role": "developer"})
			c.change(t, "primary-owner", auth.RoleOwner, other, map[string]any{"operation": "transfer", "userId": "client-owner"})
		}, []string{client, other}},
		{"their place in the first is taken", func() {
			c.change(t, "client-owner", clientOwnerRole, client, map[string]any{"operation": "members", "userIds": []string{"member", "developer-a"}, "remove": true})
			c.change(t, "client-owner", clientOwnerRole, client, map[string]any{"operation": "transfer", "userId": "developer-b"})
			c.change(t, "developer-b", clientOwnerRole, client, map[string]any{"operation": "members", "userIds": []string{"client-owner"}, "remove": true})
		}, []string{other}},
	} {
		c.open(t)
		before := map[string][]string{}
		for _, who := range c.who {
			before[who] = c.sent(t, who)
		}
		step.change()
		for _, who := range c.who {
			windowBegan(t, c.streams[who], time.Now())
			assert.Equal(t, before[who], c.sent(t, who), "%s: %s, within the window", step.what, who)
			windowBegan(t, c.streams[who], longAgo())
			assert.Equal(t, step.in, c.sent(t, who), "%s: %s, after it", step.what, who)
			assert.Equal(t, step.in, c.read(t, who), "%s: %s reads", step.what, who)
			holdsNothing(t, c.streams[who], who)
		}
	}
}

// A READ THAT FAILS BINDS THE WINDOW IT WAS MADE IN, AND NO MORE. While it cannot be
// read where somebody is, their stream brings them no row of any account. The first
// event after that window reads again.
func TestAReadThatFailsBindsAnOpenStreamForOneWindow(t *testing.T) {
	c := newClientStreams(t)
	for _, tc := range []struct {
		unread, statement string
		of                []string
	}{
		{"who is in which group", "'" + conceptIdentityGroupMembership + "'", c.who},
		{"the groups", "'" + conceptIdentityGroup + "'", c.who},
		// Whoever has a Developer's place, as the owner has beside owning the
		// account, is not sent what the other Developers have.
		{"the people", "'" + conceptIdentityUser + "'", []string{"developer-a", "client-owner"}},
	} {
		t.Run(tc.unread, func(t *testing.T) {
			c.open(t)
			blind := &blindTo{names: []string{tc.statement}}
			c.b.database().AddQueryHook(blind)
			blind.while.Store(true)
			for _, who := range tc.of {
				assert.Empty(t, c.sent(t, who), "%s, while it cannot be read", who)
			}
			blind.while.Store(false)
			for _, who := range tc.of {
				windowBegan(t, c.streams[who], time.Now())
				assert.Empty(t, c.sent(t, who), "%s, within the same window", who)
				windowBegan(t, c.streams[who], longAgo())
				assert.Equal(t, []string{"client"}, c.sent(t, who), "%s, after it", who)
			}
		})
	}
}

// The same holds for whom an administrator outranks: while that cannot be read, they are
// told of nobody's rows but their own.
func TestARankThatCouldNotBeReadBindsAnOpenStreamForOneWindow(t *testing.T) {
	mountRankedNote(t)
	c := newClientStreams(t)
	seedApprovalPeople(t, c.a)
	for _, unread := range []struct{ what, statement string }{
		{"which role everybody has", everybodysRole},
		{"who is in which group", "'" + conceptIdentityGroupMembership + "'"},
	} {
		for _, kind := range []string{conceptAccount, rankedNote} {
			t.Run(unread.what+", "+kind, func(t *testing.T) {
				row := c.ofTheirs(t, kind, "client-owner")
				stream, adm := c.administrator(t, context.Background())
				event := func() SubscriptionAdmission {
					return AdmitSubscriptionRow(stream, adm, row.Concept, row.ID, row.Payload)
				}
				blind := &blindTo{names: []string{unread.statement}}
				c.b.database().AddQueryHook(blind)
				blind.while.Store(true)
				assert.Equal(t, SubscriptionDeny, event(), "while it cannot be read")
				blind.while.Store(false)
				windowBegan(t, stream, time.Now())
				assert.Equal(t, SubscriptionDeny, event(), "within the same window")
				read := idsVisibleTo(t, c.b, ownSession(t, c.b, "adm", auth.RoleAdmin), rawRead(kind))
				assert.True(t, read[BareShortId(row.ID)], "a read beside it")
				windowBegan(t, stream, longAgo())
				assert.Equal(t, SubscriptionAdmit, event(), "after it")
			})
		}
	}
}

// rankedNote is a kind whose rows whoever stands no lower than their owner reads, like
// an account, and which no organization owns.
const rankedNote = "v1:ranked:note"

func mountRankedNote(t *testing.T) {
	t.Helper()
	mountFixtureDomain(t, "ranked", fstest.MapFS{"concepts.memql": {Data: []byte(`/// What somebody noted.
@rowAuthz(owner="ownerUserId", rankVisible)
concept note {
  ownerUserId string
  name        string
}
`)}})
}

// administrator is an administrator of the instance with a stream open on b, whose
// node knows the roles as a running one does.
func (c *clientStreams) administrator(t *testing.T, base context.Context) (context.Context, *auth.AccessContext) {
	t.Helper()
	roles, err := c.b.loadRbacCatalog(context.Background())
	require.NoError(t, err)
	c.b.rbacCatalog.Store(roles)
	return ownStream(t, c.b, base, "adm", auth.RoleAdmin)
}

// ofTheirs is the event of an account or a note of somebody's.
func (c *clientStreams) ofTheirs(t *testing.T, kind, who string) memorynodes.MemoryNode {
	t.Helper()
	row := map[string]any{"ownerUserId": userRef(who), "name": "Of " + who}
	if kind == conceptAccount {
		row["status"], row["domainStatus"] = "active", "unverified"
	}
	seedAuthorityFixture(t, c.a, kind, "of-"+who, row)
	return streamedRow(t, c.a, kind, "of-"+who)
}

// AN OPEN STREAM GOES BY WHOM ITS READER OUTRANKS NOW. An administrator of the instance
// is told of the accounts and the notes of whoever stands no higher than they do. While
// their stream is open somebody comes on the other replica who has one, and somebody
// rises above them and stands below them again. An event of the window that began before
// may still be answered by the older ranks. The first one after it is answered as a read
// and a new stream are.
func TestAnOpenStreamGoesByWhomItsReaderOutranksNow(t *testing.T) {
	mountRankedNote(t)
	c := newClientStreams(t)
	seedApprovalPeople(t, c.a)
	for _, kind := range []string{conceptAccount, rankedNote} {
		t.Run(kind, func(t *testing.T) {
			told := func(stream context.Context, adm *auth.AccessContext, row memorynodes.MemoryNode) bool {
				return AdmitSubscriptionRow(stream, adm, row.Concept, row.ID, row.Payload) == SubscriptionAdmit
			}
			stream, adm := c.administrator(t, context.Background())
			known := c.ofTheirs(t, kind, "client-owner")
			for _, step := range []struct {
				what   string
				change func() memorynodes.MemoryNode
				told   bool
			}{
				{"somebody comes who has one", func() memorynodes.MemoryNode {
					seedPrincipal(t, c.a, "newcomer", clientOwnerRole)
					return c.ofTheirs(t, kind, "newcomer")
				}, true},
				{"its owner is a developer of the instance", func() memorynodes.MemoryNode {
					seedPrincipal(t, c.a, "client-owner", auth.RoleDeveloper)
					return known
				}, false},
				{"its owner is a client's again", func() memorynodes.MemoryNode {
					seedPrincipal(t, c.a, "client-owner", clientOwnerRole)
					return known
				}, true},
			} {
				windowBegan(t, stream, longAgo())
				told(stream, adm, known)
				row := step.change()
				windowBegan(t, stream, time.Now())
				assert.Equal(t, !step.told, told(stream, adm, row), "%s: within the window", step.what)
				windowBegan(t, stream, longAgo())
				assert.Equal(t, step.told, told(stream, adm, row), "%s: after it", step.what)
				next, as := c.administrator(t, context.Background())
				assert.Equal(t, step.told, told(next, as, row), "%s: a new stream", step.what)
				read := idsVisibleTo(t, c.b, ownSession(t, c.b, "adm", auth.RoleAdmin), rawRead(kind))
				assert.Equal(t, step.told, read[BareShortId(row.ID)], "%s: a read", step.what)
				holdsNothing(t, stream, "adm")
			}
		})
	}
}

// streamReads counts the statements that are made on one stream's context, and those of
// them that read which role everybody has.
type streamReads struct{ n, roles atomic.Int64 }

type streamReadsKey struct{}

// everybodysRole stands in the statement that reads which role everybody has, and in none
// that asks about one person.
const everybodysRole = "(concept = '" + conceptIdentityUser + "') ORDER BY"

func (*streamReads) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }

func (r *streamReads) AfterQuery(ctx context.Context, q *bun.QueryEvent) {
	if ctx.Value(streamReadsKey{}) != r {
		return
	}
	r.n.Add(1)
	if strings.Contains(q.Query, everybodysRole) {
		r.roles.Add(1)
	}
}

// WHAT THE RANKS READ. Whom somebody outranks is read at the first event of a window that
// asks for it, and once for all of the window, whether an organization owns their kind or
// not. A stream that is sent no such event does not read it.
func TestTheEventsOfAWindowShareWhomTheirReaderOutranks(t *testing.T) {
	mountRankedNote(t)
	c := newClientStreams(t)
	seedApprovalPeople(t, c.a)
	account, theirNote := c.ofTheirs(t, conceptAccount, "client-owner"), c.ofTheirs(t, rankedNote, "client-owner")
	person, board := streamedRow(t, c.a, conceptIdentityUser, "stranger"), c.rows["board-of-client"]
	for _, tc := range []struct {
		what string
		rows []memorynodes.MemoryNode
		asks bool
	}{
		{"an account", []memorynodes.MemoryNode{account}, true},
		{"a note", []memorynodes.MemoryNode{theirNote}, true},
		{"a person, a board, a note and an account", []memorynodes.MemoryNode{person, board, theirNote, account}, true},
		{"a person and a board", []memorynodes.MemoryNode{person, board}, false},
	} {
		t.Run(tc.what, func(t *testing.T) {
			reads := &streamReads{}
			c.b.database().AddQueryHook(reads)
			stream, adm := c.administrator(t, context.WithValue(context.Background(), streamReadsKey{}, reads))
			for range 2 {
				windowBegan(t, stream, longAgo())
				before, began := reads.roles.Load(), reads.n.Load()
				var each []int64
				for i := range 8 {
					row := tc.rows[i%len(tc.rows)]
					AdmitSubscriptionRow(stream, adm, row.Concept, row.ID, row.Payload)
					windowBegan(t, stream, time.Now())
					each = append(each, reads.n.Load()-began)
					began = reads.n.Load()
				}
				t.Logf("%s: statements of eight events of a window: %v", tc.what, each)
				assert.Equal(t, tc.asks, reads.roles.Load() == before+1, "whether the roles are read once")
				assert.Equal(t, !tc.asks, reads.roles.Load() == before, "whether nobody asks for them")
			}
			holdsNothing(t, stream, "adm")
		})
	}
}

// WHAT EVENTS READ. An event asks where its reader is only if the people of an account
// read the account's rows of its kind, and then all events of a window share one answer.
// An event of any other kind reads nothing. Neither does one of the reader's own row, nor
// any event on the stream of somebody whom no account has: a visitor, a connector, the
// server itself, and whoever is not known yet.
func TestTheEventsOfAWindowShareWhatOneOfThemRead(t *testing.T) {
	c := newClientStreams(t)
	seedApprovalPeople(t, c.a)
	seedPrincipal(t, c.a, "outsider", clientOwnerRole)
	placeStaff(t, c.a, "client", "dev", auth.AccountDeveloper)
	operator := auth.FallbackFromClaims(map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}})
	system, _ := auth.AccessFromContext(auth.ContextWithSystemActor(context.Background(), "sweep"))
	board, person := c.rows["board-of-client"], streamedRow(t, c.a, conceptIdentityUser, "stranger")

	type reader struct {
		name   string
		signIn string // whose own session has the stream open, nobody's without one
		role   auth.Role
		as     *auth.AccessContext
		sent   SubscriptionAdmission
		asks   bool
	}
	for _, r := range []reader{
		{name: "a client's Viewer", signIn: "member", role: clientOwnerRole, sent: SubscriptionAdmit, asks: true},
		{name: "a client's Developer", signIn: "developer-a", role: clientOwnerRole, sent: SubscriptionAdmit, asks: true},
		{name: "a client's owner", signIn: "client-owner", role: clientOwnerRole, sent: SubscriptionAdmit, asks: true},
		{name: "somebody in no account", signIn: "outsider", role: clientOwnerRole, sent: SubscriptionDeny, asks: true},
		{name: "whoever owns the row", signIn: "stranger", role: clientOwnerRole, sent: SubscriptionAdmit},
		{name: "an operator with a place in the account", signIn: "dev", role: auth.RoleDeveloper, sent: SubscriptionAdmit, asks: true},
		{name: "an operator without one", signIn: "adm", role: auth.RoleAdmin, sent: SubscriptionDeny, asks: true},
		{name: "a visitor", as: auth.AnonymousActor(), sent: SubscriptionDeny},
		{name: "a connector", as: auth.ConnectorActor("mirror"), sent: SubscriptionDeny},
		{name: "the operator credential", as: operator, sent: SubscriptionAdmit},
		{name: "the server itself", as: system, sent: SubscriptionAdmit},
		{name: "somebody who is not known yet", sent: SubscriptionDeny},
	} {
		t.Run(r.name, func(t *testing.T) {
			reads := &streamReads{}
			c.b.database().AddQueryHook(reads)
			base := context.WithValue(context.Background(), streamReadsKey{}, reads)
			stream, as := c.b.SubscriptionRankContext(base), r.as
			if r.signIn != "" {
				stream, as = ownStream(t, c.b, base, r.signIn, r.role)
			}
			var windows []int64
			for range 2 {
				windowBegan(t, stream, longAgo())
				before := reads.n.Load()
				AdmitSubscriptionRow(stream, as, person.Concept, person.ID, person.Payload)
				require.Equal(t, before, reads.n.Load(), "an event that does not ask where they are")
				require.Equal(t, r.sent, AdmitSubscriptionRow(stream, as, board.Concept, board.ID, board.Payload))
				window := reads.n.Load() - before
				windowBegan(t, stream, time.Now())
				for range 9 {
					AdmitSubscriptionRow(stream, as, board.Concept, board.ID, board.Payload)
				}
				require.Equal(t, before+window, reads.n.Load(), "nine more events of the same window")
				windows = append(windows, window)
			}
			t.Logf("%s: statements of each of two windows with ten events: %v", r.name, windows)
			require.Equal(t, r.asks, windows[0] > 0, "whether the first of them reads")
			require.Equal(t, windows[0], windows[1], "the next window reads again")
			holdsNothing(t, stream, r.name)
		})
	}
}

// The shared account directory (accountAccessFor's reads: every user, group,
// membership, invitation and grant) is never kept for a stream's life. It is read
// again at most a window after a membership changed on the other replica, whether
// the boundary judges the stream or not, and the stream's own memo never holds it.
// The events here go by it: a Developer of an account is not sent what another of
// its Developers has (developerPeerOwners).
func TestAStreamsAccountDirectoryIsReadAgainWithinTheWindow(t *testing.T) {
	mountBoundaryReads(t)
	a, b := streamReplicas(t)
	seedApprovalPeople(t, a)
	placeStaff(t, a, "client", "dev", auth.AccountDeveloper)
	_, err := accessChange(t, a, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"developer-b"}, "role": "developer"})
	require.NoError(t, err)
	seedRowIn(t, a, catalogBoard, "of-developer-a", "ownerUserId", userRef("developer-a"), "client", map[string]any{"title": "a board", "status": "live"})
	board := streamedRow(t, a, catalogBoard, "of-developer-a")

	streams, actors := map[string]context.Context{}, map[string]*auth.AccessContext{}
	client, judged := "a client Developer's stream", "a judged person's stream"
	streams[client], actors[client] = ownStream(t, b, context.Background(), "developer-b", clientOwnerRole)
	streams[judged], actors[judged] = ownStream(t, b, context.Background(), "dev", auth.RoleDeveloper)
	sent := func(name string) bool {
		return AdmitSubscriptionRow(streams[name], actors[name], board.Concept, board.ID, board.Payload) == SubscriptionAdmit
	}
	for name := range streams {
		require.True(t, sent(name), "precondition (%s): developer-a is a Viewer of client", name)
	}

	_, err = accessChange(t, a, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"developer-a"}, "role": "developer"})
	require.NoError(t, err)

	for name := range streams {
		deadline := time.Now().Add(5 * time.Second)
		for sent(name) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the directory still answered the role it read before the change after five seconds", name)
			}
			time.Sleep(100 * time.Millisecond)
		}
		holdsNothing(t, streams[name], name)
	}
}

// boundaryMayJudge answers from the access context alone. False is a promise:
// humanContentOperator then answers false with no read, in every context the
// actor is carried in. True only means the full test must be asked.
func TestBoundaryMayJudgeIsTheJudgedTestWithNoRead(t *testing.T) {
	authtest.RolesDecide(t)
	previous := auth.InstalledCapabilityCatalog()
	auth.SetCapabilityCatalog(nil)
	t.Cleanup(func() { auth.SetCapabilityCatalog(previous) })

	signedIn := func(role auth.Role, extra map[string]any) *auth.AccessContext {
		claims := map[string]any{"sub": conceptIdentityUser + ":u"}
		for k, v := range extra {
			claims[k] = v
		}
		ac, err := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
			return map[string]any{"role": string(role)}, nil
		}), nil).LoadFromClaims(context.Background(), claims)
		require.NoError(t, err)
		return ac
	}
	own := func(role auth.Role) *auth.AccessContext { return signedIn(role, nil) }
	changed := *own(auth.Role("viewer"))
	changed.Role = auth.RoleWriter
	fallback := auth.FallbackFromClaims(map[string]any{"sub": conceptIdentityUser + ":u", "role": "viewer"})

	for _, tc := range []struct {
		name string
		ac   *auth.AccessContext
		may  bool
	}{
		{"an operator's sign-in", own(auth.RoleDeveloper), true},
		{"an owner's sign-in", own(auth.RoleOwner), true},
		{"a client member's sign-in", own(auth.Role("viewer")), false},
		{"a primary member's sign-in", own(auth.Role("user")), false},
		{"a role scoped to one client", own(auth.Role("client-lead-350")), false},
		{"a personal access token of a client member", signedIn(auth.Role("viewer"), map[string]any{"pat_id": "v1:identity:identity:pat"}), false},
		{"a badge", signedIn(auth.Role("viewer"), map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "viewer"}), true},
		{"a role test", signedIn(auth.Role("viewer"), map[string]any{"class": auth.RoleTestClass, "role_test_session": "s"}), true},
		{"a copy of a sign-in's actor whose role was changed", &changed, true},
		{"an actor built from a token's claims", fallback, true},
		{"a literal the server built", &auth.AccessContext{UserId: "u", Role: auth.RoleWriter}, true},
		{"a literal holding no role", &auth.AccessContext{UserId: "u"}, true},
		{"borrowed authority", &auth.AccessContext{UserId: "u", Role: auth.RoleWriter, Unranked: true, RoleStandIn: true}, true},
		{"the operator credential", &auth.AccessContext{UserId: auth.OperatorSubject, Role: auth.RoleOwner}, false},
		{"a server actor holding the owner role", &auth.AccessContext{UserId: "system:edge-publish", Role: auth.RoleOwner}, false},
		{"the local development shim", &auth.AccessContext{UserId: auth.LocalDevSubject, Role: auth.RoleOwner}, false},
		{"the cluster acting", &auth.AccessContext{UserId: "x", Role: auth.RoleOwner, Synthetic: true, Unranked: true}, false},
		{"nobody signed in", auth.AnonymousActor(), false},
		{"a connector", auth.ConnectorActor("sync"), false},
		{"no actor", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.may, boundaryMayJudge(tc.ac))
			if tc.may || tc.ac == nil {
				return
			}
			// Asked where the person's session is not carried (a request
			// memo whose engine has no database), the judged test is still
			// false, and nothing asked for the stored role.
			ctx := auth.ContextWithAccess(boundaryTestRequest(nil), tc.ac)
			require.False(t, contentEngine(ctx).humanContentOperator(ctx))
			require.False(t, storedRoleAsked(ctx, tc.ac.UserId), "the judged test read a stored role it promised not to need")
		})
	}
}
