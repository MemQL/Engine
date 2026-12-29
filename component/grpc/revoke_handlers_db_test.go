package memql

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
	"github.com/MemQL/Engine/core/publicerror"
)

// revoke_handlers_db_test.go -- the stream's three sign-out messages, driven
// end to end: a real engine over a real database, the context a real stream
// carries (what the verifier attaches and nothing more), and the row read
// back afterwards.
//
// POSTGRES-GATED BECAUSE NOTHING SHORT OF THIS SAW THE FAULTS.
//
//   - "Sign out of this device" looked its session up by the hash of the
//     stream's bearer. The row holds the hash of the session's FIRST token, so
//     on a stream opened with any later token it answered success, reported
//     no_session and revoked nothing.
//   - "Sign out everywhere" and "end this session" read the caller's sessions
//     on the bare stream context, which carries claims and no AccessContext.
//     The read is scoped to actor.userId, the engine refuses to bind that for
//     nobody, and both answered an internal error to every caller. The test
//     that guarded the call compared its source text.
//
// Each test below fails on the code as it was.

type revokeFixture struct {
	engine *memqlengine.MemQLEngine
	db     *bun.DB
	store  *identity.Store
	tokens *streamStandingFixture
	svc    *service
}

func newRevokeFixture(t *testing.T) *revokeFixture {
	t.Helper()
	db := openWireTestDB(t)
	_, err := memqlengine.LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	engine, err := memqlengine.New(db)
	require.NoError(t, err)
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	engine.Logger = logger
	require.NoError(t, engine.Init(concept.DefaultRegistry()))
	store := &identity.Store{Engine: engine, Logger: logger, DirectDB: func() *sql.DB { return db.DB }}

	tokens := newStreamStandingFixture(t)
	// The real rows, as a node reads them.
	tokens.v.SetStanding(verifier.SessionStanding{Source: store})
	return &revokeFixture{
		engine: engine, db: db, store: store, tokens: tokens,
		svc: &service{
			logger: logger, engine: engine, verifier: tokens.v,
			identityResolver: auth.NewIdentityResolver(&engineQueryRunner{engine: engine}, logger),
		},
	}
}

func (f *revokeFixture) person(t *testing.T) string {
	t.Helper()
	user := "v1:identity:user:" + id.NewShortId()
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:user' AND id=?`, user)
	})
	write := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	require.NoError(t, authtest.FromBefore(func() error {
		return f.store.CreateUserOnFirstLogin(write, user, "Signer", "signer-"+id.NewShortId()+"@example.test", "writer", false, identity.UserProfileSeed{})
	}))
	return user
}

// signIn mints a session the way identity does: a bare id, a row holding the
// first token's hash, and that first token.
func (f *revokeFixture) signIn(t *testing.T, user string) (sid, firstToken string) {
	t.Helper()
	sid = id.NewShortId()
	return sid, f.signInAs(t, user, sid)
}

// signInAs is signIn for a session whose id the test chose.
func (f *revokeFixture) signInAs(t *testing.T, user, sid string) (firstToken string) {
	t.Helper()
	f.forget(t, sid)
	firstToken = f.mint(t, user, sid)
	f.sessionRow(t, sid, user, firstToken, "bff_exchange", time.Now().Add(time.Hour))
	return firstToken
}

// connect writes the session of an assistant that the person connects.
func (f *revokeFixture) connect(t *testing.T, user string) (sid string) {
	t.Helper()
	sid = id.NewShortId()
	f.forget(t, sid)
	_, err := f.store.CreateAssistantSession(identity.ContextWithSystemActor(context.Background()), 0, identity.NewAuthSession{
		SessionId: sid, Subject: user, UserId: user, TokenHash: identity.HashSessionToken("access-" + sid),
		RefreshTokenHash: identity.HashSessionToken("refresh-" + sid), ClientId: "https://assistant.example/client.json", Assistant: "helper",
		Account: "an-account", Resource: "https://api.example.test/mcp", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	require.NoError(t, err)
	return sid
}

// forget removes a session's row when the test is over.
func (f *revokeFixture) forget(t *testing.T, sid string) {
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id IN (?, ?)`,
			sid, "v1:identity:authSession:"+sid)
	})
}

// holding keeps session sid from being ended until letGo, by the lock that the write of
// an ending waits for (ContextWithRowVersionFence). The session need not be there yet.
// reached returns once somebody waits for it. So what a test does between the two, it
// does while that ending is under way.
func (f *revokeFixture) holding(t *testing.T, sid string) (reached, letGo func()) {
	t.Helper()
	ctx, row := context.Background(), "v1:identity:authSession:"+sid
	conn, err := f.db.Conn(ctx)
	require.NoError(t, err)
	_, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock(1296387415, hashtext(?))`, row)
	require.NoError(t, err)
	letGo = sync.OnceFunc(func() {
		_, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(1296387415, hashtext(?))`, row)
		assert.NoError(t, err)
		assert.NoError(t, conn.Close())
	})
	t.Cleanup(letGo)
	return func() { t.Helper(); f.waiting(t, sid, 1) }, letGo
}

// waiting returns once as many as want wait to end a session that is held.
func (f *revokeFixture) waiting(t *testing.T, sid string, want int) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting int
		err := f.db.QueryRowContext(context.Background(), `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND classid::bigint = 1296387415 AND objid::bigint = (hashtext(?)::bigint & 4294967295)`, "v1:identity:authSession:"+sid).Scan(&waiting)
		return err == nil && waiting >= want
	}, 10*time.Second, 5*time.Millisecond, "fewer than %d came to end session %s", want, sid)
}

// The three messages that end a session, each as a person sends it and as a stream takes
// it. other is the session that "End" stands beside; the two others name none.
func endThisDevice(sess *streamSession, _ string) error {
	return sess.handleMessage(&memqlv1.MemqlClientMessage{MessageId: "out", Payload: &memqlv1.MemqlClientMessage_RevokeCurrentSession{
		RevokeCurrentSession: &memqlv1.RevokeCurrentSessionMsg{}}})
}

func endOneSession(sess *streamSession, other string) error {
	return sess.handleMessage(&memqlv1.MemqlClientMessage{MessageId: "one", Payload: &memqlv1.MemqlClientMessage_RevokeSession{
		RevokeSession: &memqlv1.RevokeSessionMsg{SessionId: other}}})
}

func endEverywhere(sess *streamSession, _ string) error {
	return sess.handleMessage(&memqlv1.MemqlClientMessage{MessageId: "all", Payload: &memqlv1.MemqlClientMessage_RevokeAllSessions{
		RevokeAllSessions: &memqlv1.RevokeAllSessionsMsg{}}})
}

// succeeded reports whether an answer to any of the three says success.
func succeeded(sent *memqlv1.MemqlServerMessage) bool {
	return sent.GetRevokeCurrentSessionResult().GetSuccess() || sent.GetRevokeSessionResult().GetSuccess() ||
		sent.GetRevokeAllSessionsResult().GetSuccess()
}

// askEverywhere asks the stream to sign its person out everywhere, and says when it
// has answered.
func askEverywhere(sess *streamSession) (answered chan error) {
	answered = make(chan error, 1)
	go func() { answered <- endEverywhere(sess, "") }()
	return answered
}

// sessionEvent is what the audit trail says of one session, as it is stored.
type sessionEvent struct{ Category, Action, Outcome, Person, TargetType, Session, Reason, Address string }

// trail is every event about a session, however it spells it.
func (f *revokeFixture) trail(t *testing.T, sid string) []sessionEvent {
	t.Helper()
	events := []sessionEvent{}
	require.NoError(t, f.db.NewRaw(`SELECT payload->>'category' AS category, payload->>'action' AS action, payload->>'outcome' AS outcome,
		payload->>'actorUserId' AS person, payload->>'targetType' AS target_type, payload->>'targetId' AS session,
		payload->'detail'->>'reason' AS reason, payload->>'sourceIP' AS address
		FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'targetId' LIKE ?`, "%"+sid).Scan(context.Background(), &events))
	return events
}

// sessionRow writes the row a sign-in writes, through the identity service,
// which alone may.
func (f *revokeFixture) sessionRow(t *testing.T, sid, person, token, source string, expires time.Time) {
	t.Helper()
	require.NoError(t, f.store.CreateAuthSession(identity.ContextWithSystemActor(context.Background()), sid, person,
		identity.HashSessionToken(token), source, person, "", "test", expires.UTC().Format(time.RFC3339)))
}

// mint is a token as a sign-in or a refresh gives it out: with the role that its person has
// at that moment, and with the count of their changes of role.
func (f *revokeFixture) mint(t *testing.T, user, sid string) string {
	t.Helper()
	in := identity.IssueInput{UserId: user, SessionId: sid, Role: "writer"}
	person, err := f.store.LookupUserById(memqlengine.ContextWithFreshRead(context.Background()), user)
	require.NoError(t, err)
	if person != nil {
		in.Role, in.RevocationEpoch = person.Role, person.RevocationEpoch
	}
	token, _, err := f.tokens.iss.IssueAccessToken(in, time.Now().UTC())
	require.NoError(t, err)
	return token
}

// change writes fields of a person's row, by the mutation that an administrator's change
// goes through. With another role it leaves every token they have older than their row.
func (f *revokeFixture) change(t *testing.T, user string, fields map[string]any) {
	t.Helper()
	_, err := f.engine.Execute(auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background())),
		called(t, "mutation updateUser", map[string]any{"userId": user, "payload": fields}))
	require.NoError(t, err)
}

// refreshed is the token a refresh mints for the session: same session, a
// different token, and the id spelled as the row reads back.
func (f *revokeFixture) refreshed(t *testing.T, user, sid string) string {
	t.Helper()
	row, err := f.store.LookupAuthSessionById(context.Background(), sid)
	require.NoError(t, err)
	require.NotNil(t, row)
	return f.mint(t, user, row.ID)
}

// streamOn is a stream session admitted on token, on exactly the context the
// verifier interceptor leaves a real stream with.
func (f *revokeFixture) streamOn(t *testing.T, token string) (*streamSession, *captureStream) {
	t.Helper()
	sess, cs := newSessionForRotate(f.svc)
	cs.ctx = f.tokens.admitted(t, context.Background(), token)
	sess.standingLost = make(chan error, 1)
	return sess, cs
}

func (f *revokeFixture) revoked(t *testing.T, sid string) bool {
	t.Helper()
	found, revoked, _, err := f.store.SessionRevocation(context.Background(), sid)
	require.NoError(t, err)
	require.True(t, found, "session %s has no row", sid)
	return revoked
}

func endedAs(t *testing.T, sess *streamSession) error {
	t.Helper()
	select {
	case err := <-sess.standingLost:
		return err
	default:
		return nil
	}
}

func TestSignOutOfThisDeviceRevokesTheSessionTheStreamIsOn(t *testing.T) {
	f := newRevokeFixture(t)
	user := f.person(t)
	// Another session of the same person, which no case below may touch.
	bystander, _ := f.signIn(t, user)

	for _, tc := range []struct {
		name      string
		refreshed bool
	}{
		// The case that was broken: every token but a session's first.
		{name: "a stream opened with a refreshed token", refreshed: true},
		// The one case that worked before, kept working.
		{name: "a stream opened with the session's first token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sid, token := f.signIn(t, user)
			if tc.refreshed {
				token = f.refreshed(t, user, sid)
			}
			sess, cs := f.streamOn(t, token)
			require.NoError(t, sess.handleRevokeCurrentSession(&memqlv1.MemqlClientMessage{MessageId: "out"}, &memqlv1.RevokeCurrentSessionMsg{}))
			result := cs.lastSent().GetRevokeCurrentSessionResult()
			require.NotNil(t, result, "got %v", cs.lastSent())
			assert.True(t, result.GetSuccess())
			assert.Empty(t, result.GetErrorCode(), "the session was reported as not found; nothing was revoked")
			assert.True(t, sameSessionId(result.GetSessionId(), sid), "revoked %q, want %q", result.GetSessionId(), sid)
			assert.True(t, f.revoked(t, sid), "the row is not revoked: sign-out answered success and did nothing")

			err := endedAs(t, sess)
			require.Error(t, err, "the stream was left open on the session it had just revoked")
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
		})
	}
	assert.False(t, f.revoked(t, bystander), "a sign-out on one session touched another session of the same person")
}

func TestSignOutEverywhereRevokesEverySessionOfTheCallerAndNobodyElses(t *testing.T) {
	f := newRevokeFixture(t)
	user, colleague := f.person(t), f.person(t)
	laptop, _ := f.signIn(t, user)
	phone, _ := f.signIn(t, user)
	theirs, _ := f.signIn(t, colleague)

	sess, cs := f.streamOn(t, f.refreshed(t, user, laptop))
	require.NoError(t, sess.handleRevokeAllSessions(&memqlv1.MemqlClientMessage{MessageId: "all"}, &memqlv1.RevokeAllSessionsMsg{}))
	result := cs.lastSent().GetRevokeAllSessionsResult()
	require.NotNil(t, result, "sign out everywhere answered %v", cs.lastSent().GetQueryError())
	assert.True(t, result.GetSuccess(), "%s %s", result.GetErrorCode(), result.GetErrorMessage())
	assert.EqualValues(t, 2, result.GetRevokedCount())
	assert.True(t, f.revoked(t, laptop))
	assert.True(t, f.revoked(t, phone))
	assert.False(t, f.revoked(t, theirs), "sign out everywhere revoked a colleague's session")

	err := endedAs(t, sess)
	require.Error(t, err, "the stream's own session is one of them; it ends")
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

// EACH SESSION IS COUNTED AND RECORDED ONCE, by the sign-out that ended it. A person may
// press the button on two devices at the same moment.
func TestTwoSignOutsEverywhereCountEachSessionOnce(t *testing.T) {
	f := newRevokeFixture(t)
	user := f.person(t)
	const sessions = 8
	var ids []string
	var streams []*streamSession
	var answers []*captureStream
	for i := range sessions {
		sid, _ := f.signIn(t, user)
		ids = append(ids, sid)
		if i < 2 {
			sess, cs := f.streamOn(t, f.refreshed(t, user, sid))
			streams, answers = append(streams, sess), append(answers, cs)
		}
	}
	start, errs := make(chan struct{}), make([]error, len(streams))
	var both sync.WaitGroup
	for i, sess := range streams {
		both.Go(func() {
			<-start
			errs[i] = sess.handleRevokeAllSessions(&memqlv1.MemqlClientMessage{MessageId: "all"}, &memqlv1.RevokeAllSessionsMsg{})
		})
	}
	close(start)
	both.Wait()

	counted := int32(0)
	for i, cs := range answers {
		require.NoError(t, errs[i])
		result := cs.lastSent().GetRevokeAllSessionsResult()
		require.NotNil(t, result, "sign out everywhere answered %v", cs.lastSent().GetQueryError())
		assert.True(t, result.GetSuccess(), "%s %s", result.GetErrorCode(), result.GetErrorMessage())
		counted += result.GetRevokedCount()
	}
	assert.EqualValues(t, sessions, counted)
	for _, sid := range ids {
		assert.Len(t, f.trail(t, sid), 1, "a session of the person's, on the trail")
	}
}

// THE TAB MAY BE CLOSED right after the button was pressed. What the person asked for
// is done all the same, each of the three: a session that they believe to be over and
// that is not is the one they wanted to be rid of.
func TestAnEndingGoesOnThoughTheTabIsClosed(t *testing.T) {
	f := newRevokeFixture(t)
	for _, tc := range []struct {
		name        string
		ask         func(sess *streamSession, other string) error
		here, other bool // which of the two is over then
		midway      bool // the tab is closed while the first is being ended
	}{
		{name: "this device", ask: endThisDevice, here: true},
		{name: "one session", ask: endOneSession, other: true},
		{name: "everywhere", ask: endEverywhere, here: true, other: true},
		{name: "everywhere, when one has ended", ask: endEverywhere, here: true, other: true, midway: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := f.person(t)
			here, token := f.signIn(t, user)
			other, _ := f.signIn(t, user) // the newer one, which ends first
			sess, cs := f.streamOn(t, token)
			var closeTab context.CancelFunc
			cs.ctx, closeTab = context.WithCancel(cs.ctx)
			defer closeTab()

			answered := make(chan error, 1)
			if tc.midway {
				reached, letGo := f.holding(t, other)
				go func() { answered <- tc.ask(sess, other) }()
				reached()
				closeTab()
				letGo()
			} else {
				closeTab()
				answered <- tc.ask(sess, other)
			}
			require.NoError(t, <-answered)

			assert.Equal(t, tc.here, f.revoked(t, here), "this device")
			assert.Equal(t, tc.other, f.revoked(t, other), "the other session")
			assert.True(t, succeeded(cs.lastSent()), "the answer: %v", cs.lastSent())
			assert.Equal(t, tc.here, len(f.trail(t, here)) == 1, "this device, on the trail")
			assert.Equal(t, tc.other, len(f.trail(t, other)) == 1, "the other session, on the trail")
		})
	}
}

// tabOpenOrClosed is the context of a stream whose tab is open, or closed before anything
// is asked on it.
func tabOpenOrClosed(ctx context.Context, closed bool) context.Context {
	if closed {
		ctx, closeTab := context.WithCancel(ctx)
		closeTab()
		return ctx
	}
	return ctx
}

// A CHANGE OF ROLE KEEPS NOBODY SIGNED IN. The token of the stream is older than the change,
// and whoever signs out with it is signed out all the same: an ending goes by no role. It
// goes by whose session it is, so an administrator ends no one else's this way, neither
// before the change nor after it (revokeUserSession is for that). The stream ends when it is
// done, so that the client goes on with a token of the new role where the session still stands.
func TestAChangeOfRoleKeepsNobodySignedIn(t *testing.T) {
	authtest.BothWays(t, aChangeOfRoleKeepsNobodySignedIn)
}

func aChangeOfRoleKeepsNobodySignedIn(t *testing.T) {
	f := newRevokeFixture(t)
	for _, tc := range []struct {
		name        string
		ask         func(sess *streamSession, other string) error
		here, other bool // which of the two is over then
		colleagues  bool // it names a colleague's session, and nothing is over then
		unchanged   bool // they still have the role
	}{
		{name: "this device", ask: endThisDevice, here: true},
		{name: "one session", ask: endOneSession, other: true},
		{name: "everywhere", ask: endEverywhere, here: true, other: true},
		{name: "a colleague's session", ask: endOneSession, colleagues: true},
		{name: "a colleague's session, as an administrator", ask: endOneSession, colleagues: true, unchanged: true},
	} {
		for _, closed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, tab closed %v", tc.name, closed), func(t *testing.T) {
				user, colleague := f.person(t), f.person(t)
				administrator, acts, nobody := map[string]any{"role": "admin"}, auth.RoleAdmin, map[string]any{"role": "writer"}
				if auth.PlacesDecide() {
					administrator, acts, nobody = map[string]any{"place": "manager"}, auth.RoleManager, map[string]any{"place": "member"}
				}
				f.change(t, user, administrator)
				here, token := f.signIn(t, user)
				other, _ := f.signIn(t, user)
				theirs, _ := f.signIn(t, colleague)
				sess, cs := f.streamOn(t, token)
				require.Equal(t, acts, sess.ensureAccess(cs.ctx).Role, "the role that the stream acts with from now on")
				if !tc.unchanged {
					f.change(t, user, nobody)
				}
				cs.ctx = tabOpenOrClosed(cs.ctx, closed)

				named := other
				if tc.colleagues {
					named = theirs
				}
				require.NoError(t, tc.ask(sess, named))

				assert.Equal(t, tc.here, f.revoked(t, here), "this device")
				assert.Equal(t, tc.other, f.revoked(t, other), "the other session")
				assert.False(t, f.revoked(t, theirs), "the colleague's session")
				assert.Equal(t, tc.here, len(f.trail(t, here)) == 1, "this device, on the trail")
				assert.Equal(t, tc.other, len(f.trail(t, other)) == 1, "the other session, on the trail")
				assert.Empty(t, f.trail(t, theirs), "the colleague's session, on the trail")
				if tc.colleagues {
					assert.Equal(t, "not_found", cs.lastSent().GetRevokeSessionResult().GetErrorCode(), "the answer: %v", cs.lastSent())
				} else {
					assert.True(t, succeeded(cs.lastSent()), "the answer: %v", cs.lastSent())
				}
				if tc.unchanged {
					assert.NoError(t, endedAs(t, sess), "the stream ends")
				} else {
					assert.EqualError(t, endedAs(t, sess), verifier.StandingStatus(verifier.ErrTokenSuperseded).Error(), "what the stream ends with")
				}
			})
		}
	}
}

// WHOEVER IS OUT SIGNS NOBODY OUT, also where their role has changed besides. Their session
// has ended, or they are suspended, and that is what they are told: not that a new token
// would do. What they have signed in to since goes on.
func TestWhoeverIsOutSignsNobodyOut(t *testing.T) {
	f := newRevokeFixture(t)
	type step func(t *testing.T, user, here string)
	var (
		anotherRole step = func(t *testing.T, user, _ string) { f.change(t, user, map[string]any{"role": "reader"}) }
		suspended   step = func(t *testing.T, user, _ string) {
			f.change(t, user, map[string]any{"active": false, "suspendedAt": time.Now().UTC().Format(time.RFC3339Nano)})
		}
		ended step = func(t *testing.T, _, here string) {
			over, err := f.store.RevokeAuthSession(identity.ContextWithSystemActor(context.Background()), here, "user_action")
			require.NoError(t, err)
			require.True(t, over)
		}
		signedOutEverywhere step = func(t *testing.T, user, here string) {
			_, token := f.signIn(t, user)
			sess, cs := f.streamOn(t, token)
			require.NoError(t, endEverywhere(sess, ""))
			require.True(t, succeeded(cs.lastSent()), "the answer: %v", cs.lastSent())
			require.True(t, f.revoked(t, here))
		}
	)
	for _, tc := range []struct {
		name  string
		steps []step
		told  error
	}{
		{"their session has ended", []step{ended}, verifier.ErrSessionRevoked},
		{"it has ended, and then their role changed", []step{ended, anotherRole}, verifier.ErrSessionRevoked},
		{"their role changed, and then it ended", []step{anotherRole, ended}, verifier.ErrSessionRevoked},
		{"they signed out everywhere", []step{signedOutEverywhere}, verifier.ErrSessionRevoked},
		{"their role changed, and then they signed out everywhere", []step{anotherRole, signedOutEverywhere}, verifier.ErrSessionRevoked},
		{"they are suspended", []step{suspended}, verifier.ErrPersonInactive},
		{"their role changed, and then they were suspended", []step{anotherRole, suspended}, verifier.ErrPersonInactive},
	} {
		for name, ask := range map[string]func(*streamSession, string) error{
			"this device": endThisDevice, "one session": endOneSession, "everywhere": endEverywhere,
		} {
			for _, closed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s, tab closed %v", tc.name, name, closed), func(t *testing.T) {
					user := f.person(t)
					here, token := f.signIn(t, user)
					sess, cs := f.streamOn(t, token)
					require.NotNil(t, sess.ensureAccess(cs.ctx))
					for _, happens := range tc.steps {
						happens(t, user, here)
					}
					since, _ := f.signIn(t, user)
					wasOver, onTheTrail := f.revoked(t, here), len(f.trail(t, here))
					cs.ctx = tabOpenOrClosed(cs.ctx, closed)

					require.NoError(t, ask(sess, since))

					assert.False(t, f.revoked(t, since), "the session they have signed in to since is over")
					assert.Empty(t, f.trail(t, since), "that session, on the trail")
					assert.Equal(t, wasOver, f.revoked(t, here), "this device")
					assert.Len(t, f.trail(t, here), onTheTrail, "this device, on the trail")
					refusal := cs.lastSent().GetQueryError()
					require.NotNil(t, refusal, "the answer: %v", cs.lastSent())
					assert.Equal(t, verifier.StandingCode(tc.told), refusal.GetError().GetMetadata()["code"])
					assert.EqualError(t, endedAs(t, sess), verifier.StandingStatus(tc.told).Error(), "what the stream ends with")
				})
			}
		}
	}
}

// A SESSION THAT MOVED ENDS AS WELL. Its person chose another account in another tab. The
// stream that they sign out on finds that out by the message itself, and closes for it. An
// ending goes by no account, so it is carried out first.
func TestWhoeverSignsOutIsSignedOutThoughTheirSessionMoved(t *testing.T) {
	f := newRevokeFixture(t)
	for _, tc := range []struct {
		name        string
		ask         func(sess *streamSession, other string) error
		here, other bool // which of the two is over then
	}{
		{name: "this device", ask: endThisDevice, here: true},
		{name: "one session", ask: endOneSession, other: true},
		{name: "everywhere", ask: endEverywhere, here: true, other: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := f.person(t)
			here, token := f.signIn(t, user)
			other, _ := f.signIn(t, user)
			accounts := &fakeSessionAccounts{answers: map[string]auth.SessionAccount{here: {Account: "a", SetBy: auth.SessionAccountChosen}}}
			f.svc.sessionAccountSource = accounts
			sess, cs := f.streamOn(t, token)
			sess.callerContext()
			accounts.answers[here] = auth.SessionAccount{Account: "b", SetBy: auth.SessionAccountChosen}
			backdate(sess)

			require.NoError(t, tc.ask(sess, other))

			assert.True(t, succeeded(cs.lastSent()), "the answer: %v", cs.lastSent())
			assert.Equal(t, tc.here, f.revoked(t, here), "this device")
			assert.Equal(t, tc.other, f.revoked(t, other), "the other session")
			assert.Equal(t, tc.here, len(f.trail(t, here)) == 1, "this device, on the trail")
			assert.Equal(t, tc.other, len(f.trail(t, other)) == 1, "the other session, on the trail")
			assert.True(t, isAccountSwitched(endedAs(t, sess)), "what the stream ends with")
		})
	}
}

// SO DOES ONE WHOSE STREAM IS CLOSING ALREADY. It has heard of the other account and waits
// for a request in flight. Of what comes meanwhile the ending is carried out, and nothing else.
func TestASignOutCountsOnAStreamThatIsClosing(t *testing.T) {
	f := newRevokeFixture(t)
	f.svc.sessionAccountSource = &fakeSessionAccounts{}
	here, token := f.signIn(t, f.person(t))
	ctx, closeTab := context.WithCancel(f.tokens.admitted(t, context.Background(), token))
	defer closeTab()
	tab := &bindingStream{captureStream: &captureStream{ctx: ctx}, first: executeQueryEnvelope("first"), extra: make(chan *memqlv1.MemqlClientMessage, 2)}
	done := make(chan error, 1)
	go func() { done <- f.svc.Stream(tab) }()
	require.Eventually(t, func() bool { return f.svc.sessionStreams.size() == 1 }, 10*time.Second, 5*time.Millisecond, "the stream bound no account")
	f.svc.sessionStreams.streams(here)[0].activeRequests.Store("in flight", context.CancelFunc(func() {}))

	f.svc.closeSessionStreams(here)
	tab.extra <- executeQueryEnvelope("late")
	tab.extra <- &memqlv1.MemqlClientMessage{MessageId: "out", Payload: &memqlv1.MemqlClientMessage_RevokeCurrentSession{RevokeCurrentSession: &memqlv1.RevokeCurrentSessionMsg{}}}

	err, ended := awaitStreamEnd(t, done, 20*time.Second)
	require.True(t, ended, "the stream did not close")
	assert.True(t, isAccountSwitched(err), "what the stream ends with: %v", err)
	assert.Equal(t, AccountSwitchedReason, tab.closeReason())
	assert.True(t, tab.lastSent().GetRevokeCurrentSessionResult().GetSuccess(), "the answer: %v", tab.lastSent())
	assert.True(t, f.revoked(t, here), "the session stands, though its person signed out")
	for _, sent := range tab.sent {
		assert.NotEqual(t, "late", sent.GetCorrelateTo(), "it was carried out in the account that the session has left")
	}
}

// AN ENDED SESSION IS ON THE AUDIT TRAIL, as it is after POST /auth/logout: who ended it,
// which one, why and from where. Once: whoever asks again ends nothing.
func TestAnEndedSessionIsOnTheTrail(t *testing.T) {
	f := newRevokeFixture(t)
	for _, tc := range []struct {
		name, reason string
		ask          func(sess *streamSession, other string) error
		signIn       func(t *testing.T, user string) (sid, firstToken string) // of the session it is asked on
		here, other  bool                                                     // which of the two it ends
	}{
		{name: "this device", reason: "user_action", ask: endThisDevice, signIn: f.signIn, here: true},
		{name: "one session", reason: "user_action", ask: endOneSession, signIn: f.signIn, other: true},
		{name: "everywhere", reason: "all_sessions", ask: endEverywhere, signIn: f.signIn, here: true, other: true},
		// The token of that one spells the person without their kind. The trail does not.
		{name: "everywhere, asked on the session the person signed up with", reason: "all_sessions", ask: endEverywhere, signIn: f.signUp, here: true, other: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := f.person(t)
			here, token := tc.signIn(t, user)
			other := f.connect(t, user)
			sess, cs := f.streamOn(t, token)
			cs.ctx = metadata.NewIncomingContext(cs.ctx, metadata.Pairs("x-forwarded-for", "203.0.113.7"))
			for _, asked := range []string{"once", "again"} {
				require.NoError(t, tc.ask(sess, other), "asked %s", asked)
				for sid, ended := range map[string]bool{here: tc.here, other: tc.other} {
					want := []sessionEvent{}
					if ended {
						want = append(want, sessionEvent{Category: "auth", Action: "session_revoked", Outcome: "success", Person: user,
							TargetType: "session", Session: "v1:identity:authSession:" + sid, Reason: tc.reason, Address: "203.0.113.7"})
					}
					assert.Equal(t, want, f.trail(t, sid), "asked %s, the session it was asked on: %v", asked, sid == here)
				}
			}
		})
	}
}

// WHOEVER ENDED IT RECORDS IT. Somebody else may do so at the very moment that the person
// asks: here the node, which was shown a refresh token for the second time. The person gets
// what they asked for, and the trail does not say that it was them.
func TestASessionThatSomebodyElseEndedIsTheirsToRecord(t *testing.T) {
	f := newRevokeFixture(t)
	for name, ask := range map[string]func(sess *streamSession, other string) error{"this device": endThisDevice, "one session": endOneSession, "everywhere": endEverywhere} {
		t.Run(name, func(t *testing.T) {
			user := f.person(t)
			target, token := f.signIn(t, user)
			sess, cs := f.streamOn(t, token)

			_, letGo := f.holding(t, target)
			theirs, answered := make(chan bool, 1), make(chan error, 1)
			go func() {
				ended, err := f.store.RevokeAuthSession(identity.ContextWithSystemActor(context.Background()), target, "reuse_detected")
				theirs <- ended && err == nil
			}()
			f.waiting(t, target, 1)
			go func() { answered <- ask(sess, target) }()
			f.waiting(t, target, 2)
			letGo()
			require.True(t, <-theirs, "the node did not come first, so this asks nothing")
			require.NoError(t, <-answered)

			row, err := f.store.LookupAuthSessionById(context.Background(), target)
			require.NoError(t, err)
			assert.Equal(t, "reuse_detected", row.RevokedReason)
			assert.True(t, succeeded(cs.lastSent()), "the answer: %v", cs.lastSent())
			assert.Empty(t, f.trail(t, target))
		})
	}
}

// A SESSION MADE WHILE IT WORKS IS ONE OF THEM. No page that was read before has it. The
// person may be signing in at another device, or a page may, whose own session still
// stood when it asked for one.
func TestSignOutEverywhereEndsASessionMadeWhileItWorks(t *testing.T) {
	f := newRevokeFixture(t)
	for name, sessionOf := range map[string]func(*testing.T, string) string{
		"a sign-in":                    func(t *testing.T, user string) string { sid, _ := f.signIn(t, user); return sid },
		"a connection of an assistant": f.connect,
	} {
		t.Run(name, func(t *testing.T) {
			user, colleague := f.person(t), f.person(t)
			here, _ := f.signIn(t, user)
			phone, _ := f.signIn(t, user)
			sess, cs := f.streamOn(t, f.refreshed(t, user, here))

			reached, letGo := f.holding(t, phone)
			answered := askEverywhere(sess)
			reached()
			made, theirs := sessionOf(t, user), sessionOf(t, colleague)
			letGo()
			require.NoError(t, <-answered)

			result := cs.lastSent().GetRevokeAllSessionsResult()
			require.NotNil(t, result, "sign out everywhere answered %v", cs.lastSent().GetQueryError())
			assert.True(t, f.revoked(t, here))
			assert.True(t, f.revoked(t, phone))
			assert.True(t, f.revoked(t, made), "it still stands, and the answer was success=%v", result.GetSuccess())
			assert.True(t, result.GetSuccess(), "%s %s", result.GetErrorCode(), result.GetErrorMessage())
			assert.EqualValues(t, 3, result.GetRevokedCount())
			assert.False(t, f.revoked(t, theirs), "a colleague's session was ended")
		})
	}
}

// IT DOES NOT GO ON FOR EVER, AND IT SAYS WHAT IT LEAVES. Here another session is there
// each time the last one is being ended.
func TestSignOutEverywhereIsNoSuccessWhileSessionsKeepComing(t *testing.T) {
	f := newRevokeFixture(t)
	user := f.person(t)
	last, _ := f.signIn(t, user)
	sess, cs := f.streamOn(t, f.refreshed(t, user, last))

	reached, letGo := f.holding(t, last)
	answered := askEverywhere(sess)
	for range signOutRounds {
		reached()
		next := id.NewShortId()
		nextReached, letNextGo := f.holding(t, next)
		f.signInAs(t, user, next)
		letGo()
		last, reached, letGo = next, nextReached, letNextGo
	}
	require.NoError(t, <-answered)

	result := cs.lastSent().GetRevokeAllSessionsResult()
	require.NotNil(t, result, "sign out everywhere answered %v", cs.lastSent().GetQueryError())
	assert.False(t, f.revoked(t, last), "it was ended after all, so this asks nothing")
	assert.False(t, result.GetSuccess(), "a session still stands")
	assert.Equal(t, "persist_failed", result.GetErrorCode())
	assert.NotEmpty(t, result.GetErrorId(), "the person has no reference to quote")
	assert.EqualValues(t, signOutRounds, result.GetRevokedCount())
	assert.Error(t, endedAs(t, sess), "the stream's own session is over; it ends")
}

// NOBODY KNOWS WHAT STANDS WHEN THE SESSIONS CANNOT BE READ AGAIN, so that is no
// success either. The person hears how many ended. Here the read fails because the
// stream has lost its caller meanwhile.
func TestSignOutEverywhereIsNoSuccessWhenItCannotLookAgain(t *testing.T) {
	f := newRevokeFixture(t)
	user := f.person(t)
	oldest, _ := f.signIn(t, user) // the last one of a round
	here, _ := f.signIn(t, user)
	sess, cs := f.streamOn(t, f.refreshed(t, user, here))

	reached, letGo := f.holding(t, oldest)
	answered := askEverywhere(sess)
	reached()
	sess.accessMu.Lock()
	sess.access = &auth.AccessContext{}
	sess.accessMu.Unlock()
	letGo()
	require.NoError(t, <-answered)

	result := cs.lastSent().GetRevokeAllSessionsResult()
	require.NotNil(t, result, "sign out everywhere answered %v", cs.lastSent().GetQueryError())
	assert.False(t, result.GetSuccess(), "nobody looked whether one still stands")
	assert.Equal(t, "persist_failed", result.GetErrorCode())
	assert.NotEmpty(t, result.GetErrorId())
	assert.EqualValues(t, 2, result.GetRevokedCount())
	assert.True(t, f.revoked(t, oldest))
	assert.True(t, f.revoked(t, here))
	assert.Error(t, endedAs(t, sess), "the stream's own session is over; it ends")
}

// SUCCESS MEANS THAT NONE IS LEFT. When one session cannot be ended the others end
// all the same, and the answer says how many did and that it is not all of them.
// The one here is a row this release cannot write, as a later one may leave it.
func TestSignOutEverywhereIsNoSuccessWhileOneSessionStands(t *testing.T) {
	f := newRevokeFixture(t)
	user := f.person(t)
	laptop, _ := f.signIn(t, user)
	phone, _ := f.signIn(t, user)
	stuck, _ := f.signIn(t, user)
	_, err := f.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || '{"source": "a_later_kind"}'
		WHERE concept = 'v1:identity:authSession' AND id IN (?, ?)`, stuck, "v1:identity:authSession:"+stuck)
	require.NoError(t, err)

	sess, cs := f.streamOn(t, f.refreshed(t, user, laptop))
	require.NoError(t, sess.handleRevokeAllSessions(&memqlv1.MemqlClientMessage{MessageId: "all"}, &memqlv1.RevokeAllSessionsMsg{}))
	result := cs.lastSent().GetRevokeAllSessionsResult()
	require.NotNil(t, result, "sign out everywhere answered %v", cs.lastSent().GetQueryError())
	assert.False(t, result.GetSuccess(), "a session still stands")
	assert.Equal(t, "persist_failed", result.GetErrorCode())
	assert.Equal(t, publicerror.Message, result.GetErrorMessage())
	assert.NotEmpty(t, result.GetErrorId())
	assert.EqualValues(t, 2, result.GetRevokedCount())
	assert.True(t, f.revoked(t, laptop))
	assert.True(t, f.revoked(t, phone))
	assert.False(t, f.revoked(t, stuck))
	assert.Len(t, f.trail(t, phone), 1)
	assert.Empty(t, f.trail(t, stuck), "the trail says that it ended")
	assert.Error(t, endedAs(t, sess), "the stream's own session is one of those that ended")
}

func TestEndingOneSessionEndsThatOneAndOnlyTheCallersOwn(t *testing.T) {
	f := newRevokeFixture(t)
	user, colleague := f.person(t), f.person(t)
	here, first := f.signIn(t, user)
	elsewhere, _ := f.signIn(t, user)
	theirs, _ := f.signIn(t, colleague)

	// On the session's FIRST token: its sid is bare, the row's id is not.
	sess, cs := f.streamOn(t, first)
	end := func(target string) *memqlv1.RevokeSessionResult {
		require.NoError(t, sess.handleRevokeSession(&memqlv1.MemqlClientMessage{MessageId: "one"}, &memqlv1.RevokeSessionMsg{SessionId: target}))
		result := cs.lastSent().GetRevokeSessionResult()
		require.NotNil(t, result, "end session answered %v", cs.lastSent().GetQueryError())
		return result
	}

	// Somebody else's session is not theirs to end, by any spelling of its id.
	for _, target := range []string{theirs, "v1:identity:authSession:" + theirs} {
		refused := end(target)
		assert.False(t, refused.GetSuccess())
		assert.Equal(t, "not_found", refused.GetErrorCode())
	}
	assert.False(t, f.revoked(t, theirs))
	assert.Empty(t, f.trail(t, theirs), "the trail says that it ended")

	other := end(elsewhere)
	assert.True(t, other.GetSuccess(), "%s %s", other.GetErrorCode(), other.GetErrorMessage())
	assert.False(t, other.GetWasCurrent())
	assert.True(t, f.revoked(t, elsewhere))
	assert.NoError(t, endedAs(t, sess), "ending another device's session must not end this stream")

	current := end(here)
	assert.True(t, current.GetSuccess())
	assert.True(t, current.GetWasCurrent(), "the session the stream is on was not recognised as this device")
	assert.True(t, f.revoked(t, here))
	err := endedAs(t, sess)
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

// THE WRITE ASKS ONCE MORE WHOSE SESSION IT IS. The handlers pick a session out
// of the caller's own. The row is then read where it is written, and ends for
// the person it signs in and for nobody else.
func TestARevocationIsWrittenForTheSessionsOwnPersonOnly(t *testing.T) {
	f := newRevokeFixture(t)
	user, colleague := f.person(t), f.person(t)
	sid, _ := f.signIn(t, colleague)
	ctx := contextWithSystemActor(context.Background())
	end := func(person string) error {
		_, err := RevokeAuthSessionRow(ctx, f.engine, person, &authSessionSummary{ID: sid}, "user_action")
		return err
	}
	for name, person := range map[string]string{"another person": user, "nobody": "", "the actor it is written as": systemActorSubject} {
		assert.ErrorIs(t, end(person), identity.ErrSessionOfAnother, name)
	}
	// A stream names its own caller to it, and not whom the session says.
	onStream := func(caller *auth.AccessContext) error {
		s := &streamSession{service: &service{engine: f.engine, logger: testLogger()}, stream: newRecordingClientStream(context.Background()),
			logger: testLogger(), access: caller, accessLoaded: true}
		_, err := s.endSession(context.Background(), &authSessionSummary{ID: sid, UserId: colleague}, "user_action")
		return err
	}
	assert.ErrorIs(t, onStream(&auth.AccessContext{UserId: user, Role: auth.RoleOwner}), identity.ErrSessionOfAnother)
	assert.Error(t, onStream(nil), "a stream nobody was resolved for")
	assert.False(t, f.revoked(t, sid))
	require.NoError(t, onStream(&auth.AccessContext{UserId: colleague, Role: auth.RoleReader}))
	assert.True(t, f.revoked(t, sid))
}

// ---------------------------------------------------------------------------
// Every session of the caller, whichever page and spelling it is on
// ---------------------------------------------------------------------------
//
// Two faults, both measured on earlier code, and both of the kind a sign-out
// must not have: the reply said success while a session that can still enter
// the account stood.
//
//   - THE FAN-OUT READ ONE PAGE. The read pages at 50 rows, newest first, dead
//     rows included, and the handlers took the first page as the whole set. A
//     live session older than the 50 newest rows survived "sign out
//     everywhere", and "end this session" answered not_found for it.
//   - THE READ COMPARED ONE SPELLING. The sign-in that creates a person stores
//     the bare id identity just minted as the row's subject; every later
//     sign-in stores the canonical id. A one-spelling comparison could not
//     reach the session a person signed up with from any other session, and a
//     stream on that first session could not reach the others.

// sessionsPastAPage is more dead rows than the read's page of 50 holds, so a
// session written before them sits on a later page.
const sessionsPastAPage = 55

// endedSessions writes n sessions of user that are already over (expired at
// birth), the rows a person's history fills up with.
func (f *revokeFixture) endedSessions(t *testing.T, user string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		sid := id.NewShortId()
		t.Cleanup(func() {
			_, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id IN (?, ?)`,
				sid, "v1:identity:authSession:"+sid)
		})
		f.sessionRow(t, sid, user, "ended-"+sid, "bff_exchange", time.Now().Add(-time.Minute))
	}
}

// signUp mints the session the sign-in that CREATED the person writes: the
// magic-link verifier and OIDC registration mint the person's id bare and hand
// it to the session seam, so the first token's sub and the row's subject are
// the bare id.
func (f *revokeFixture) signUp(t *testing.T, user string) (sid, firstToken string) {
	t.Helper()
	bare := memqlengine.BareShortId(user)
	sid = id.NewShortId()
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id IN (?, ?)`,
			sid, "v1:identity:authSession:"+sid)
	})
	firstToken = f.mint(t, bare, sid)
	f.sessionRow(t, sid, bare, firstToken, "oidc_cookie", time.Now().Add(time.Hour))
	return sid, firstToken
}

func signOutEverywhere(t *testing.T, sess *streamSession, cs *captureStream) *memqlv1.RevokeAllSessionsResult {
	t.Helper()
	require.NoError(t, sess.handleRevokeAllSessions(&memqlv1.MemqlClientMessage{MessageId: "all"}, &memqlv1.RevokeAllSessionsMsg{}))
	result := cs.lastSent().GetRevokeAllSessionsResult()
	require.NotNil(t, result, "sign out everywhere answered %v", cs.lastSent().GetQueryError())
	require.True(t, result.GetSuccess(), "%s %s", result.GetErrorCode(), result.GetErrorMessage())
	return result
}

func TestSignOutEverywhereReachesASessionPastTheFirstPage(t *testing.T) {
	f := newRevokeFixture(t)
	user := f.person(t)
	oldest, _ := f.signIn(t, user)
	f.endedSessions(t, user, sessionsPastAPage)
	current, _ := f.signIn(t, user)

	sess, cs := f.streamOn(t, f.refreshed(t, user, current))
	result := signOutEverywhere(t, sess, cs)
	assert.True(t, f.revoked(t, oldest), "a live session behind a full page of ended ones survived sign out everywhere")
	assert.True(t, f.revoked(t, current))
	assert.EqualValues(t, 2, result.GetRevokedCount())
}

func TestEndingOneSessionReachesASessionPastTheFirstPage(t *testing.T) {
	f := newRevokeFixture(t)
	user := f.person(t)
	oldest, _ := f.signIn(t, user)
	f.endedSessions(t, user, sessionsPastAPage)
	here, first := f.signIn(t, user)

	sess, cs := f.streamOn(t, first)
	require.NoError(t, sess.handleRevokeSession(&memqlv1.MemqlClientMessage{MessageId: "one"}, &memqlv1.RevokeSessionMsg{SessionId: oldest}))
	result := cs.lastSent().GetRevokeSessionResult()
	require.NotNil(t, result, "end session answered %v", cs.lastSent().GetQueryError())
	assert.True(t, result.GetSuccess(), "the caller's own live session answered %q", result.GetErrorCode())
	assert.True(t, f.revoked(t, oldest))
	assert.False(t, f.revoked(t, here), "ending another session ended the one the stream is on")
}

func TestSignOutEverywhereEndsTheSessionThePersonSignedUpWith(t *testing.T) {
	for _, tc := range []struct {
		name string
		// fromSignUp opens the stream on the sign-up session's first token,
		// whose sub is the bare id, instead of on a later sign-in.
		fromSignUp bool
	}{
		{name: "from a later sign-in"},
		{name: "from the sign-up session's first token", fromSignUp: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRevokeFixture(t)
			user, colleague := f.person(t), f.person(t)
			signUp, signUpToken := f.signUp(t, user)
			laptop, _ := f.signIn(t, user)
			theirs, _ := f.signUp(t, colleague)

			token := f.refreshed(t, user, laptop)
			if tc.fromSignUp {
				token = signUpToken
			}
			sess, cs := f.streamOn(t, token)
			result := signOutEverywhere(t, sess, cs)
			assert.True(t, f.revoked(t, signUp), "the session the person signed up with survived sign out everywhere")
			assert.True(t, f.revoked(t, laptop), "a later sign-in survived sign out everywhere")
			assert.EqualValues(t, 2, result.GetRevokedCount())
			assert.False(t, f.revoked(t, theirs), "sign out everywhere revoked a colleague's sign-up session")
		})
	}
}

func TestEndingOneSessionReachesTheSessionThePersonSignedUpWith(t *testing.T) {
	for _, tc := range []struct {
		name string
		// fromSignUp opens the stream on the sign-up session's first token,
		// whose sub is the bare id, and ends the later sign-in from it;
		// otherwise a later sign-in ends the sign-up session.
		fromSignUp bool
	}{
		{name: "from a later sign-in"},
		{name: "from the sign-up session's first token", fromSignUp: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRevokeFixture(t)
			user, colleague := f.person(t), f.person(t)
			signUp, signUpToken := f.signUp(t, user)
			laptop, _ := f.signIn(t, user)
			theirs, _ := f.signUp(t, colleague)

			token, target, stays := f.refreshed(t, user, laptop), signUp, laptop
			if tc.fromSignUp {
				token, target, stays = signUpToken, laptop, signUp
			}
			sess, cs := f.streamOn(t, token)
			end := func(target string) *memqlv1.RevokeSessionResult {
				require.NoError(t, sess.handleRevokeSession(&memqlv1.MemqlClientMessage{MessageId: "one"}, &memqlv1.RevokeSessionMsg{SessionId: target}))
				result := cs.lastSent().GetRevokeSessionResult()
				require.NotNil(t, result, "end session answered %v", cs.lastSent().GetQueryError())
				return result
			}

			refused := end(theirs)
			assert.Equal(t, "not_found", refused.GetErrorCode(), "a colleague's sign-up session was not refused")
			assert.False(t, f.revoked(t, theirs))

			result := end(target)
			assert.True(t, result.GetSuccess(), "the caller's own live session answered %q", result.GetErrorCode())
			assert.False(t, result.GetWasCurrent())
			assert.True(t, f.revoked(t, target))
			assert.False(t, f.revoked(t, stays), "ending another session ended the one the stream is on")
		})
	}
}

// ---------------------------------------------------------------------------
// A session is said to be over when it is
// ---------------------------------------------------------------------------

// subjectOnly stores a live session whose row names its person by `subject`
// alone, which the schema allows and an older engine wrote. userId is what the
// row holds in place of the person: nothing, or an empty string.
func (f *revokeFixture) subjectOnly(t *testing.T, subject, userId string) (sid, firstToken string) {
	t.Helper()
	sid = id.NewShortId()
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id=?`, "v1:identity:authSession:"+sid)
	})
	firstToken = f.mint(t, subject, sid)
	_, err := f.engine.Execute(auth.ContextWithInternalOrigin(identity.ContextWithSystemActor(context.Background())), fmt.Sprintf(
		`insert("v1:identity:authSession", id=%q, payload={%s"subject":%q,"tokenHash":%q,"source":"bff_exchange","expiresAt":%q})`,
		sid, userId, subject, identity.HashSessionToken(firstToken), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)))
	require.NoError(t, err)
	return sid, firstToken
}

func TestSignOutReachesASessionThatNamesItsPersonBySubjectAlone(t *testing.T) {
	f := newRevokeFixture(t)
	for _, tc := range []struct {
		name, userId string
		bare         bool
	}{
		{name: "no userId, the canonical subject"},
		{name: "no userId, the bare subject", bare: true},
		{name: "an empty userId, the canonical subject", userId: `"userId":"",`},
		{name: "an empty userId, the bare subject", userId: `"userId":"",`, bare: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, colleague := f.person(t), f.person(t)
			spelled := func(person string) string {
				if tc.bare {
					return memqlengine.BareShortId(person)
				}
				return person
			}
			laptop, _ := f.signIn(t, user)
			phone, phoneToken := f.subjectOnly(t, spelled(user), tc.userId)
			tablet, _ := f.subjectOnly(t, spelled(user), tc.userId)
			desk, _ := f.subjectOnly(t, spelled(user), tc.userId)
			theirs, _ := f.subjectOnly(t, spelled(colleague), tc.userId)

			// One of them by its id, and never a colleague's.
			sess, cs := f.streamOn(t, f.refreshed(t, user, laptop))
			end := func(target string) *memqlv1.RevokeSessionResult {
				require.NoError(t, sess.handleRevokeSession(&memqlv1.MemqlClientMessage{MessageId: "one"}, &memqlv1.RevokeSessionMsg{SessionId: target}))
				result := cs.lastSent().GetRevokeSessionResult()
				require.NotNil(t, result, "end session answered %v", cs.lastSent().GetQueryError())
				return result
			}
			assert.Equal(t, "not_found", end(theirs).GetErrorCode())
			result := end(tablet)
			assert.True(t, result.GetSuccess(), "the caller's own live session answered %q", result.GetErrorCode())
			assert.True(t, f.revoked(t, tablet))

			// The one a stream runs on.
			onPhone, phoneSent := f.streamOn(t, phoneToken)
			require.NoError(t, onPhone.handleRevokeCurrentSession(&memqlv1.MemqlClientMessage{MessageId: "out"}, &memqlv1.RevokeCurrentSessionMsg{}))
			out := phoneSent.lastSent().GetRevokeCurrentSessionResult()
			require.NotNil(t, out, "sign out answered %v", phoneSent.lastSent().GetQueryError())
			assert.True(t, out.GetSuccess())
			assert.Empty(t, out.GetErrorCode())
			assert.True(t, f.revoked(t, phone))

			// And whatever is left, everywhere.
			everywhere := signOutEverywhere(t, sess, cs)
			assert.EqualValues(t, 2, everywhere.GetRevokedCount())
			assert.True(t, f.revoked(t, desk), "a live session of the caller's survived sign out everywhere")
			assert.True(t, f.revoked(t, laptop))
			assert.False(t, f.revoked(t, theirs), "a colleague's session was ended")
		})
	}
}

// ONE SESSION THAT DOES NOT END MAKES THE ANSWER A FAILURE. The others end all
// the same, and the count says how many. Here the row is one the schema of today
// does not accept, so no new version of it can be written.
func TestSignOutEverywhereFailsWhenASessionDoesNotEnd(t *testing.T) {
	f := newRevokeFixture(t)
	user := f.person(t)
	here, _ := f.signIn(t, user)
	stuck, _ := f.signIn(t, user)
	phone, _ := f.signIn(t, user)
	changed, err := f.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{source}', '"retired"') WHERE concept='v1:identity:authSession' AND id=?`, "v1:identity:authSession:"+stuck)
	require.NoError(t, err)
	rows, err := changed.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, rows)

	sess, cs := f.streamOn(t, f.refreshed(t, user, here))
	require.NoError(t, sess.handleRevokeAllSessions(&memqlv1.MemqlClientMessage{MessageId: "all"}, &memqlv1.RevokeAllSessionsMsg{}))
	result := cs.lastSent().GetRevokeAllSessionsResult()
	require.NotNil(t, result, "sign out everywhere answered %v", cs.lastSent().GetQueryError())
	require.False(t, f.revoked(t, stuck), "the session ended after all, so this asks nothing")
	assert.False(t, result.GetSuccess(), "the reply said every session is over, and one is not")
	assert.Equal(t, "persist_failed", result.GetErrorCode())
	assert.NotEmpty(t, result.GetErrorId(), "the person has no reference to quote")
	assert.EqualValues(t, 2, result.GetRevokedCount())
	assert.True(t, f.revoked(t, here))
	assert.True(t, f.revoked(t, phone), "one session that did not end kept another alive")
	assert.Error(t, endedAs(t, sess), "the stream's own session is over; it ends")
}
