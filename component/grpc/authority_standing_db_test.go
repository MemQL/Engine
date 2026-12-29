package memql

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	"github.com/MemQL/Engine/core/id"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// ownersStream is a stream that an owner has open on an instance, with the fixture's rows
// for its credential.
type ownersStream struct {
	*streamSession
	*streamStandingFixture
	on   *placedPeople
	sent *lastWords
	log  *logLines
}

// lastWords is what a stream sends, and whether it sent anything once it had been ended.
type lastWords struct {
	*captureStream
	of   *streamSession
	late bool
}

func (w *lastWords) Send(msg *memqlv1.MemqlServerMessage) error {
	w.late = w.late || len(w.of.standingLost) > 0
	return w.captureStream.Send(msg)
}

func (p *placedPeople) ownersStream(t *testing.T) *ownersStream {
	t.Helper()
	f, log := newStreamStandingFixture(t), &logLines{}
	sess, sent := f.sessionOn(t, f.token(t, 0))
	words := &lastWords{captureStream: sent, of: sess}
	sess.stream, sess.service.engine, sess.logger = words, p.engine, log.logger()
	sess.access, sess.accessLoaded = &auth.AccessContext{UserId: streamStandingUser, Role: auth.RoleOwner}, true
	return &ownersStream{sess, f, p, words, log}
}

// onePerson is the call that makes one more person, and who that is.
func (s *ownersStream) onePerson(t *testing.T) (call, person string) {
	t.Helper()
	person = id.NewShortId()
	s.on.place(t, memqlengine.BareShortId(streamStandingUser), "owner", true)
	role, err := s.on.engine.ChangeRoles(context.Background(), streamStandingUser, memqlengine.RoleChange{Does: memqlengine.RoleSaved,
		Name: person, Permissions: []string{"settings/automations"}})
	require.NoError(t, err)
	return called(t, "mutation createUser", map[string]any{
		"userId": person, "displayName": "One more", "primaryEmail": person + "@example.test", "role": "viewer", "roleIds": []any{role.Role.ID}}), person
}

func (s *ownersStream) hasStored(t *testing.T, person string) bool {
	t.Helper()
	count, err := s.on.db.NewSelect().Model((*concept.MemoryNode)(nil)).Where("id = ?", "v1:identity:user:"+person).Count(context.Background())
	require.NoError(t, err)
	return count > 0
}

// afterwards is what the stream was ended with once the request is done, nil where it goes
// on.
func (s *ownersStream) afterwards(t *testing.T, request string) error {
	t.Helper()
	require.Eventually(t, func() bool { _, busy := s.activeRequests.Load(request); return !busy }, 5*time.Second, time.Millisecond)
	select {
	case verdict := <-s.standingLost:
		return verdict
	default:
		return nil
	}
}

// WHO MAY DO WHAT IS CHANGED WITH A CREDENTIAL THAT STANDS AT THAT MOMENT.
//
// A stream asks about its credential every few minutes. A call that changes who may do what
// asks again, and is refused with what has become of it. The answer goes out, and then the
// stream ends. Where nobody can ask, nothing is done either and the stream goes on. A call
// that changes nothing of the kind does not ask.
func TestAChangeOfWhoMayDoWhatAsksWhetherTheCredentialStands(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	p := newPlacedPeople(t)
	for _, tc := range []struct {
		name    string
		arrange func(*streamRows)
		code    codes.Code
		public  string
		logged  string
	}{
		{"its person is suspended", func(r *streamRows) { delete(r.epochs, streamStandingUser) }, codes.Unauthenticated, "account_not_active", "account not active"},
		{"its session is revoked", func(r *streamRows) { r.revoked[streamStandingSession] = true }, codes.Unauthenticated, "session_revoked", "session revoked"},
		{"its session has no row", func(r *streamRows) { delete(r.revoked, streamStandingSession) }, codes.Unauthenticated, "session_not_found", "session not found"},
		{"its person's role changed", func(r *streamRows) { r.epochs[streamStandingUser] = 1 }, codes.Unauthenticated, "token_revoked", "token revoked"},
		{"the rows cannot be read", func(r *streamRows) { r.unreadable = errors.New("statement timeout") }, codes.Unavailable, "session_check_unavailable", "statement timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := p.ownersStream(t)
			s.rows.set(tc.arrange)
			call, person := s.onePerson(t)
			driveGateQuery(t, s.streamSession, "change", call)

			ref := publicQueryError(t, awaitQueryError(t, s.sent.captureStream, "change"), tc.code, tc.public)
			verdict := s.afterwards(t, "change")
			if tc.code == codes.Unauthenticated {
				loggedOnce(t, s.log, ref, "INFO", tc.logged)
				assert.Equal(t, tc.code, status.Code(verdict), "what the stream ends with: %v", verdict)
			} else {
				loggedOnce(t, s.log, ref, "ERROR", tc.logged)
				assert.NoError(t, verdict, "the stream ends")
			}
			assert.False(t, s.sent.late, "the stream was ended before the answer was out")
			assert.False(t, s.hasStored(t, person), "the person was made")
		})
	}

	t.Run("it stands", func(t *testing.T) {
		s := p.ownersStream(t)
		makes, person := s.onePerson(t)
		for _, call := range []struct {
			does string
			asks int
		}{{makes, 1}, {"query currentUser()", 0}} {
			before := s.rows.reads()
			driveGateQuery(t, s.streamSession, call.does, call.does)
			waitForQueryResult(t, s.sent.captureStream, call.does, 8*time.Second)
			assert.NoError(t, s.afterwards(t, call.does))
			assert.Equal(t, before+call.asks, s.rows.reads(), "how often it asked: %s", call.does)
		}
		assert.True(t, s.hasStored(t, person))
	})
}

// IT IS THE CREDENTIAL THAT THE CALL CAME WITH. After a change of role the client goes on
// with a new token, and what it asks for from then on is asked about that one. A call that
// was under way has the old one and the old role, so it is refused. The stream has gone on
// by then and does not end with it.
func TestTheCredentialThatIsAskedAboutIsTheOneTheCallCameWith(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	s := newPlacedPeople(t).ownersStream(t)
	underWay := s.bindCaller(s.sent.Context(), s.ensureAccess(s.sent.Context()))
	s.rows.set(func(r *streamRows) { r.epochs[streamStandingUser] = 1 })
	require.True(t, rotate(t, s.streamSession, s.sent.captureStream, s.token(t, 1)).GetOk())
	s.access = &auth.AccessContext{UserId: streamStandingUser, Role: auth.RoleOwner}

	call, person := s.onePerson(t)
	_, err := s.service.executeQuery(underWay, call, "", "")
	require.ErrorContains(t, err, "token revoked")
	s.standingAfterAnswer(err)
	assert.NoError(t, s.afterwards(t, "under way"), "the stream ends with a call from before it went on")
	assert.False(t, s.hasStored(t, person), "the person was made")

	driveGateQuery(t, s.streamSession, "after", call)
	waitForQueryResult(t, s.sent.captureStream, "after", 8*time.Second)
	assert.NoError(t, s.afterwards(t, "after"))
	assert.True(t, s.hasStored(t, person))
}

// theApp is one that the engine knows nothing of but its one operation.
type theApp struct{ does func(context.Context) error }

func (*theApp) IntegrationName() string { return "frontdesk" }

func (a *theApp) Capabilities() []memqlengine.IntegrationCapability {
	return []memqlengine.IntegrationCapability{{Name: "admit", Handler: func(ctx context.Context, _ map[string]any, _ int) ([]concept.MemoryNode, error) {
		return nil, a.does(ctx)
	}}}
}

// AN OPERATION OF AN APP asks as well, whether its handler makes a person as the server or
// as the system. The answer holds for all that it does: one that ends its caller's session
// between two people makes both. The next call is refused with what has become of the
// session, makes nobody, and the stream ends once the answer is out.
func TestAnAppsOperationAsksWhetherTheCredentialStands(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	memqldsl.RegisterTree("frontdesk", fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: parser.LanguageVersion, Edition: parser.Edition}.Render())},
		"builtins.memql": {Data: []byte(`
/// Makes two people.
@executor("integration.frontdesk.admit")
builtin admit {
}
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree("frontdesk") })
	p, app := newPlacedPeople(t), &theApp{}
	require.NoError(t, p.engine.RegisterIntegration(app))
	for name, as := range map[string]func(context.Context) context.Context{
		"as the server": auth.ContextWithInternalOrigin,
		"as the system": func(ctx context.Context) context.Context {
			return auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(ctx))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := p.ownersStream(t)
			var people []string
			app.does = func(ctx context.Context) error {
				for range 2 {
					call, person := s.onePerson(t)
					people = append(people, person)
					if err := authtest.FromBefore(func() error { _, err := p.engine.Execute(as(ctx), call); return err }); err != nil {
						return err
					}
					s.rows.set(func(r *streamRows) { r.revoked[streamStandingSession] = true })
				}
				return nil
			}
			before := s.rows.reads()
			driveGateQuery(t, s.streamSession, "stands", "builtin admit()")
			waitForQueryResult(t, s.sent.captureStream, "stands", 8*time.Second)
			assert.NoError(t, s.afterwards(t, "stands"))
			assert.Equal(t, before+1, s.rows.reads(), "how often it asked")
			require.Len(t, people, 2)
			for _, person := range people {
				assert.True(t, s.hasStored(t, person), "one of the two is not made")
			}

			people = nil
			driveGateQuery(t, s.streamSession, "ended", "builtin admit()")
			ref := publicQueryError(t, awaitQueryError(t, s.sent.captureStream, "ended"), codes.Unauthenticated, "session_revoked")
			loggedOnce(t, s.log, ref, "INFO", "session revoked")
			verdict := s.afterwards(t, "ended")
			assert.Equal(t, codes.Unauthenticated, status.Code(verdict), "what the stream ends with: %v", verdict)
			assert.False(t, s.sent.late, "the stream was ended before the answer was out")
			require.Len(t, people, 1, "it goes on after the refusal")
			assert.False(t, s.hasStored(t, people[0]), "the person was made")
		})
	}
}

// A check that could not be made because its caller has left is answered as such, and is no
// failure of the node's.
func TestACheckThatEndedWithItsCallerIsNoFailure(t *testing.T) {
	ctx, left := context.WithCancel(context.Background())
	left()
	err := (&service{}).queryFailure(ctx, &verifier.StandingUnavailableError{Err: ctx.Err()})
	assert.Equal(t, codes.Canceled, status.Code(err), "%v", err)
}
