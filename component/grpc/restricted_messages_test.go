package memql

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/core/publicerror"
)

// everyMessage is each message that a client can send, by its name in the protocol, with a
// request id where it has one.
func everyMessage() map[string]*memqlv1.MemqlClientMessage {
	fields := (&memqlv1.MemqlClientMessage{}).ProtoReflect().Descriptor().Oneofs().ByName("payload").Fields()
	messages := make(map[string]*memqlv1.MemqlClientMessage, fields.Len())
	for i := range fields.Len() {
		messages[string(fields.Get(i).Name())], _ = envelopeForPayload(fields.Get(i))
	}
	return messages
}

// restrictedMessages are those that badgeGate keeps from a live badge. The gate says which,
// so that one it restricts later is among them.
func restrictedMessages(t *testing.T) map[string]*memqlv1.MemqlClientMessage {
	t.Helper()
	badge, messages := onAGrant(&streamSession{}, identity.ClassBadge), everyMessage()
	maps.DeleteFunc(messages, func(_ string, message *memqlv1.MemqlClientMessage) bool {
		return badge.badgeGate(message) != badgeGateRestricted
	})
	require.Contains(t, messages, "create_badge", "the gate restricts none of what this is about")
	return messages
}

// onAGrant puts a stream on a badge, or on a role test, that has not expired.
func onAGrant(sess *streamSession, class string) *streamSession {
	sess.badgeStamped, sess.credentialClass, sess.badgeExpiresAt = true, class, time.Now().Add(time.Hour)
	return sess
}

// askedNeverByTheClock is a running server with the identity service a node has, whose
// streams are asked about by what comes on them alone.
func askedNeverByTheClock(t *testing.T) *doorServer {
	t.Helper()
	svc, err := adminops.New(&adminops.Service{Engine: &enrolmentEngine{}, Audit: &recordingIdentityAudit{}})
	require.NoError(t, err)
	return newDoorServer(t, func(srv *Server) {
		srv.SetStandingRecheckInterval(time.Hour)
		srv.SetIdentityAdminHandler(svc)
	})
}

// asBefore puts the rows back to a session that stands.
func asBefore(r *streamRows) {
	fresh := newStreamRows()
	r.revoked, r.epochs, r.role, r.unreadable = fresh.revoked, fresh.epochs, fresh.role, nil
}

// refusedForStanding is the reference of a message's one answer, which has to say that
// nothing was done and why. An administrator's message has an answer of its own, with the
// same word for the reason.
func refusedForStanding(t *testing.T, answer *memqlv1.MemqlServerMessage, name string, code codes.Code, reason string) string {
	t.Helper()
	if name == "identity_admin" {
		out := answer.GetIdentityAdminResult()
		require.NotNil(t, out, "what came is %T", answer.GetPayload())
		assert.Equal(t, code, codes.Code(out.GetErrorCode()))
		assert.Equal(t, badgeGateSentinelRequestId, out.GetRequestId())
		assert.Equal(t, publicerror.Message, out.GetErrorMessage())
		assert.Equal(t, reason, out.GetErrorReason())
		assert.False(t, out.GetOk())
		return out.GetErrorId()
	}
	refusal := answer.GetQueryError()
	require.NotNil(t, refusal, "what came is %T", answer.GetPayload())
	assert.Equal(t, badgeGateSentinelRequestId, refusal.GetRequestId(), "whoever waits for the answer goes by this")
	return publicQueryError(t, refusal.GetError(), code, reason)
}

// anEnding is each message that ends a session of its caller's own.
var anEnding = map[string]bool{"revoke_current_session": true, "revoke_all_sessions": true, "revoke_session": true}

// WHAT A RESTRICTED MESSAGE CHANGES IS CHANGED WITH A CREDENTIAL THAT STANDS AT THAT MOMENT.
//
// It is still changed when the stream is over: a badge registered, a session ended, a node
// taken out of service. A stream asks about its credential every few minutes, and whoever was
// suspended a moment ago does not get to use the rest of them. So each of these asks first.
// Where the credential no longer stands nothing is done, the answer says why, and the stream
// ends. Where nobody can say, nothing is done either and the stream stays for another try.
//
// An ending goes by no role. Where only the role has changed it comes to its handler, and the
// stream ends after the answer (TestAChangeOfRoleKeepsNobodySignedIn).
func TestEveryRestrictedMessageAsksWhetherItsCredentialStands(t *testing.T) {
	d := askedNeverByTheClock(t)
	network := d.network(t)
	for _, tc := range []struct {
		name    string
		arrange func(*streamRows)
		code    codes.Code
		reason  string
		logged  string
	}{
		{"its person is suspended", func(r *streamRows) { delete(r.epochs, streamStandingUser) }, codes.Unauthenticated, "account_not_active", "account not active"},
		{"its session is revoked", func(r *streamRows) { r.revoked[streamStandingSession] = true }, codes.Unauthenticated, "session_revoked", "session revoked"},
		{"its session has no row", func(r *streamRows) { delete(r.revoked, streamStandingSession) }, codes.Unauthenticated, "session_not_found", "session not found"},
		{"its person's role changed", func(r *streamRows) { r.epochs[streamStandingUser] = 1 }, codes.Unauthenticated, "token_revoked", "token revoked"},
		{"the rows cannot be read", func(r *streamRows) { r.unreadable = errors.New("statement timeout") }, codes.Unavailable, "session_check_unavailable", "statement timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, message := range restrictedMessages(t) {
				t.Run(name, func(t *testing.T) {
					d.rows.set(asBefore)
					stream, err := openAs(t, network, "Bearer "+d.token(t, 0))
					require.NoError(t, err)
					require.NoError(t, hello(stream))

					d.rows.set(tc.arrange)
					require.NoError(t, stream.Send(message))
					answer, err := stream.Recv()
					require.NoError(t, err, "it was not answered")
					var ref string
					if anEnding[name] && tc.reason == "token_revoked" {
						assert.Equal(t, name+"_result", nameOfAnswer(answer), "it did not come to its handler")
					} else if ref = refusedForStanding(t, answer, name, tc.code, tc.reason); tc.code == codes.Unauthenticated {
						loggedOnce(t, d.log, ref, "INFO", "nothing was done", tc.logged)
					}
					if tc.code == codes.Unauthenticated {
						answer, err = stream.Recv()
						require.Nil(t, answer, "it was answered twice")
						publicStreamStatus(t, err, tc.code, tc.reason)
						return
					}
					loggedOnce(t, d.log, ref, "ERROR", "nothing was done", tc.logged)
					d.rows.set(asBefore)
					require.NoError(t, stream.Send(message))
					assert.Equal(t, name+"_result", answeredWith(t, stream), "what it is answered with once the rows are back")
				})
			}
		})
	}

	// Whoever may still act is answered by the message's own handler, after one look at the
	// rows. What only reads, and what runs a statement, is not asked about here: the engine
	// asks where a statement changes who may do what.
	t.Run("it stands", func(t *testing.T) {
		d.rows.set(asBefore)
		restricted := restrictedMessages(t)
		for name, message := range everyMessage() {
			stream, err := openAs(t, network, "Bearer "+d.token(t, 0))
			require.NoError(t, err)
			require.NoError(t, hello(stream))
			before, asks := d.rows.reads(), 0
			require.NoError(t, stream.Send(message))
			if restricted[name] != nil {
				asks = 1
				assert.Equal(t, name+"_result", answeredWith(t, stream))
			}
			require.NoError(t, hello(stream), "the stream ended with %s", name)
			assert.Equal(t, before+asks, d.rows.reads(), "how often %s asked", name)
		}
	})
}

// answeredWith is the name, in the protocol, of what comes next.
func answeredWith(t *testing.T, stream memqlv1.MemqlService_StreamClient) string {
	t.Helper()
	answer, err := stream.Recv()
	require.NoError(t, err)
	return nameOfAnswer(answer)
}

func nameOfAnswer(answer *memqlv1.MemqlServerMessage) string {
	reflected := answer.ProtoReflect()
	return string(reflected.WhichOneof(reflected.Descriptor().Oneofs().ByName("payload")).Name())
}

// AN APP'S RUN SENDS NONE OF THEM. Its stream reads and runs statements for its person, and
// one that asks for more ends without an answer.
func TestAnAppsRunSendsNoRestrictedMessage(t *testing.T) {
	d := askedNeverByTheClock(t)
	network, restricted := d.network(t), restrictedMessages(t)
	for name, message := range everyMessage() {
		t.Run(name, func(t *testing.T) {
			stream, err := openAs(t, network, "Bearer "+d.appRunToken(t))
			require.NoError(t, err)
			require.NoError(t, hello(stream))
			require.NoError(t, stream.Send(message))
			if restricted[name] != nil {
				answer, err := stream.Recv()
				require.Nil(t, answer, "it was answered")
				publicStreamStatus(t, err, codes.PermissionDenied, "")
				return
			}
			if err := hello(stream); isServiceAccountPayload(message.GetPayload()) {
				require.NoError(t, err, "the stream ended")
			} else {
				assert.Equal(t, codes.PermissionDenied, status.Code(err))
			}
		})
	}
}

// WHOEVER IS OUT HEARS THAT, AND NOTHING ELSE. The session of somebody who was suspended or
// given another role may act in another account by then. That would tell the client to open
// the same stream again.
//
// Whoever stands is refused for the account that their session has left, but for an ending,
// which goes by no account and comes to its handler.
func TestARestrictedMessageSaysFirstThatItsCredentialIsOver(t *testing.T) {
	f := newStreamStandingFixture(t)
	for name, message := range restrictedMessages(t) {
		for _, stands := range []bool{true, false} {
			f.rows.set(asBefore)
			sess, sent := f.sessionOn(t, f.token(t, 0))
			sess.service.logger = (&logLines{}).logger()
			sess.sessionAcct.switched = true
			if !stands {
				f.rows.set(func(r *streamRows) { delete(r.epochs, streamStandingUser) })
			}
			err := sess.handleMessage(message)
			if stands && anEnding[name] {
				require.NoError(t, err, name)
				require.NotNil(t, sent.lastSent(), "%s was not answered", name)
				assert.Equal(t, name+"_result", nameOfAnswer(sent.lastSent()), "it did not come to its handler")
				continue
			}
			if stands {
				assert.True(t, isAccountSwitched(err), "%s, over an account that changed: %v", name, err)
				assert.Nil(t, sent.lastSent(), "%s was answered in an account that the session has left", name)
				continue
			}
			require.NoError(t, err, name)
			require.NotNil(t, sent.lastSent(), "%s was not answered", name)
			refusedForStanding(t, sent.lastSent(), name, codes.Unauthenticated, "account_not_active")
			assert.Equal(t, codes.Unauthenticated, status.Code(<-sess.standingLost), name)
		}
	}
}

// rowsForWhoeverIsThere are the rows as a database gives them: not to a caller who has left.
type rowsForWhoeverIsThere struct{ *streamRows }

func (r rowsForWhoeverIsThere) SessionRevocation(ctx context.Context, sessionId string) (bool, bool, string, error) {
	if err := ctx.Err(); err != nil {
		return false, false, "", err
	}
	return r.streamRows.SessionRevocation(ctx, sessionId)
}

// ONLY AN ENDING GOES ON WITHOUT ITS CALLER. A tab that is closed right after a message was
// sent ends the stream. Whoever wanted to be signed out is
// (TestAnEndingGoesOnThoughTheTabIsClosed), so the question before it has to be answered as
// well. Nothing else that is restricted is begun then: no badge, no token, no node taken out
// of service.
func TestOnlyAnEndingGoesOnWithoutItsCaller(t *testing.T) {
	f := newStreamStandingFixture(t)
	f.v.SetStanding(verifier.SessionStanding{Source: rowsForWhoeverIsThere{f.rows}})
	endings := maps.Clone(anEnding)
	for name, message := range restrictedMessages(t) {
		sess, sent := f.sessionOn(t, f.token(t, 0))
		sess.service.logger = (&logLines{}).logger()
		var leaves context.CancelFunc
		sent.ctx, leaves = context.WithCancel(sent.ctx)
		leaves()
		require.NoError(t, sess.handleMessage(message), name)
		require.NotNil(t, sent.lastSent(), "%s was not answered", name)
		if endings[name] {
			assert.Equal(t, name+"_result", nameOfAnswer(sent.lastSent()), "it did not come to its handler")
			delete(endings, name)
			continue
		}
		refusedForStanding(t, sent.lastSent(), name, codes.Unavailable, "session_check_unavailable")
	}
	assert.Empty(t, endings, "no message of this name is restricted")
}

// AN ENVELOPE THAT SAYS NOTHING, OR SOMETHING THIS NODE DOES NOT KNOW, IS RESTRICTED. A
// client that is newer than its node sends one like that. A badge and a role test are told
// that they may not, and nothing else is made of it.
func TestAMessageThatNobodyKnowsIsRestricted(t *testing.T) {
	unknown := &memqlv1.MemqlClientMessage{MessageId: "newer"}
	for class, reason := range map[string]string{identity.ClassBadge: "badge_grant_restricted", auth.RoleTestClass: "role_test_restricted"} {
		sess, sent := newSessionForRotate(&service{})
		require.NoError(t, onAGrant(sess, class).handleMessage(unknown))
		require.NotNil(t, sent.lastSent(), "%s was not told", class)
		assert.Equal(t, "newer", sent.lastSent().GetCorrelateTo())
		publicQueryError(t, sent.lastSent().GetQueryError().GetError(), codes.PermissionDenied, reason)
	}
	sess, sent := newSessionForRotate(&service{})
	require.NoError(t, sess.handleMessage(unknown), "a person's stream goes on")
	assert.Nil(t, sent.lastSent())
}

// THE OPERATOR'S KEY AND WHOEVER HAS NO SESSION ARE ASKED NOTHING. There is no row that says
// whether they still stand.
func TestARestrictedMessageWithoutASessionIsAnsweredByItsHandler(t *testing.T) {
	f := newStreamStandingFixture(t)
	f.rows.set(func(r *streamRows) { r.unreadable = errors.New("nobody is to ask") })
	for name, message := range restrictedMessages(t) {
		sess, sent := newSessionForRotate(&service{verifier: f.v})
		sent.ctx = auth.ContextWithClaims(context.Background(), map[string]any{"sub": auth.OperatorSubject, "role": "owner"})
		sess.standingLost = make(chan error, 1)
		require.NoError(t, sess.handleMessage(message), name)
		require.NotNil(t, sent.lastSent(), "%s was not answered", name)
		assert.Equal(t, name+"_result", nameOfAnswer(sent.lastSent()))
		assert.Empty(t, sess.standingLost, name)
	}
	assert.Zero(t, f.rows.reads())
}
