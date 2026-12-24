package memql

import (
	"bytes"
	"errors"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/core/publicerror"
)

// WHAT AN ADMINISTRATOR ASKS FOR IS DONE WHILE THEY MAY STILL ASK.
//
// A stream runs on the person and the role it opened with, and asks about its credential every
// few minutes. What an administrator changes is somebody else's and stays changed, so the
// credential is asked before each of these messages as well. One that no longer stands does
// nothing and ends the stream. One that nobody can ask about does nothing either, and the
// stream stays for another try.
func TestAnAdministratorsMessageAsksWhetherTheirCredentialStands(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arrange func(*streamRows)
		code    codes.Code
		says    string
		ends    bool
	}{
		{"it stands", func(*streamRows) {}, codes.OK, "", false},
		{"its person is suspended", func(r *streamRows) { delete(r.epochs, streamStandingUser) }, codes.Unauthenticated, "account not active", true},
		{"its session is revoked", func(r *streamRows) { r.revoked[streamStandingSession] = true }, codes.Unauthenticated, "session revoked", true},
		{"its person's role changed", func(r *streamRows) { r.epochs[streamStandingUser] = 1 }, codes.Unauthenticated, "token revoked", true},
		{"the rows cannot be read", func(r *streamRows) { r.unreadable = errors.New("statement timeout") }, codes.Unavailable, "statement timeout", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStreamStandingFixture(t)
			engine, audit := &enrolmentEngine{}, &recordingIdentityAudit{}
			svc, err := adminops.New(&adminops.Service{Engine: engine, Audit: audit})
			require.NoError(t, err)
			sess, stream := f.sessionOn(t, f.token(t, 0))
			sess.service.identityAdminHandler = svc
			var log bytes.Buffer
			sess.logger = slog.New(slog.NewTextHandler(&log, nil))
			sess.access, sess.accessLoaded = &auth.AccessContext{UserId: streamStandingUser, Role: auth.RoleOwner}, true
			f.rows.set(tc.arrange)

			msg := &memqlv1.IdentityAdminMsg{RequestId: "suspend-1", Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{
				SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: "target", Suspended: true, Reason: "left"}}}
			require.NoError(t, sess.handleMessage(&memqlv1.MemqlClientMessage{MessageId: "suspend-1",
				Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: msg}}))
			answer := stream.lastSent().GetIdentityAdminResult()
			require.NotNil(t, answer, "no answer was sent")
			assert.Equal(t, tc.code, codes.Code(answer.GetErrorCode()), answer.GetErrorMessage())
			assert.Equal(t, tc.code == codes.OK, answer.GetOk())
			assert.Equal(t, tc.code != codes.OK, answer.GetErrorMessage() == publicerror.Message, "what the caller reads: %q", answer.GetErrorMessage())
			assert.Contains(t, log.String(), tc.says)
			assert.Equal(t, tc.code == codes.OK, len(engine.queries) > 0, "asked of the store: %v", engine.queries)
			assert.Equal(t, tc.code == codes.OK, len(audit.events) > 0, "recorded: %v", audit.events)
			select {
			case verdict := <-sess.standingLost:
				assert.True(t, tc.ends, "the stream ends: %v", verdict)
				assert.Equal(t, codes.Unauthenticated, status.Code(verdict))
			default:
				assert.False(t, tc.ends, "the stream stays open")
			}
		})
	}

	t.Run("a message that only reads does not ask", func(t *testing.T) {
		f := newStreamStandingFixture(t)
		sess, stream := f.sessionOn(t, f.token(t, 0))
		before := f.rows.reads()
		require.NoError(t, sess.handleMessage(&memqlv1.MemqlClientMessage{MessageId: "who-1",
			Payload: &memqlv1.MemqlClientMessage_MyAccess{MyAccess: &memqlv1.MyAccessMsg{RequestId: "who-1"}}}))
		require.NotNil(t, stream.lastSent().GetMyAccessResult())
		assert.Equal(t, before, f.rows.reads())
	})
}
