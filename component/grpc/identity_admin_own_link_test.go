package memql

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/publicerror"
)

// touchedEngine is enrolmentEngine for an owner who has a passkey and opened their
// sessions with it, each at the time that began says.
type touchedEngine struct {
	enrolmentEngine
	began map[string]time.Time
}

func (e *touchedEngine) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	row := func(id string, fields map[string]any) (*memqlengine.ExecuteResult, error) {
		payload, err := structpb.NewStruct(fields)
		if err != nil {
			return nil, err
		}
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{Id: id, Payload: payload}}}}, nil
	}
	switch {
	case strings.Contains(q, " userByIdSystem("):
		return row(streamStandingUser, map[string]any{"role": "owner", "active": true, "primaryEmail": "owner@example.test"})
	case strings.Contains(q, " signInIdentitiesForUser("):
		return row("v1:identity:identity:phone", map[string]any{"userId": streamStandingUser, "identityType": "passkey", "active": true})
	case strings.Contains(q, " authSessionByIdSystem("):
		for session, began := range e.began {
			if strings.Contains(q, session) {
				return row("v1:identity:authSession:"+session, map[string]any{"userId": streamStandingUser, "identityId": "v1:identity:identity:phone",
					"firstAuthenticatedAt": began.UTC().Format(time.RFC3339Nano)})
			}
		}
		return &memqlengine.ExecuteResult{}, nil
	}
	return e.enrolmentEngine.Execute(ctx, q)
}

// A LINK THAT ADDS A PASSKEY TO ONE'S OWN ACCOUNT GOES BY THE SESSION THE STREAM IS ON.
//
// The stream knows the session from the credential it verified, and a message has no field
// for one. A personal access token has no session, so it gets no such link. A stream that
// moves onto the token of another session goes by that one from then on, which is what a
// console does after its owner signed in again.
func TestALinkForOneselfGoesByTheSessionOfTheStream(t *testing.T) {
	const old, fresh = "session-of-this-morning", "session-of-just-now"
	f := newStreamStandingFixture(t)
	f.rows.set(func(r *streamRows) { r.revoked[old], r.revoked[fresh] = false, false })
	token := func(session string) string {
		t.Helper()
		out, _, err := f.iss.IssueAccessToken(identity.IssueInput{UserId: streamStandingUser, SessionId: session, Role: "owner"}, time.Now().UTC())
		require.NoError(t, err)
		return out
	}
	engine, audit, log := &touchedEngine{began: map[string]time.Time{old: time.Now().Add(-4 * time.Hour), fresh: time.Now()}}, &recordingIdentityAudit{}, &logLines{}
	admin, err := adminops.New(&adminops.Service{Engine: engine, Audit: audit,
		IdentityBaseURL: func(context.Context) string { return "https://identity.example.test" }})
	require.NoError(t, err)

	asks := func(sess *streamSession, stream *captureStream) *memqlv1.IdentityAdminResult {
		t.Helper()
		sess.service.identityAdminHandler, sess.logger = admin, log.logger()
		sess.access, sess.accessLoaded = &auth.AccessContext{UserId: streamStandingUser, Role: auth.RoleOwner}, true
		require.NoError(t, sess.handleMessage(&memqlv1.MemqlClientMessage{MessageId: "link-1", Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{
			IdentityAdmin: &memqlv1.IdentityAdminMsg{RequestId: "link-1", Request: &memqlv1.IdentityAdminMsg_IssueEnrolmentLink{
				IssueEnrolmentLink: &memqlv1.IssueEnrolmentLinkRequest{UserId: strings.TrimPrefix(streamStandingUser, "v1:identity:user:")}}}}}))
		answer := stream.lastSent().GetIdentityAdminResult()
		require.NotNil(t, answer, "no answer was sent")
		return answer
	}
	refused := func(answer *memqlv1.IdentityAdminResult) {
		t.Helper()
		assert.Equal(t, []any{codes.PermissionDenied, "fresh_sign_in_required", publicerror.Message, ""},
			[]any{codes.Code(answer.GetErrorCode()), answer.GetErrorReason(), answer.GetErrorMessage(), answer.GetEnrolmentUrl()})
		loggedOnce(t, log, answer.GetErrorId(), "INFO", "sign in again with a passkey you have, or with a sign-in letter, and add the new one within five minutes")
		assert.Empty(t, engine.tokenRow())
	}

	withToken, itsStream := newSessionForRotate(&service{verifier: f.v})
	itsStream.ctx = verifier.AttachToContext(context.Background(), &verifier.VerifiedClaims{UserId: streamStandingUser, Role: "owner",
		PATID: "v1:identity:identity:pat-1", Source: verifier.SourcePAT})
	refused(asks(withToken, itsStream))

	signedIn, stream := f.sessionOn(t, token(old))
	refused(asks(signedIn, stream))
	require.True(t, rotate(t, signedIn, stream, token(fresh)).GetOk())
	answer := asks(signedIn, stream)
	require.True(t, answer.GetOk(), "%s: %s", answer.GetErrorReason(), answer.GetErrorMessage())
	assert.Contains(t, answer.GetEnrolmentUrl(), "https://os.example.test/identity/enroll#code=")
	assert.NotEmpty(t, engine.tokenRow())
}
