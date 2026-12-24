package memql

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/verifier"
)

// TestIsServiceAccountPayload_Allowlist pins the surface-pinning contract for
// #691: a class="service_account" token may run the read/query surface and
// the control frames, but NEVER a credential change.
func TestIsServiceAccountPayload_Allowlist(t *testing.T) {
	allowed := []any{
		&memqlv1.MemqlClientMessage_ClientHello{},
		&memqlv1.MemqlClientMessage_Ack{},
		&memqlv1.MemqlClientMessage_Unsubscribe{},
		&memqlv1.MemqlClientMessage_CancelRequest{},
		&memqlv1.MemqlClientMessage_ExecuteQuery{},
		&memqlv1.MemqlClientMessage_Subscribe{},
		&memqlv1.MemqlClientMessage_ConceptsList{},
		&memqlv1.MemqlClientMessage_ConceptsSubscribe{},
		&memqlv1.MemqlClientMessage_MyAccess{},
	}
	for _, p := range allowed {
		assert.Truef(t, isServiceAccountPayload(p), "%T must be admitted", p)
	}
	// Credential changes must be rejected -- this is the whole point.
	rejected := []any{
		&memqlv1.MemqlClientMessage_RotateAuth{},
		&memqlv1.MemqlClientMessage_RevokeAllSessions{},
	}
	for _, p := range rejected {
		assert.Falsef(t, isServiceAccountPayload(p), "%T must be rejected", p)
	}
}

// atTheThirdAsking puts somebody before a node's keys who answers the third time that they
// are asked for. A node asks when it starts, and at each look at a token whose key it does
// not have. So the first look at a token is in vain here and the second is not: the
// interceptor for programs cannot tell what the token is, and the chain below it can.
func atTheThirdAsking(asked *atomic.Int32) func(http.Handler) http.Handler {
	return func(keys http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if asked.Add(1) < 3 {
				http.Error(w, "not yet", http.StatusServiceUnavailable)
				return
			}
			keys.ServeHTTP(w, r)
		})
	}
}

// WHAT A PROGRAM MAY SEND GOES BY ITS TOKEN, and not by who let its stream in. A person's
// stream has no such list, whoever let it in.
func TestWhatAProgramMaySendGoesByItsToken(t *testing.T) {
	for whose, tc := range map[string]struct {
		token   func(*streamStandingFixture) string
		program bool
	}{
		"an app's run":      {func(f *streamStandingFixture) string { return f.appRunToken(t) }, true},
		"a service account": {func(f *streamStandingFixture) string { return f.serviceAccountToken(t) }, true},
		"a person":          {func(f *streamStandingFixture) string { return f.token(t, 0) }, false},
	} {
		t.Run(whose, func(t *testing.T) {
			var asked atomic.Int32
			d := newStreamStandingFixture(t, atTheThirdAsking(&asked)).served(t)
			stream, err := openAs(t, d.network(t), "Bearer "+tc.token(d.streamStandingFixture))
			require.NoError(t, err)
			require.NoError(t, hello(stream))
			require.EqualValues(t, 3, asked.Load(), "it was not the chain below that let it in")
			require.NoError(t, stream.Send(everyMessage()["my_access"]))
			assert.Equal(t, "my_access_result", answeredWith(t, stream))

			require.NoError(t, stream.Send(everyMessage()["create_badge"]))
			if !tc.program {
				assert.Equal(t, "create_badge_result", answeredWith(t, stream))
				return
			}
			answer, err := stream.Recv()
			require.Nil(t, answer, "it was answered")
			publicStreamStatus(t, err, codes.PermissionDenied, "")
		})
	}
}

// ITS CLAIMS ARE THE SAME TOO, whoever let its stream in. A person's are those of their
// token.
func TestAProgramIsNamedByItsToken(t *testing.T) {
	for whose, tc := range map[string]struct {
		token func(*streamStandingFixture) string
		is    map[string]any
	}{
		"an app's run": {func(f *streamStandingFixture) string { return f.appRunToken(t) },
			map[string]any{"sub": streamStandingUser, "class": verifier.ClassAppSession, "label": "app-session:run-1"}},
		"a service account": {func(f *streamStandingFixture) string { return f.serviceAccountToken(t) },
			map[string]any{"sub": "system:deploy-gate", "class": verifier.ClassServiceAccount, "label": "gate", "email": "service-account@memql.internal"}},
		"a person": {func(f *streamStandingFixture) string { return f.token(t, 0) }, nil},
	} {
		t.Run(whose, func(t *testing.T) {
			var asked atomic.Int32
			f := newStreamStandingFixture(t, atTheThirdAsking(&asked))
			authorization := "Bearer " + tc.token(f)
			letIn := func(v *verifier.Verifier) context.Context {
				served := &captureHandler{}
				open := NewServiceAccountStreamInterceptor(verifier.StreamInterceptor(f.v, nil), v, nil)
				require.NoError(t, open(nil, streamWithAuthHeader(authorization), theStream, served.handle))
				return served.gotCtx
			}
			below := letIn(f.v)
			require.EqualValues(t, 3, asked.Load(), "it was not the chain below that let it in")
			for who, stream := range map[string]context.Context{
				"the chain below, which looked once more": below,
				"the interceptor, which has the key now":  letIn(f.v),
				"the chain below, which looks alone":      letIn(nil),
			} {
				credential, ok := verifier.VerifiedFromContext(stream)
				require.True(t, ok, who)
				is := tc.is
				if is == nil {
					is = credential.ClaimsMap
				}
				claims, _ := auth.ClaimsFromContext(stream)
				assert.Equal(t, is, claims, who)
				assert.Equal(t, auth.BuildTokenInfo(is), auth.TokenInfoFromContext(stream), who)
			}
		})
	}
}
