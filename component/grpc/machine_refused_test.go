package memql

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/metrics"
)

// A MACHINE'S TOKEN IS NOT ROTATED INTO AN OPEN STREAM.
//
// A service account and an app's run open a stream of their own, which sends what
// isServiceAccountPayload lets through. A person's stream has no such list. The refusal
// says nothing about the credential in place: the stream keeps that one and stays open.
func TestRotateAuthRefusesAMachine(t *testing.T) {
	f := newStreamStandingFixture(t)
	machine, _, err := f.iss.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{Subject: "system:deploy-gate", Label: "gate"}, time.Now().UTC())
	require.NoError(t, err)
	for whose, token := range map[string]string{"an app's run": f.appRunToken(t), "a service account": machine} {
		t.Run(whose, func(t *testing.T) {
			sess, sent := f.sessionOn(t, f.token(t, 0))
			sess.service.identityResolver = auth.NewIdentityResolver(f.rows, nil)
			own := sess.currentCredential()
			counted := metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated)

			result := rotate(t, sess, sent, token)
			assert.False(t, result.GetOk(), "it was rotated into a person's stream")
			assert.Equal(t, "caller_class_rejected", result.GetError())
			assert.Equal(t, counted+1, metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated))
			assert.Same(t, own, sess.currentCredential(), "the stream lost the person's own credential")
			assert.Empty(t, sess.standingLost, "a refusal of the token's kind ended the stream")

			require.True(t, rotate(t, sess, sent, f.token(t, 0)).GetOk(), "the person's next token still rotates in")
		})
	}
}
