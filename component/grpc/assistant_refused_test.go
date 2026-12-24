package memql

import (
	"bytes"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/metrics"
)

// AN ASSISTANT'S TOKEN IS NOT ROTATED INTO A PERSON'S OPEN STREAM.
//
// It names the stream's own person on their own live session, so its class is
// the only thing wrong with it. The refusal says nothing about the credential
// in place: the stream keeps that one and stays open.
func TestRotateAuthRefusesAnAssistant(t *testing.T) {
	f := newStreamStandingFixture(t)
	sess, cs := f.sessionOn(t, f.token(t, 0))
	own := sess.currentCredential()
	require.NotNil(t, own)
	var log bytes.Buffer
	sess.logger = slog.New(slog.NewJSONHandler(&log, nil))

	assistant := func(at time.Time) string {
		t.Helper()
		token, _, err := f.iss.IssueAssistantAccessToken(identity.AssistantIssueInput{
			UserId: streamStandingUser, SessionId: streamStandingSession, Role: "admin",
			Door: "https://api.example.test/mcp", Assistant: "helper", Account: "a1",
		}, at)
		require.NoError(t, err)
		return token
	}
	unchanged := func() {
		t.Helper()
		assert.Same(t, own, sess.currentCredential(), "the stream lost the person's own credential")
		assert.Equal(t, "v1:identity:user:before-rotate", sess.identity.Subject, "a refused rotation changes nothing")
		assert.Empty(t, sess.standingLost, "a refusal of the token's kind ended the stream")
		assert.Zero(t, f.rows.reads(), "a token of the wrong kind cost a read")
	}

	counted := metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated)
	result := rotate(t, sess, cs, assistant(time.Now().UTC()))
	assert.False(t, result.GetOk(), "an assistant's token was rotated into a person's stream")
	assert.Equal(t, "caller_class_rejected", result.GetError())
	assert.NotEmpty(t, result.GetErrorDescription())
	assert.NotContains(t, result.String(), streamStandingSession)
	assert.Contains(t, log.String(), streamStandingSession, "the log does not say whose connection it was")
	assert.Equal(t, counted+1, metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated))
	unchanged()

	// Its kind is named only once the token is good.
	result = rotate(t, sess, cs, assistant(time.Now().Add(-24*time.Hour).UTC()))
	assert.False(t, result.GetOk())
	assert.Equal(t, "invalid_token", result.GetError(), "an expired token was told its class")
	unchanged()

	require.True(t, rotate(t, sess, cs, f.token(t, 0)).GetOk(), "the person's next token must still rotate in")
	assert.NotSame(t, own, sess.currentCredential())
}
