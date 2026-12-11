package http

import (
	"context"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/stretchr/testify/require"
)

func recoverySettings(e *bootstrapEngine, legacy bool) {
	e.settings = map[string]any{"id": "cluster", "bootstrapEmail": "owner@example.test", "bootstrapFirstName": "Ada", "bootstrapLastName": "Owner", "clusterDomain": "test", "brandName": "Example Organization"}
	if legacy {
		e.user = map[string]any{"id": "named-owner", "primaryEmail": "owner@example.test", "role": "owner", "active": true}
		e.settings["bootstrappedAt"] = time.Now().Format(time.RFC3339)
	}
}

func TestHostedLegacyOwnerRecoveryVerifiesEmailBeforePasskey(t *testing.T) {
	first, second, engine := bootstrapServers(t, "hosted")
	recoverySettings(engine, true)
	verifier := &magiclink.Verifier{Cfg: first.Cfg, Store: first.Store}
	res, err := verifier.Finish(context.Background(), magiclink.FinishInput{RequestId: "request"})
	require.NoError(t, err)
	require.Empty(t, res.AuthCode)
	require.Empty(t, res.UserId)
	pending, err := second.Store.BootstrapEnrollment(context.Background(), res.EnrollmentToken, second.Cfg)
	require.NoError(t, err)
	require.True(t, pending.EmailVerified)
	require.Equal(t, "named-owner", pending.UserID)
	begin := bootstrapRegister(t, second, res.EnrollmentToken, false, map[string]string{})
	require.Equal(t, 200, begin.Code, begin.Body.String())
	challenge := decodeBegin(t, begin)
	a := newHTTPSoftwareAuthenticator(t)
	done := bootstrapRegister(t, first, res.EnrollmentToken, true, WebAuthnRegisterFinishRequest{ChallengeId: challenge.ChallengeId, Credential: a.create(challenge.CreationOptions.Response.Challenge.String())})
	require.Equal(t, 200, done.Code, done.Body.String())
	require.Zero(t, engine.users)
	require.Len(t, engine.byCredentialId, 1)
}
