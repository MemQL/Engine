package http

import (
	"context"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/stretchr/testify/require"
)

// recoverySettings names the instance's owner by an address. Where it is legacy they are there
// already, with nothing to sign in with.
func recoverySettings(e *bootstrapEngine, address string, legacy bool) {
	e.settings = map[string]any{"id": "cluster", "bootstrapEmail": address, "bootstrapFirstName": "Ada", "bootstrapLastName": "Owner", "clusterDomain": "test", "brandName": "Example Organization"}
	if legacy {
		e.user = map[string]any{"id": "named-owner", "primaryEmail": address, "role": "owner", "active": true}
		e.settings["bootstrappedAt"] = time.Now().Format(time.RFC3339)
	}
}

// claimsByLetter goes through a hosted claim with the letter that was sent for it and the
// owner's first passkey, on either server.
func claimsByLetter(t *testing.T, first, second *Server) *identity.BootstrapEnrollment {
	t.Helper()
	verifier := &magiclink.Verifier{Cfg: first.Cfg, Store: first.Store}
	res, err := verifier.Finish(context.Background(), magiclink.FinishInput{RequestId: "request"})
	require.NoError(t, err)
	require.Empty(t, res.AuthCode)
	require.Empty(t, res.UserId)
	pending, err := second.Store.BootstrapEnrollment(context.Background(), res.EnrollmentToken, second.Cfg)
	require.NoError(t, err)
	require.True(t, pending.EmailVerified)
	begin := bootstrapRegister(t, second, res.EnrollmentToken, false, map[string]string{})
	require.Equal(t, 200, begin.Code, begin.Body.String())
	challenge := decodeBegin(t, begin)
	a := newHTTPSoftwareAuthenticator(t)
	done := bootstrapRegister(t, first, res.EnrollmentToken, true, WebAuthnRegisterFinishRequest{ChallengeId: challenge.ChallengeId, Credential: a.create(challenge.CreationOptions.Response.Challenge.String())})
	signsInItsOwner(t, first, done)
	return pending
}

// The owner is found by the address as the instance has it, with capitals or without.
func TestHostedLegacyOwnerRecoveryVerifiesEmailBeforePasskey(t *testing.T) {
	for _, address := range []string{"owner@example.test", "Owner@Example.test"} {
		t.Run(address, func(t *testing.T) {
			first, second, engine := bootstrapServers(t, "hosted")
			recoverySettings(engine, address, true)
			require.Equal(t, "named-owner", claimsByLetter(t, first, second).UserID)
			require.Zero(t, engine.users)
			require.Len(t, engine.byCredentialId, 1)
			require.Equal(t, address, engine.user["primaryEmail"])
		})
	}
}

// AN OWNER WHOM THE CLAIM MAKES HAS THEIR ADDRESS IN SMALL LETTERS, however the instance's
// settings write it, or whoever claims it, because a sign-in letter is asked for in those. The
// letter of the claim itself goes where the settings say. A letter besides A to Z stays as it is,
// such as the capital that a Turkish phone has for an i.
func TestAClaimMakesItsOwnerWithTheirAddressInSmallLetters(t *testing.T) {
	for written, kept := range map[string]string{
		"Owner@Example.test": "owner@example.test",
		"İnfo@Example.test":  "İnfo@example.test",
	} {
		t.Run(written, func(t *testing.T) {
			first, second, engine := bootstrapServers(t, "hosted")
			recoverySettings(engine, written, false)
			claimsByLetter(t, first, second)
			require.Equal(t, 1, engine.users)
			require.Equal(t, kept, engine.user["primaryEmail"])
		})
		t.Run(written+", through setup", func(t *testing.T) {
			first, second, engine := bootstrapServers(t, "docker-local")
			details := ownerDetails
			details.OwnerEmail = written
			claimsThroughSetup(t, first, second, details)
			require.Equal(t, 1, engine.users)
			require.Equal(t, kept, engine.user["primaryEmail"])
		})
	}
}
