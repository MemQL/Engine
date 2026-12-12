package magiclink

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/stretchr/testify/require"
)

func TestHostedOwnerDeliveryRequiresExplicitSecureConfiguration(t *testing.T) {
	for _, name := range []string{"ADDR", "USERNAME", "PASSWORD", "FROM", "CA_FILE"} {
		t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_"+name, "")
	}
	cfg := identity.Config{DeployProvider: "kubernetes", BaseURL: "https://identity.example.test", SigningKeyB64: rand.Text(),
		Bootstrap: identity.BootstrapConfig{Domain: "example.test", OwnerEmail: "owner@example.test", OwnerFirstName: "Instance", OwnerLastName: "Owner", RegistrationMode: "invite_only"}}
	claim, err := OwnerClaimFromEnv(cfg)
	require.NoError(t, err)
	require.Nil(t, claim)
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_ADDR", "smtp.example.test:465")
	_, err = OwnerClaimFromEnv(cfg)
	require.Error(t, err)
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_USERNAME", "sender")
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_PASSWORD", rand.Text())
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_FROM", "sender@example.test")
	c, err := OwnerClaimFromEnv(cfg)
	require.NoError(t, err)
	require.NotNil(t, c)
	require.Error(t, c.SendMagicLink(context.Background(), SendInput{Email: cfg.Bootstrap.OwnerEmail}))
	require.Error(t, c.SendMagicLink(context.Background(), SendInput{Email: "other@example.test", Bootstrap: true}))
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_CLAIM_REVISION", "changed")
	reissued, err := OwnerClaimFromEnv(cfg)
	require.NoError(t, err)
	require.NotEqual(t, c.id, reissued.id)
	for _, change := range []func(*identity.Config){
		func(b *identity.Config) { b.BaseURL = "http://identity.example.test" },
		func(b *identity.Config) { b.BaseURL = "https://other@identity.example.test" },
		func(b *identity.Config) { b.Bootstrap.OwnerEmail += "\r\nBcc: other@example.test" },
		func(b *identity.Config) { b.Bootstrap.OwnerEmail = "name <owner@example.test>" },
		func(b *identity.Config) { b.DeployProvider = "docker-local" },
		func(b *identity.Config) { b.Bootstrap.Domain = "" },
	} {
		bad := cfg
		change(&bad)
		_, err = OwnerClaimFromEnv(bad)
		require.Error(t, err)
	}
}

func TestHostedOwnerProofOnlyAcceptsCurrentUnboundBootstrap(t *testing.T) {
	c := &OwnerClaim{id: "one", email: "owner@example.test"}
	hash := HashMagicLinkToken(rand.Text())
	good := identity.MagicLinkRow{ID: "one", Email: c.email, TokenHash: hash, ExpiresAt: time.Now().Add(time.Minute),
		OAuthCtxJSON: `{"bootstrap":true,"adminSession":true,"state":"setup"}`}
	require.True(t, c.matches(&good, hash))
	for _, change := range []func(*identity.MagicLinkRow){
		func(r *identity.MagicLinkRow) { r.Email = "other@example.test" },
		func(r *identity.MagicLinkRow) { r.ID = "old" },
		func(r *identity.MagicLinkRow) { r.TokenHash = HashMagicLinkToken(rand.Text()) },
		func(r *identity.MagicLinkRow) { r.BindingHash = "bound" },
		func(r *identity.MagicLinkRow) { r.InvitationId = "invite" },
		func(r *identity.MagicLinkRow) { r.ExpiresAt = time.Time{} },
		func(r *identity.MagicLinkRow) { r.ExpiresAt = time.Now().Add(-time.Second) },
		func(r *identity.MagicLinkRow) { r.ConsumedAt = time.Now() },
		func(r *identity.MagicLinkRow) { r.OAuthCtxJSON = `{"adminSession":true,"state":"setup"}` },
		func(r *identity.MagicLinkRow) {
			r.OAuthCtxJSON = `{"bootstrap":true,"adminSession":true,"state":"setup","clientId":"client"}`
		},
	} {
		x := good
		change(&x)
		require.False(t, c.matches(&x, hash))
	}
}

func TestHostedOwnerCannotFinishWithJustTheRequestIdentifier(t *testing.T) {
	v, engine, _ := newFakeVerifier("owner")
	engine.oauthCtx = `{"bootstrap":true,"adminSession":true,"state":"setup"}`
	_, err := finishOnce(v)
	require.ErrorIs(t, err, ErrInvalidToken)
	require.Zero(t, engine.consumeCalls)
}
