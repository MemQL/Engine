package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/secret"
)

// An app's handler resolves the secrets its app declared, read as the
// instance with no caller at all, as a visitor's request has none; any other
// is refused before it is read.
func TestAnAppsSecretsResolveThroughItsScopeAlone(t *testing.T) {
	e, _ := testEngineAndDB(t)
	t.Setenv(secret.EnvMasterKey, strings.Repeat("cd", 32))
	suffix := make([]byte, 4)
	_, err := rand.Read(suffix)
	require.NoError(t, err)
	sfx := strings.ToUpper(hex.EncodeToString(suffix))

	owner := auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "v1:identity:user:secrets-owner", Role: auth.RoleOwner,
	}), &auth.TokenInfo{Subject: "v1:identity:user:secrets-owner"})
	declared, other := "BULLETIN_SIGNING_KEY_"+sfx, "INSTANCE_ADMIN_KEY_"+sfx
	for _, s := range []struct{ id, name, plaintext string }{
		{"bulletin-signing-" + sfx, declared, "the board's key"},
		{"instance-admin-" + sfx, other, "the instance's key"},
	} {
		ciphertext, fingerprint, err := secret.Encrypt(s.plaintext)
		require.NoError(t, err)
		testMutation(t, e, owner, "setGlobalSecret", map[string]any{
			"id": s.id, "name": s.name, "encryptedValue": ciphertext, "fingerprint": fingerprint,
		})
	}

	w := &Wiring{app: &App{Logger: discardLogger(), engine: e}, name: "notices"}
	secrets, err := w.Secrets("BULLETIN_*")
	require.NoError(t, err)

	got, err := secrets.Resolve(context.Background(), declared)
	require.NoError(t, err)
	require.Equal(t, "the board's key", got)

	_, err = secrets.Resolve(context.Background(), other)
	require.ErrorIs(t, err, ErrSecretOutOfScope)
	plaintext, err := e.ResolveSystemSecret(context.Background(), other)
	require.NoError(t, err)
	require.Equal(t, "the instance's key", plaintext, "the secret is there: the scope alone refuses it")

	_, err = secrets.Resolve(context.Background(), "BULLETIN_NEVER_STORED_"+sfx)
	require.True(t, memql.IsVariableNotFound(err), "a declared name nobody stored is a miss: %v", err)
}
