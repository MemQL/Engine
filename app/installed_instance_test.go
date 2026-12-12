//go:build e7

package app

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/MemQL/Engine/sdk/go/client"
	"github.com/stretchr/testify/require"
)

// This proves the deployed node programs from outside the cluster. Only the
// sign-in HTTP surface and the API stream are visible to the test client.
func TestInstalledInstanceOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	identity, api := os.Getenv("E7_IDENTITY_HTTP"), os.Getenv("E7_API_STREAM")
	require.NotEmpty(t, identity, "the forwarded sign-in address is required")
	require.NotEmpty(t, api, "the forwarded API stream address is required")
	passkey, handle := claimFreshOwner(t, ctx, identity)
	tokens := passkeySignIn(t, ctx, identity, passkey, string(handle), "installed-instance")
	conn, err := client.Connect(ctx, client.ConnectConfig{Endpoint: api, Token: tokens.AccessToken, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	result, err := client.NewQueryClient(conn.Dispatcher()).CurrentUser(ctx, client.CurrentUserArgs{})
	require.NoError(t, err)
	rows := result.Rows()
	require.Len(t, rows, 1)
	require.Equal(t, string(handle), rows[0]["id"])
	require.Equal(t, "owner", rows[0]["role"])
	require.Equal(t, "owner@example.test", rows[0]["primaryEmail"])
}
