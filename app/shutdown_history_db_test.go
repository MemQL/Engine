package app

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun/driver/pgdriver"
)

func TestNodeStopPersistsOneStoppedEventPerLifetime(t *testing.T) {
	keepProcessState(t)
	dsn := dbtest.EmptyDatabase(t, "graceful node shutdown history")
	t.Setenv("MEMQL_DATABASE_DSN", dsn)
	t.Setenv("MEMQL_SERVICE_NAME", "memql")
	t.Setenv("MEMQL_DEPLOY_PROVIDER", "docker-local")
	t.Setenv("MEMQL_IDENTITY_ENABLED", "true")
	t.Setenv("MEMQL_IDENTITY_BASE_URL", nodesIdentityOrigin)
	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	t.Setenv("MEMQL_IDENTITY_SIGNING_KEY_B64", base64.StdEncoding.EncodeToString(seed))
	t.Setenv("MEMQL_IDENTITY_BRAND_NAME", "Example Organization")
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_DOMAIN", "test")
	nodeEnv(t, "identity", loopbackAddress(t))

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	// The reader stays open across both lifetimes while the node reuses its ID
	// and database. Read immediately after Stop, without polling for a late write.
	reader := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn)))
	defer reader.Close()
	for lifetime := 1; lifetime <= 2; lifetime++ {
		n, err := Start(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))
		require.NoError(t, err)
		t.Cleanup(func() {
			stop, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			require.NoError(t, n.Stop(stop))
		})
		require.NoError(t, n.SeedsDone(ctx))
		id := n.app.nodeIdentity.ID
		waitForStartupRow(t, ctx, n.app.BunDB(), "v1:cluster:node", id)

		for range 2 {
			require.NoError(t, n.Stop(ctx))
			var count int
			err := reader.QueryRowContext(ctx, `SELECT count(*) FROM "MemoryNodes"
				WHERE concept = 'v1:cluster:spawnEvent' AND payload->>'nodeId' = $1
				AND payload->>'nodeType' = 'identity' AND payload->>'action' = 'stopped'
				AND payload->>'reason' = 'system.shutdown'`, id).Scan(&count)
			require.NoError(t, err)
			require.Equal(t, lifetime, count, "a node must record exactly one stop for each lifetime")
		}
	}
}
