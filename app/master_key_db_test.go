package app

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/masterkey"
	"github.com/MemQL/Engine/component/secret"
	"github.com/MemQL/Engine/core/common"
)

// A NODE WITH ONE KEY DOES NOTHING NEW. It has no background work for the
// replacement of its key, asks the tables of one nothing from its start to its
// stop, and logs nothing of it, also while one is open. A node with two keys has
// the work, and does it.
func TestANodeWithOneKeyRunsNothingNew(t *testing.T) {
	keepProcessState(t)
	db := signInNodeAlone(t, "a node with one key")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()

	// ran starts a node, waits until as long as it should run, and stops it. It
	// answers whether the node has the work, and how often anything has read the
	// two tables since they are there. A process of the server's says what it read
	// when it ends, so that is asked once the node's are gone.
	ran := func(id, first, second string, until func() bool) (hasWork bool, reads int, log string) {
		t.Helper()
		t.Setenv("MEMQL_NODE_ID", id)
		t.Setenv(secret.EnvMasterKey, first)
		t.Setenv(secret.EnvSecondMasterKey, second)
		logs := &lockedBuffer{}
		n, err := Start(ctx, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, n.Stop(context.Background())) })
		require.NoError(t, n.SeedsDone(ctx))
		require.Eventually(t, until, time.Minute, 50*time.Millisecond, "%s did not get done what it has to", id)
		require.NoError(t, n.Stop(ctx))
		require.Eventually(t, func() bool {
			var others int
			require.NoError(t, db.NewRaw(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend'`).Scan(ctx, &others))
			return others <= db.Stats().OpenConnections
		}, 30*time.Second, 50*time.Millisecond, "the connections of %s are still open", id)
		require.NoError(t, db.NewRaw(`SELECT sum(seq_scan + coalesce(idx_scan, 0)) FROM pg_stat_user_tables WHERE relname LIKE 'master_key_repl%'`).Scan(ctx, &reads))
		hasWork = slices.ContainsFunc(n.app.Dependencies, func(d common.Dependency) bool {
			_, is := d.(*masterkey.Runner)
			return is
		})
		return hasWork, reads, logs.tail(1 << 20)
	}
	atOnce := func() bool { return true }

	// The first start builds the tables. Then a replacement is opened, and there
	// is something in the instance for it to do.
	old, new := madeUpKey(t), madeUpKey(t)
	_, before, _ := ran("the-first", old, "", atOnce)
	t.Setenv(secret.EnvMasterKey, old)
	t.Setenv(secret.EnvSecondMasterKey, "")
	sealed, _, err := secret.Encrypt("words")
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, schema, payload)
		VALUES ('v1:test:kept:1', now(), 'somebody', 'v1:test:kept', '{}', jsonb_build_object('value', ?::text))`, sealed)
	require.NoError(t, err)
	t.Setenv(secret.EnvMasterKey, new)
	t.Setenv(secret.EnvSecondMasterKey, old)
	keys, err := secret.NewReplacement()
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO master_key_replacement (from_mark, to_mark, started_by, started_at) VALUES (?, ?, 'somebody', now())`, keys.From(), keys.To())
	require.NoError(t, err)
	stored := func() (value string) {
		require.NoError(t, db.NewRaw(`SELECT payload->>'value' FROM "MemoryNodes" WHERE id = 'v1:test:kept:1'`).Scan(ctx, &value))
		return value
	}

	hasWork, reads, log := ran("one-key", old, "", atOnce)
	require.False(t, hasWork, "a node with one key has the work of a replacement")
	require.Equal(t, before, reads, "a node with one key reads the tables of a replacement")
	require.False(t, strings.Contains(log, "replacing the master key"), "a node with one key logs something of a replacement")
	require.True(t, stored() == sealed, "a node with one key has changed what is stored")

	hasWork, reads, log = ran("two-keys", new, old, func() bool { return stored() != sealed })
	require.True(t, hasWork, "a node with two keys does not have the work of a replacement")
	require.Greater(t, reads, before, "a node with two keys does not look for a replacement, or this test does not see it")
	require.False(t, strings.Contains(log, "the work stopped"), "the work begins before the node is ready for it")
	t.Setenv(secret.EnvMasterKey, new)
	t.Setenv(secret.EnvSecondMasterKey, "")
	words, err := secret.Decrypt(stored())
	require.True(t, err == nil && words == "words", "the new key does not open what the node sealed again")
}

// WHO WROTE THAT A NODE HAS STOPPED decides from when on that counts for its keys
// (component/masterkey): the node's own word at once, and another node's only two
// minutes after the node's last report. The names tell the two apart, and this holds
// them against what a node really writes: its reports and its registration, each
// enough alone, and at the end its stop, which stays its own when another node says
// the same after it, or takes it for healthy. And which keys it holds, its reports say,
// also when another node writes its record without them.
func TestANodesOwnWordIsKnownByItsName(t *testing.T) {
	keepProcessState(t)
	db := signInNodeAlone(t, "a node that another one writes off")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	t.Setenv("MEMQL_NODE_ID", "sign-in")
	t.Setenv(secret.EnvMasterKey, madeUpKey(t))
	t.Setenv(secret.EnvSecondMasterKey, madeUpKey(t))
	n, err := Start(ctx, slog.New(slog.NewTextHandler(&lockedBuffer{}, nil)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, n.Stop(context.Background())) })
	require.NoError(t, n.SeedsDone(ctx))
	for deadline := time.Now().Add(time.Minute); startupRow(t, ctx, db, "v1:cluster:node", "sign-in")["deploymentId"] != "local"; time.Sleep(20 * time.Millisecond) {
		require.True(t, time.Now().Before(deadline), "the node did not register itself")
	}

	service, err := masterkey.New(masterkey.Options{
		DB:          func() *bun.DB { return db },
		OpenSession: func(context.Context) (*sql.Conn, func(), error) { return nil, nil, errors.New("nobody needs one here") },
	})
	require.NoError(t, err)
	inService := func(id string) bool {
		t.Helper()
		is, err := service.Status(ctx)
		require.NoError(t, err)
		return slices.ContainsFunc(is.Nodes, func(n masterkey.NodeKeys) bool { return n.ID == id })
	}
	saysItsKeys := func(id string) bool {
		t.Helper()
		is, err := service.Status(ctx)
		require.NoError(t, err)
		return slices.ContainsFunc(is.Nodes, func(n masterkey.NodeKeys) bool { return n.ID == id && n.Says })
	}
	// written stores what another node writes, a payload made from the one that is there.
	// It is the latest, whatever the two clocks say.
	written := func(id, by, payload string) {
		t.Helper()
		stored, err := db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload, metadata, provenance)
			SELECT id, greatest(clock_timestamp(), "createdAt" + interval '1 millisecond'), ?, concept, type, schema, `+payload+`, metadata, provenance
			  FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`, by, "v1:cluster:node:"+id)
		require.NoError(t, err)
		rows, err := stored.RowsAffected()
		require.True(t, err == nil && rows == 1, "%d rows, %v", rows, err)
	}
	// The record stays as it was, but for its health and when it was heard of.
	stopped := func(id, by string) {
		t.Helper()
		written(id, by, `payload || jsonb_build_object('health', 'stopped', 'lastSeen', now())`)
	}
	// A node that has only heard of another one takes it for healthy, and does not know its keys.
	heardOf := func(id string) {
		t.Helper()
		written(id, "system:node-status-writer", `(payload - 'keys') || jsonb_build_object('health', 'healthy', 'lastSeen', now())`)
	}

	for by, alone := range map[string]string{"system:node-self-status-writer": "it-reports", "system:automation:registerNode": "it-registers"} {
		copied, err := db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload, metadata, provenance)
			SELECT ?, "createdAt", "createdBy", concept, type, schema, payload, metadata, provenance
			  FROM "MemoryNodes" WHERE id = 'v1:cluster:node:sign-in' AND "createdBy" = ?`, "v1:cluster:node:"+alone, by)
		require.NoError(t, err)
		rows, err := copied.RowsAffected()
		require.True(t, err == nil && rows > 0, "the node writes nothing of itself as %s (%v)", by, err)
		stopped(alone, "system:topology-reconciler")
		require.True(t, inService(alone), "what a node writes as %s is not taken for its own word", by)
	}
	stopped("sign-in", "system:topology-reconciler")
	require.True(t, inService("sign-in"), "a node that runs is not in service once another one has written it off")
	heardOf("sign-in")
	require.True(t, saysItsKeys("sign-in"), "a node does not say its keys once another one has written its record without them")

	require.NoError(t, n.Stop(ctx))
	// The node writes by its own clock, which can be a little ahead of the server's. The
	// server waits here until its own has come to what the node wrote.
	_, err = db.ExecContext(ctx, `SELECT pg_sleep(greatest(0, extract(epoch FROM max("createdAt") - clock_timestamp()))) FROM "MemoryNodes" WHERE id = 'v1:cluster:node:sign-in'`)
	require.NoError(t, err)
	require.False(t, inService("sign-in"), "a node is in service after it has said that it stopped")
	stopped("sign-in", "system:node-status-writer")
	require.False(t, inService("sign-in"), "a node that has stopped is in service again when another one says so too")
	heardOf("sign-in")
	require.False(t, inService("sign-in"), "a node that has stopped is in service again when another one takes it for healthy")
	var others []string
	require.NoError(t, db.NewRaw(`SELECT DISTINCT "createdBy" FROM "MemoryNodes" WHERE id = 'v1:cluster:node:sign-in'
		AND "createdBy" NOT IN ('system:node-self-status-writer', 'system:automation:registerNode', 'system:topology-reconciler', 'system:node-status-writer')`).Scan(ctx, &others))
	require.Empty(t, others, "the node writes of itself under other names too")
}
