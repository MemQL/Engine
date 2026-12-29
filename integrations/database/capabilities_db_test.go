package database

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// What healthCheck and stats answer about the pooled handle the plug-in is
// given: a ping and its time, and the pool's counters.

// testDB opens a pool of its own on the test database, so its counters are
// this test's alone.
func testDB(t *testing.T) *bun.DB {
	t.Helper()
	reachable, err := dbtest.EnsureSchema(context.Background())
	require.NoError(t, err)
	if !reachable {
		dbtest.Unreachable(t, "database integration", dbtest.DSN(), sql.ErrConnDone)
	}
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// closedDB is a handle that can no longer answer, reached without a server.
func closedDB(t *testing.T) *bun.DB {
	t.Helper()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN("postgres://nobody@127.0.0.1:1/none?sslmode=disable"))), pgdialect.New())
	require.NoError(t, db.Close())
	return db
}

func handleOf(db *bun.DB) *DatabaseIntegration {
	return NewDatabaseIntegration(func() *bun.DB { return db })
}

// onePayload asserts a single node and decodes its payload.
func onePayload(t *testing.T, nodes []memorynodes.MemoryNode, err error) (memorynodes.MemoryNode, map[string]any) {
	t.Helper()
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(nodes[0].Payload, &payload))
	return nodes[0], payload
}

// The integration is named "database" and offers exactly the two capabilities
// the DSL's databaseHealthCheck and databaseStats name, neither taking an
// argument.
func TestTheDatabaseIntegrationOffersHealthCheckAndStats(t *testing.T) {
	d := NewDatabaseIntegration(nil)
	require.Equal(t, "database", d.IntegrationName())
	byName := map[string]bool{}
	for _, c := range d.Capabilities() {
		require.NotNil(t, c.Handler, "%s has no handler", c.Name)
		require.Empty(t, c.ArgsSchema, "%s takes no argument", c.Name)
		byName[c.Name] = true
	}
	require.Equal(t, map[string]bool{"healthCheck": true, "stats": true}, byName)
}

// A database that answers the ping is healthy, with no error and the time the
// ping took in whole milliseconds.
func TestHealthCheckAnswersHealthyWhenThePingSucceeds(t *testing.T) {
	db := testDB(t)
	nodes, err := handleOf(db).handleHealthCheck(context.Background(), nil, 0)
	node, payload := onePayload(t, nodes, err)

	require.True(t, strings.HasPrefix(node.ID, "db-health:"), "id %q", node.ID)
	require.Equal(t, "integration:database:health", node.Concept)
	require.Equal(t, memorynodes.NodeTypeObject, node.Type)
	require.Equal(t, "healthy", payload["status"])
	require.Equal(t, "", payload["error"])
	ms, ok := payload["responseMs"].(float64)
	require.True(t, ok, "responseMs is not a number: %v", payload["responseMs"])
	require.GreaterOrEqual(t, ms, float64(0))
	require.Equal(t, ms, float64(int64(ms)), "responseMs is not whole milliseconds")
	_, err = time.Parse(time.RFC3339, payload["checkedAt"].(string))
	require.NoError(t, err, "checkedAt is not RFC 3339")
}

// A ping that fails is an ANSWER, not an error: the status is unhealthy and
// the error is said in plain words.
func TestHealthCheckAnswersUnhealthyInPlainWords(t *testing.T) {
	db := closedDB(t)
	pingErr := db.PingContext(context.Background())
	require.Error(t, pingErr)

	nodes, err := handleOf(db).handleHealthCheck(context.Background(), nil, 0)
	_, payload := onePayload(t, nodes, err)

	require.Equal(t, "unhealthy", payload["status"])
	require.Equal(t, "The database did not answer.", payload["error"])
}

// unreachable is a database that refuses every connection with this error.
type unreachable struct{ err error }

func (u unreachable) Connect(context.Context) (driver.Conn, error) { return nil, u.err }
func (unreachable) Driver() driver.Driver                          { return nil }

// The answer has nothing of the error's text, and the node's log has all of it.
func TestWhyThePingFailedIsForTheLogAlone(t *testing.T) {
	why := errors.New(`dial tcp db.example.test:5432: password authentication failed for user "keeper", database "ledger"`)
	db := bun.NewDB(sql.OpenDB(unreachable{why}), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	var log bytes.Buffer
	d := handleOf(db)
	d.Logger = slog.New(slog.NewJSONHandler(&log, nil))

	nodes, err := d.handleHealthCheck(context.Background(), nil, 0)
	node, payload := onePayload(t, nodes, err)
	require.Equal(t, "unhealthy", payload["status"])
	require.Equal(t, "The database did not answer.", payload["error"])
	require.Len(t, payload, 4, "status, responseMs, error and checkedAt")
	for _, detail := range []string{"db.example.test", "5432", "keeper", "ledger"} {
		require.NotContains(t, string(node.Payload), detail)
	}

	var line map[string]any
	require.NoError(t, json.Unmarshal(log.Bytes(), &line), "one line")
	require.Equal(t, why.Error(), line["error"])
}

// stats answers the pool's counters as database/sql reports them. The pool is
// this test's own and idle after one ping, so every counter is known.
func TestStatsAnswersThePoolCounters(t *testing.T) {
	db := testDB(t)
	db.SetMaxOpenConns(7)
	require.NoError(t, db.PingContext(context.Background()))

	nodes, err := handleOf(db).handleStats(context.Background(), nil, 0)
	node, payload := onePayload(t, nodes, err)

	require.True(t, strings.HasPrefix(node.ID, "db-stats:"), "id %q", node.ID)
	require.Equal(t, "integration:database:stats", node.Concept)
	require.Equal(t, memorynodes.NodeTypeObject, node.Type)
	require.EqualValues(t, 7, payload["maxOpen"])
	require.EqualValues(t, 1, payload["open"])
	require.EqualValues(t, 0, payload["inUse"])
	require.EqualValues(t, 1, payload["idle"])
	require.EqualValues(t, 0, payload["waitCount"])
	require.Equal(t, "0s", payload["waitDuration"])
	_, err = time.Parse(time.RFC3339, payload["queriedAt"].(string))
	require.NoError(t, err, "queriedAt is not RFC 3339")
}

// A node without a database refuses both capabilities rather than answering
// a status it could not have measured.
func TestTheCapabilitiesRefuseWithoutADatabase(t *testing.T) {
	d := NewDatabaseIntegration(func() *bun.DB { return nil })
	nodes, err := d.handleHealthCheck(context.Background(), nil, 0)
	require.Nil(t, nodes)
	require.EqualError(t, err, "database not available")
	nodes, err = d.handleStats(context.Background(), nil, 0)
	require.Nil(t, nodes)
	require.EqualError(t, err, "database not available")
}

// NODES THAT DECIDE DIFFERENTLY WHO MAY DO WHAT are in the answer for the Owner and for a
// Manager, for as long as they do, and in nobody else's.
func TestTheHealthCheckSaysThatNodesDecideDifferently(t *testing.T) {
	db := testDB(t)
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "v1:identity:user:somebody", Role: auth.RoleOwner})
	node := func(name, says string) {
		t.Helper()
		payload := fmt.Sprintf(`{"nodeType": "bff", "address": "a:1", "health": "healthy", "lastSeen": %q, "mesh": {"places": %q}}`, time.Now().UTC().Format(time.RFC3339), says)
		_, err := db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, concept, type, schema, payload, metadata, provenance, "createdBy", "createdAt") VALUES (?, 'v1:cluster:node', 'object', '{}', ?::jsonb, '{}', '{}', 'test', clock_timestamp())`, "v1:cluster:node:"+name, payload)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept = 'v1:cluster:node' AND id LIKE 'v1:cluster:node:health-%'`)
	})
	says := func(ctx context.Context) any {
		t.Helper()
		d := handleOf(db)
		d.NodeID = func() string { return "health-here" }
		nodes, err := d.handleHealthCheck(ctx, nil, 0)
		_, payload := onePayload(t, nodes, err)
		require.Equal(t, "healthy", payload["status"])
		return payload["warning"]
	}
	const sentence = `Not every node of this instance decides the same way who may do what: MEMQL_PLACES is another at health-two. Set it alike everywhere.`

	authtest.EverybodyIs(t, auth.PlaceOwner)
	node("health-one", "on")
	node("health-here", "off") // from before it was started again
	require.Nil(t, says(ctx), "they agree, and this one is no other")
	node("health-two", "off")
	require.Equal(t, sentence, says(ctx))
	require.Nil(t, says(context.Background()), "nobody asks")
	authtest.EverybodyIs(t, auth.PlaceManager)
	require.Equal(t, sentence, says(ctx))
	authtest.EverybodyIs(t, auth.PlaceMember)
	require.Nil(t, says(ctx), "a member asks")
	authtest.EverybodyIs(t, auth.PlaceOwner)
	node("health-two", "on")
	require.Nil(t, says(ctx), "they agree again")
}
