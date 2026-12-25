package node

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/secret"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

// THE KEYS A NODE HOLDS, THROUGH THE REAL ENGINE. Whoever replaces an
// instance's master key asks the nodes' records which keys each node holds, so
// a record that says nothing, or something old, stops the replacement or
// misleads it. In the order a new node lives it:
//
//  1. the node says it is ready before anything has made its record, and the
//     record's FIRST version already names its keys;
//  2. registerNode writes the same record a moment later, from an event that
//     knows nothing of keys, and KEEPS them;
//  3. another node records this one's health, and KEEPS them;
//  4. a heartbeat that does not say the keys KEEPS them as well, and their time
//     FALLS BEHIND the heartbeat's: they are what the node said then, not what
//     it says now;
//  5. a heartbeat after the node's settings changed REPLACES them, both at
//     once and with its own time: a key the node no longer holds is an empty
//     mark, not the old one;
//  6. the read an administrator makes, clusterNodes, RETURNS them.
func TestTheKeysANodeHoldsAreWrittenKeptAndRead(t *testing.T) {
	ctx := context.Background()
	db, engine := heldKeysEngine(t)
	const address = "10.0.0.9:50062"
	nodeID, rowID := heldKeysNode(t, db)
	stored := func() map[string]any {
		t.Helper()
		var payload map[string]any
		require.NoError(t, json.Unmarshal(latestRow(t, ctx, db, rowID).Payload, &payload))
		return payload
	}
	started := time.Now().UTC().Truncate(time.Second)
	minutesLater := func(n int) string {
		return started.Add(time.Duration(n) * time.Minute).Format(time.RFC3339)
	}
	both := map[string]any{"seals": "0123456789ab", "opens": "ba9876543210", "at": minutesLater(0)}

	// 1. THE RECORD'S FIRST VERSION NAMES THEM.
	held := secret.Marks{Seals: "0123456789ab", Opens: "ba9876543210"}
	lifecycle := NewNodeLifecycle()
	writer := NewSelfStatusWriter(&Identity{ID: nodeID, Type: NodeTypeBFF, Address: address}, lifecycle, engine, testLogger())
	writer.now = func() time.Time { return started }
	writer.SetMeshReporter(func() MeshReport { return MeshReport{Receives: true, Heard: 7} })
	writer.SetKeyReporter(func() secret.Marks { return held })
	lifecycle.SetObserver(func(_, _ LifecycleState) { writer.SyncLifecycle() })
	require.NoError(t, lifecycle.MarkReady())
	require.Equal(t, 1, versionsOf(t, db, rowID), "the node made its record with one write")
	require.Equal(t, "healthy", stored()["health"])
	require.Equal(t, minutesLater(0), stored()["lastSeen"])
	require.Equal(t, both, stored()["keys"], "the new record does not name the node's keys")
	require.Equal(t, float64(7), latestMesh(t, ctx, db, rowID)["heard"], "nor what the node hears")

	// 2. REGISTERING THE NODE KEEPS THEM.
	_, err := engine.Execute(systemWriteContext(ctx), fmt.Sprintf(
		`createNode(id: %s, nodeType: "bff", address: %s, deploymentId: "deploy-9", provider: "", region: "local")`,
		langparser.QuoteString(nodeID), langparser.QuoteString(address)))
	require.NoError(t, err)
	require.Equal(t, "deploy-9", stored()["deploymentId"], "the registration must have landed, or keeping the marks proves nothing")
	require.Equal(t, both, stored()["keys"], "registering the node took its marks away")
	require.Equal(t, float64(7), latestMesh(t, ctx, db, rowID)["heard"], "registering the node took its report away")

	// 3. A WRITE ABOUT THE NODE BY ANOTHER ONE KEEPS THEM.
	at := minutesLater(1)
	call, err := buildUpdateNodeHealthCall(nodeID, "bff", address, "degraded", at, nil)
	require.NoError(t, err)
	others := NewNodeStatusWriter(&engineExecutorAdapter{engine: engine}, nil, testLogger())
	require.NoError(t, others.persistHealthTransition(systemWriteContext(ctx), call, nodeID, "bff", address, "degraded", at))
	require.Equal(t, "degraded", stored()["health"], "the other node's write must have landed, or keeping the marks proves nothing")
	require.Equal(t, both, stored()["keys"], "a write by another node took the marks away")

	// 4. A HEARTBEAT THAT DOES NOT SAY THEM LEAVES THEIR TIME BEHIND.
	silent := NewSelfStatusWriter(&Identity{ID: nodeID, Type: NodeTypeBFF, Address: address}, lifecycle, engine, testLogger())
	silent.now = func() time.Time { return started.Add(10 * time.Minute) }
	require.NoError(t, silent.refresh(ctx))
	require.Equal(t, minutesLater(10), stored()["lastSeen"], "the heartbeat must have landed, or keeping the marks proves nothing")
	require.Equal(t, both, stored()["keys"], "a heartbeat that says nothing of keys changed what was said of them")

	// 5. ONE THAT SAYS THEM REPLACES BOTH AT ONCE, AND BRINGS THEIR TIME UP.
	held = secret.Marks{Seals: "ba9876543210"}
	writer.now = func() time.Time { return started.Add(11 * time.Minute) }
	require.NoError(t, writer.refresh(ctx))
	after := map[string]any{"seals": "ba9876543210", "opens": "", "at": minutesLater(11)}
	require.Equal(t, minutesLater(11), stored()["lastSeen"])
	require.Equal(t, after, stored()["keys"])
	require.Equal(t, "deploy-9", stored()["deploymentId"], "the heartbeat merges onto the registered record")

	// 6. THE READ RETURNS THEM.
	admin := auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: "v1:identity:user:held-keys-admin", Role: auth.RoleAdmin})
	result, err := engine.Execute(admin, "query clusterNodes()")
	require.NoError(t, err)
	require.NotNil(t, result.Bundle)
	found := false
	for _, n := range result.Bundle.Nodes {
		if n.GetId() == rowID {
			found = true
			require.Equal(t, after, n.GetPayload().AsMap()["keys"], "clusterNodes does not project the marks")
		}
	}
	require.True(t, found, "clusterNodes did not return the node at all")
}

// WHO CHANGES WHAT A NODE SAYS OF ITS KEYS: the node, and nobody signed in below
// the cluster owner. Whoever takes an old key away goes by the marks, and a
// false one would have it taken from a node that still needs it. Asked of a
// writer, a developer and an administrator, over every way there is to a record:
// the two mutations of a node and the bare insert, on the record there is and on
// one for a node there is not. Each is refused by the rule on the record, and
// nothing is stored.
//
// The deployment runs the same statements afterwards, so that no refusal above
// was about how a statement is written, and then the node's own heartbeat says
// again what is so.
func TestNobodyBelowTheOwnerChangesTheKeysANodeSays(t *testing.T) {
	ctx := context.Background()
	db, engine := heldKeysEngine(t)
	const address = "10.0.0.9:50062"
	nodeID, rowID := heldKeysNode(t, db)
	// Made from the first: two ids of one clock can be the same.
	madeUpID, madeUpRowID := nodeID+"-made-up", rowID+"-made-up"
	keys := func(rowID string) any {
		t.Helper()
		var payload map[string]any
		require.NoError(t, json.Unmarshal(latestRow(t, ctx, db, rowID).Payload, &payload))
		return payload["keys"]
	}

	started := time.Now().UTC().Truncate(time.Second)
	lifecycle := NewNodeLifecycle()
	writer := NewSelfStatusWriter(&Identity{ID: nodeID, Type: NodeTypeBFF, Address: address}, lifecycle, engine, testLogger())
	writer.now = func() time.Time { return started }
	writer.SetKeyReporter(func() secret.Marks { return secret.Marks{Seals: "ba9876543210"} })
	lifecycle.SetObserver(func(_, _ LifecycleState) { writer.SyncLifecycle() })
	require.NoError(t, lifecycle.MarkReady())
	said := map[string]any{"seals": "ba9876543210", "opens": "", "at": started.Format(time.RFC3339)}
	require.Equal(t, said, keys(rowID))

	const falsely = `{"seals": "0123456789ab", "opens": "ba9876543210", "at": "2026-09-09T06:00:00Z"}`
	statements := func(id string) map[string]string {
		id = langparser.QuoteString(id)
		return map[string]string{
			"updateNodeHealth": `mutation updateNodeHealth(id: ` + id + `, health: "healthy", lastSeen: "2026-09-09T06:00:00Z", keys: ` + falsely + `)`,
			"createNode":       `mutation createNode(id: ` + id + `, nodeType: "bff", address: "10.0.0.9:50062", keys: ` + falsely + `)`,
			"a bare insert":    `insert("v1:cluster:node", id=` + id + `, payload={"nodeType": "bff", "health": "healthy", "keys": ` + falsely + `})`,
		}
	}
	for _, role := range []auth.Role{auth.RoleWriter, auth.RoleDeveloper, auth.RoleAdmin} {
		person := "v1:identity:user:held-keys-" + string(role)
		signedIn := auth.ContextWithAccess(auth.ContextWithUserActor(ctx, person), &auth.AccessContext{UserId: person, Role: role})
		for of, id := range map[string]string{"a node's record": nodeID, "a record of a node there is not": madeUpID} {
			for what, statement := range statements(id) {
				_, err := engine.Execute(signedIn, statement)
				if err == nil || !strings.HasPrefix(err.Error(), "row-authz: ") {
					t.Errorf("%s writes %s with %s: got %v, want the refusal of the record's own rule", role, of, what, err)
				}
			}
		}
		require.Equal(t, 1, versionsOf(t, db, rowID), "%s: the node's record has another version", role)
		require.Equal(t, said, keys(rowID), "%s changed what the node says", role)
		require.Zero(t, versionsOf(t, db, madeUpRowID), "%s made a record of a node there is not", role)
	}

	// The same statements, from the deployment.
	for what, statement := range statements(nodeID) {
		before := versionsOf(t, db, rowID)
		_, err := engine.Execute(systemWriteContext(ctx), statement)
		require.NoError(t, err, "%s is not written as it has to be, so its refusals prove nothing", what)
		require.Equal(t, before+1, versionsOf(t, db, rowID), what)
		require.Equal(t, "0123456789ab", keys(rowID).(map[string]any)["seals"], what)
	}
	require.NoError(t, writer.refresh(ctx))
	require.Equal(t, said, keys(rowID), "the node's own heartbeat does not put its keys right")
}

// heldKeysEngine is an engine with the shipped declarations on the test
// database, and the database.
func heldKeysEngine(t *testing.T) (*bun.DB, *memqlengine.MemQLEngine) {
	t.Helper()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(t.Context()); err != nil {
		dbtest.Unreachable(t, "held keys", dbtest.DSN(), err)
		return nil, nil
	}
	_, err := memqlengine.LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	engine, err := memqlengine.New(db)
	require.NoError(t, err)
	engine.Logger = testLogger()
	require.NoError(t, engine.Init(memorynodes.DefaultRegistry()))
	return db, engine
}

// heldKeysNode is the id of a node nobody has seen, and its record's, which goes
// when the test ends, and every other that begins with it.
func heldKeysNode(t *testing.T, db *bun.DB) (nodeID, rowID string) {
	t.Helper()
	nodeID = fmt.Sprintf("held-keys-%d", time.Now().UnixNano())
	rowID = "v1:cluster:node:" + nodeID
	t.Cleanup(func() {
		_, _ = db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).
			Where("concept = ?", "v1:cluster:node").Where("starts_with(id, ?)", rowID).Exec(context.Background())
	})
	return nodeID, rowID
}

// versionsOf is how many versions a record has.
func versionsOf(t *testing.T, db *bun.DB, rowID string) int {
	t.Helper()
	n, err := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).
		Where("concept = ?", "v1:cluster:node").Where("id = ?", rowID).Count(t.Context())
	require.NoError(t, err)
	return int(n)
}
