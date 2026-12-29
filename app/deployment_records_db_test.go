package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/events"
)

// WHO READS WHAT A DEPLOYMENT IS MADE OF.
//
// The deployment's own row, its nodes and where they listen, the node types and
// the trail of starts and stops are read from admin up, and a query for them
// says so to anybody else. What the automations do is told to whoever holds the
// capability for it, and a role holds that one at any rank.
func TestWhoReadsWhatADeploymentIsMadeOf(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	made, _ := decided(t, n.owner.overTheStream(t, `builtin roleCreate(slug: "watcher", name: "Watcher", rank: 60, `+
		`grants: [{verb: "read", resource: "data"}, {verb: "read", resource: "app:cluster/automations"}])`))
	require.True(t, made)
	require.NoError(t, n.app.engine.ReloadCapabilityCatalog(context.Background()))
	everybody := append(n.everyone(), n.someone(t, "watcher"))

	const name = "read-from-admin-up" // the id of each row and a value it holds
	for kind, row := range map[string]map[string]any{
		"v1:cluster:cluster":    {"name": name},
		"v1:cluster:node":       {"nodeType": "bff", "address": name + ":9090", "health": "healthy", "lastSeen": aTime, "deploymentId": name},
		"v1:cluster:nodeType":   {"name": "bff", "image": name},
		"v1:cluster:spawnEvent": {"nodeId": name, "nodeType": "bff", "action": "spawned"},
	} {
		_, err := n.app.engine.Execute(standingWriter(), bareInsert(t, kind, name, row))
		require.NoError(t, err)
	}
	for _, statement := range []string{
		`concept==v1:cluster:cluster`, `query existingCluster()`,
		`concept==v1:cluster:node`, `query clusterNodes()`, `query staleClusterNodes()`,
		`query nodesForDeployment(deploymentId: "` + name + `")`, `query nodesNotInDeployment(deploymentId: "another")`,
		`concept==v1:cluster:nodeType`, `query clusterNodeTypes()`,
		`concept==v1:cluster:spawnEvent`, `query clusterSpawnEvents()`,
	} {
		t.Run(statement, func(t *testing.T) {
			for _, p := range everybody {
				for _, got := range p.everyRoute(t, statement) {
					switch {
					case p.role == "owner" || p.role == "developer" || p.role == "admin":
						assert.Contains(t, got.text, name, "the %s over %s: %s", p.role, got.route, got.refused)
					case strings.HasPrefix(statement, "query "):
						assert.Regexp(t, rankRefused, got.refused, "the %s over %s", p.role, got.route)
					default:
						assert.Empty(t, got.refused, "the %s over %s", p.role, got.route)
						assert.Empty(t, got.rows, "the %s over %s", p.role, got.route)
						assert.NotContains(t, got.text, name, "the %s over %s", p.role, got.route)
					}
				}
			}
		})
	}
	t.Run("the automations", func(t *testing.T) {
		for _, p := range everybody {
			for _, got := range p.everyRoute(t, `builtin automationGraph()`) {
				switch p.role {
				case "writer", "reader":
					assert.Contains(t, got.refused, "app:cluster/automations", "the %s over %s", p.role, got.route)
				default:
					assert.Contains(t, got.text, "bootstrapCluster", "the %s over %s: %s", p.role, got.route, got.refused)
				}
			}
		}
	})
}

// The deployment keeps these records itself, whoever is signed in: a node that
// starts finds the deployment's row and does not write it again, and one that
// left without a word is marked as stopped.
func TestTheDeploymentKeepsItsOwnRecords(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	_, api, _ := startAPINode(t, ctx, "a node that keeps the deployment's records")
	n := &ruleNode{replica: api}
	run := func(automation string, event *events.Event) {
		t.Helper()
		done, err := n.app.automationScheduler.TriggerAutomationWithEvent(ctx, automation, event)
		require.NoError(t, err)
		require.Equal(t, "completed", done.Status, "%s: %s", automation, done.Error)
	}

	const deployment, nodes = "v1:cluster:cluster", "v1:cluster:node"
	first := waitForStartupRow(t, ctx, n.db, deployment, "self")
	run("bootstrapCluster", &events.Event{Topic: events.TopicSystemStartup, Kind: events.KindSystemStartup, Payload: map[string]any{
		"node": map[string]any{"id": "started-later", "type": "bff", "address": "started-later:9090", "version": "a later one"},
	}})
	assert.EqualValues(t, 1, n.versionsOf(t, deployment), "a later start wrote the deployment's row again")
	assert.Equal(t, first, n.stored(t, deployment)[deployment+":self"])

	seen := func(ago time.Duration) map[string]any {
		return map[string]any{"nodeType": "bff", "address": "seen:9090", "health": "healthy", "lastSeen": time.Now().UTC().Add(-ago).Format(time.RFC3339)}
	}
	for id, row := range map[string]map[string]any{"left": seen(2 * time.Hour), "here": seen(time.Minute)} {
		_, err := n.app.engine.Execute(standingWriter(), bareInsert(t, nodes, id, row))
		require.NoError(t, err)
	}
	run("pruneStaleClusterNodes", nil)
	assert.Equal(t, "stopped", n.stored(t, nodes)[nodes+":left"]["health"])
	assert.Equal(t, "healthy", n.stored(t, nodes)[nodes+":here"]["health"])
}
