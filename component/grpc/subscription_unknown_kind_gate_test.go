package memql

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/metrics"
)

// laterKind is a kind of a release another node of the instance runs and this one
// does not. The changes of the cluster's own kinds go to every node, by the one rule
// for all of them.
const laterKind = "v1:cluster:laterrecord"

// everyListener is a stream of each role, and one whose person is not known yet.
func everyListener() map[string]*auth.AccessContext {
	who := map[string]*auth.AccessContext{"nobody yet": nil}
	for _, role := range []auth.Role{auth.RoleOwner, auth.RoleDeveloper, auth.RoleAdmin, auth.RoleWriter, auth.RoleReader} {
		who["the "+string(role)] = &auth.AccessContext{UserId: "user-a", Role: role}
	}
	return who
}

// A row that another node wrote, of a kind this one does not know, is told to nobody
// here: a statement over the kind is refused for everybody on this node.
func TestARowOfAKindOnlyAnotherNodeKnowsIsToldToNobody(t *testing.T) {
	carried := forwardAcrossMesh(t, graphEvent(laterKind, laterKind+":one", map[string]any{"ownerUserId": "user-a", "text": "about it"}), "node-1")
	for name, access := range everyListener() {
		t.Run(name, func(t *testing.T) {
			before := metrics.SubscriptionRowsDeniedValue(laterKind)
			s, rec := subscribedSession(t, access)
			s.handleBusEvent(carried)
			require.Empty(t, notificationsOf(t, rec))
			require.Greater(t, metrics.SubscriptionRowsDeniedValue(laterKind), before, "an operator cannot see that it was dropped")
		})
	}
}

// A row's event that does not name its kind is told to nobody: there is no saying
// who reads the row. The owner is not told either, who would be told of an event that
// is no row. The bus it was published on has said so in the node's log (component/events),
// so no stream warns of it once more, and none writes down what the row holds.
func TestARowsEventThatNamesNoKindIsToldToNobody(t *testing.T) {
	const row = "about it"
	for what, says := range map[string]map[string]any{
		"no kind":                {"id": "one", "text": row, "payload": map[string]any{"text": row}},
		"an empty one":           {"id": "one", "concept": " ", "text": row},
		"one that is not a name": {"id": "one", "concept": map[string]any{"name": fanoutUndeclaredConcept}, "text": row},
		"nothing at all":         nil,
	} {
		for _, topic := range []string{events.TopicNodeUpdated(fanoutUndeclaredConcept), events.TopicNodeUpdated("")} {
			for name, access := range everyListener() {
				t.Run(what+", "+topic+", "+name, func(t *testing.T) {
					fanoutFixtures(t)
					s, rec := subscribedSession(t, access)
					log := &logLines{}
					s.logger = log.logger()
					s.subscriptions.Store("sub-2", &subscriptionInfo{patterns: []string{"#"}})
					s.handleBusEvent(events.NewEvent(topic, events.KindNodeUpdated, says))
					require.Empty(t, notificationsOf(t, rec))

					require.NotContains(t, log.text(), `"level":"WARN"`)
					require.NotContains(t, log.text(), row, "a row was written into the log")
				})
			}
		}
	}
}
