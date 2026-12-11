package automations

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/events"
)

// recordingClaimer captures what the executor passes and returns a fixed
// verdict, so we can assert the executor consults the guard with the right
// (automation, dedup-key) and honours its decision.
type recordingClaimer struct {
	result        bool
	calls         int
	gotAutomation string
	gotKey        string
}

func (r *recordingClaimer) Claim(_ context.Context, automation, key string) bool {
	r.calls++
	r.gotAutomation = automation
	r.gotKey = key
	return r.result
}

// TestExecutor_ClusterGuardSkipsCrossReplicaDuplicate is the #561 integration
// at the executor layer: when the cluster guard reports the (automation,
// event) is already claimed by another replica, the event executor SKIPS --
// it does not run the automation a second time.
func TestExecutor_ClusterGuardSkipsCrossReplicaDuplicate(t *testing.T) {
	guard := &recordingClaimer{result: false} // "another replica already owns it"
	e := NewExecutor(ExecutorOptions{
		ChainTrackingEnabled:    true,
		ClusterGuard:            guard,
		MaxConcurrentExecutions: 1,
	})

	automation := &Automation{Name: "onAuthSessionCreated"}
	event := &events.Event{
		Topic:   "graph.node.created._system.v1:identity:authSession",
		Payload: map[string]any{"id": "v1:identity:authSession:abc"},
	}

	exec, err := e.ExecuteWithEvent(context.Background(), automation, "event:authSession.created", event)
	require.NoError(t, err)
	assert.Equal(t, "skipped", exec.Status)
	assert.Contains(t, exec.Error, "cluster guard")
	assert.Empty(t, e.executionTracker.counts, "cross-replica duplicates must not inflate storm warnings")

	assert.Equal(t, 1, guard.calls, "the guard must be consulted exactly once")
	assert.Equal(t, "onAuthSessionCreated", guard.gotAutomation)
	assert.NotEmpty(t, guard.gotKey, "the InitialChainHead must be passed as the dedup key")
}
