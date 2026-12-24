package steps

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
)

// operatorPlacer stands in for the integration whose operation puts an operator into the
// organization's group. It says which automation asked for whom.
type operatorPlacer chan string

func (operatorPlacer) IntegrationName() string { return "groups" }

func (asked operatorPlacer) Capabilities() []memql.IntegrationCapability {
	return []memql.IntegrationCapability{{
		Name: "groupEnsureOperatorMembership",
		Handler: func(ctx context.Context, args map[string]any, _ int) ([]concept.MemoryNode, error) {
			ac, _ := auth.AccessFromContext(ctx)
			asked <- fmt.Sprintf("%s for %v", strings.TrimPrefix(ac.UserId, "system:automation:"), args["userId"])
			return nil, nil
		},
	}}
}

// WHOEVER BECOMES AN OPERATOR IS PUT INTO THE ORGANIZATION'S GROUP WHILE THE NODE RUNS,
// and does not wait for its next start. One automation hears of every version of a
// person, a new person's first among them, and one hears of every change. Both ask the
// operation that reads the person's role and writes them into the group.
func TestANodeThatRunsAsksForEveryNewOperator(t *testing.T) {
	asked := make(operatorPlacer, 16)
	s := startDeletionSweep(t, func(eng *memql.MemQLEngine, bus *events.Bus) {
		eng.SetEventBus(bus)
		require.NoError(t, eng.RegisterIntegration(asked))
	})
	user := fmt.Sprintf("operator-%d", time.Now().UnixNano())
	asks := func(automations ...string) {
		t.Helper()
		var want, are []string
		for _, name := range automations {
			want = append(want, name+" for v1:identity:user:"+user)
			select {
			case is := <-asked:
				are = append(are, is)
			case <-time.After(10 * time.Second):
			}
		}
		require.ElementsMatch(t, want, are)
	}

	s.call(t, "createUser", map[string]any{"userId": user, "displayName": "Operator", "primaryEmail": user + "@example.test", "role": "admin"})
	asks("ensureNewOperatorOrganization")
	s.call(t, "updateUser", map[string]any{"userId": user, "payload": map[string]any{"role": "developer"}})
	asks("ensureNewOperatorOrganization", "ensureUpdatedOperatorOrganization")
	select {
	case is := <-asked:
		t.Errorf("asked once more: %s", is)
	case <-time.After(100 * time.Millisecond):
	}
}
