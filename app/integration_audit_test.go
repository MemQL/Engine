package app

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// auditWarning is the message of the audit's one warning about builtins whose
// integration this binary does not register.
const auditWarning = "builtins declare integration executors this binary does not register"

// TestTheIntegrationAuditNamesExactlyTheProvidersThisBinaryLacks runs the
// integrations phase as a node does -- the engine's own domains loaded, every
// registered plug-in materialized -- and then the audit cluster.go runs after
// it. The audit refuses nothing, and its one warning names exactly the
// providers whose builtins the engine's DSL declares and this binary does not
// register, with the number of those builtins.
func TestTheIntegrationAuditNamesExactlyTheProvidersThisBinaryLacks(t *testing.T) {
	keepProcessState(t)
	concept.ReplaceAll(nil)
	t.Cleanup(func() {
		concept.ReplaceAll(nil)
		_, _ = memql.LoadUnifiedConcepts(nil)
	})
	_, skips, err := memql.LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips, memql.ConceptSkipsHeading(skips))

	eng, err := memql.New(nil)
	require.NoError(t, err)
	var warnings bytes.Buffer
	eng.Logger = slog.New(slog.NewJSONHandler(&warnings, &slog.HandlerOptions{Level: slog.LevelWarn}))
	require.NoError(t, eng.Init(concept.DefaultRegistry()))

	a := &App{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		engine: eng,
		overrides: Overrides{FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			t.Fatalf("the integrations phase stopped the node: %s %v", msg, args)
		}},
	}
	a.integrationsCore()
	require.NoError(t, eng.AuditIntegrationExecutors())

	var audit map[string]any
	for _, line := range strings.Split(strings.TrimSpace(warnings.String()), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) != nil {
			continue
		}
		if msg, _ := record["msg"].(string); strings.HasPrefix(msg, auditWarning) {
			require.Nil(t, audit, "the audit warned twice")
			audit = record
		}
	}
	require.NotNil(t, audit, "the audit did not warn; the warnings logged were:\n%s", warnings.String())
	require.Equal(t, "accounts, backgroundCapacity, retention, storageHealth", audit["integrations"], audit["detail"])
	require.EqualValues(t, 23, audit["builtins"], audit["detail"])
}
