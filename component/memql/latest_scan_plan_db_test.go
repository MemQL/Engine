package memql

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func latestPlanOutputsPayload(plan map[string]any) bool {
	output, _ := plan["Output"].([]any)
	for _, field := range output {
		name, _ := field.(string)
		if strings.HasSuffix(name, ".payload") || strings.HasSuffix(name, ".schema") || name == "payload" || name == "schema" {
			return true
		}
	}
	return false
}

func TestLatestPlanDistinguishesKeysFromPayloads(t *testing.T) {
	for _, node := range []string{"Index Scan", "Bitmap Heap Scan", "Seq Scan"} {
		require.False(t, latestPlanOutputsPayload(map[string]any{"Node Type": node, "Output": []any{"chunk.id", `chunk."createdAt"`}}))
		require.True(t, latestPlanOutputsPayload(map[string]any{"Node Type": node, "Output": []any{"chunk.id", "chunk.payload"}}))
		require.True(t, latestPlanOutputsPayload(map[string]any{"Node Type": node, "Output": []any{"chunk.schema"}}))
	}
}
