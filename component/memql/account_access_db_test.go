package memql

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

func hierarchyCall(t *testing.T, e *MemQLEngine, user string, role auth.Role, account string, change map[string]any) (map[string]any, error) {
	t.Helper()
	args := map[string]any{"accountId": account}
	name := "accountAccess"
	if change != nil {
		name = "accountAccessUpdate"
		for key, value := range change {
			args[key] = value
		}
	}
	parts := []string{}
	for key, value := range args {
		raw, err := json.Marshal(value)
		require.NoError(t, err)
		parts = append(parts, key+": "+string(raw))
	}
	res, err := e.Execute(rankActorCtx(user, role), fmt.Sprintf("builtin %s(%s)", name, strings.Join(parts, ", ")))
	if err != nil {
		return nil, err
	}
	rows := MaterializeRows(res)
	require.Len(t, rows, 1)
	if payload, ok := rows[0]["payload"].(map[string]any); ok {
		return payload, nil
	}
	return rows[0], nil
}
