package http

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/memql"
)

// Whoever accepts is told that the Manager is suspended, and what goes on through whom.
func TestWhoeverAcceptsIsToldOfEachPerson(t *testing.T) {
	var out handOverAnswer
	out.asks(memql.HandOver{
		Former: memql.TickedPerson{ID: "a", Name: "A"}, Manager: memql.TickedPerson{ID: "b", Name: "B", Suspended: true},
		GoesOn: map[string][]memql.GoesOn{"b": {{App: "first", Kind: "website", ID: "w"}}},
	})
	said, err := json.Marshal([]any{out.Former, out.Manager})
	require.NoError(t, err)
	require.JSONEq(t, `[{"userId": "a", "name": "A"},
		{"userId": "b", "name": "B", "suspended": true, "goesOn": [{"app": "first", "kind": "website", "id": "w", "name": "", "says": ""}]}]`, string(said))
}
