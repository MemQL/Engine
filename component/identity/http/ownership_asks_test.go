package http

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/memql"
)

// Whoever becomes the Manager, and whoever offers the place, reads which permissions end.
func TestThePermissionsThatEndAreSaid(t *testing.T) {
	auth.RegisterPermissions("shop", auth.Core,
		auth.Permission{ID: "see", Says: "See the orders", For: auth.ForTeam, Money: auth.NotMoney, Opens: []auth.VerbResource{{Verb: "read", Resource: "app:shop"}}},
		auth.Permission{ID: "pay", Says: "Pay a bill", For: auth.ForTeam, Money: auth.IsMoney, Opens: []auth.VerbResource{{Verb: "read", Resource: "app:till"}}})
	t.Cleanup(func() { auth.UnregisterPermissions("shop") })
	var out managerAnswer
	out.saysWhatEnds(memql.ManagerOffer{Person: memql.TickedPerson{Ticks: []string{"gone/do", "shop/pay", "shop/see"}}})
	require.Equal(t, []string{"gone/do", "shop/pay", "shop/see"}, out.Permissions)
	said, err := json.Marshal(out.PermissionsEnd)
	require.NoError(t, err)
	require.JSONEq(t, `[{"says": "gone/do, of an app that is not here", "money": false},
		{"says": "Pay a bill", "money": true},
		{"says": "See the orders", "money": false}]`, string(said))
}

// Whoever may take somebody off the team reads for how long they can be brought back, and when
// their data is erased where that is done.
func TestWhoMayRemoveReadsTheDays(t *testing.T) {
	for setting, erased := range map[string]int{"on": 30, "off": 0} {
		t.Setenv(memql.ErasingEnv, setting)
		var asks handOverAnswer
		asks.asks(memql.HandOver{})
		require.Equal(t, daysAfterRemoval{DaysToBringBack: 30, ErasedAfterDays: erased}, asks.daysAfterRemoval, setting)
	}
}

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
