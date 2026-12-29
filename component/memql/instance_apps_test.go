package memql

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

func TestTheAppOfAKind(t *testing.T) {
	registerPack(t, "stall", map[string]string{"concepts.memql": ""})
	registerPack(t, "hall", map[string]string{"concepts.memql": ""})
	RegisterShownBy("v1:stall:sale", "stall/see", "till/see")
	RegisterOrganizationOwned("v1:stall:sale", "app:somewhere")
	RegisterOrganizationOwned("v1:stall:price", "app:prices")
	auth.RegisterAppFolder("market", "stall")
	t.Cleanup(func() {
		UnregisterShown("v1:stall:sale")
		UnregisterOrganizationOwned("v1:stall:sale")
		UnregisterOrganizationOwned("v1:stall:price")
		auth.UnregisterAppFolder("stall")
	})
	for kind, apps := range map[string][]string{
		"v1:stall:sale":       {"stall", "till"}, // what shows it
		"v1:stall:price":      {"prices"},        // the right that it is filed under
		"v1:stall:shelf":      {"market"},        // its folder
		"v1:hall:door":        {"hall"},
		"v1:elsewhere:door":   nil, // no folder that the program was built with
		"v1:identity:user":    nil, // the engine's own
		"v1:accounts:account": nil,
		"myPermissions":       nil, // what a builtin makes up
	} {
		assert.Equal(t, apps, appsOfKind(kind), kind)
	}
}

// A node with a licensor starts only if every app that it was built with has said whether it is
// core, by license or its own, and those by license in which bundle they are.
func TestANodeWithALicensorKnowsEveryApp(t *testing.T) {
	registerPack(t, "stall", map[string]string{"concepts.memql": ""})
	refused := func(what string) {
		t.Helper()
		require.ErrorContains(t, CheckLicensedApps(), what)
	}
	refused("stall")
	see := auth.Permission{ID: "see", Says: "See it", For: auth.ForEverybody, Money: auth.NotMoney, Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:market"}}}
	auth.RegisterPermissions("market", auth.Licensed, see)
	t.Cleanup(func() { auth.UnregisterPermissions("market") })
	refused("stall")
	refused("market is by license, and in no bundle")
	auth.RegisterAppFolder("market", "stall")
	t.Cleanup(func() { auth.UnregisterAppFolder("stall") })
	auth.RegisterBundle("trade", "market")
	t.Cleanup(func() { auth.UnregisterBundle("trade") })
	require.NoError(t, CheckLicensedApps())

	RegisterOrganizationOwned("v1:stall:thing", "app:somewhere")
	refused("app:somewhere")
	UnregisterOrganizationOwned("v1:stall:thing")
	auth.RegisterBundle("trade", "nobody")
	refused("nobody")
	auth.UnregisterBundle("trade")
	auth.RegisterBundle("trade", "market", "settings")
	refused("settings")
	see.Opens = []auth.VerbResource{{Verb: auth.VerbExecute, Resource: "app:market"}} // another verb, which is no right of the first
	auth.RegisterPermissions("bazaar", auth.Own, see)
	t.Cleanup(func() { auth.UnregisterPermissions("bazaar") })
	refused("app:market is of bazaar and of market")
}
