package rbac

import (
	"testing"

	"github.com/stretchr/testify/assert"

	componentAuth "github.com/MemQL/Engine/component/auth"
)

// noBundle is a license that names nothing.
type noBundle struct{}

func (noBundle) Names(string) bool { return false }
func (noBundle) Settled() bool     { return true }

// Roles and ticks wait for an app that the instance has not now, so what a change does to them is
// judged as if it had the app: a Manager turns no money on or off meanwhile, gives what they give
// otherwise, and everybody who changes something is told what changes.
func TestTheRolesOfAClosedAppAreJudgedAsIfItWasThere(t *testing.T) {
	w := newRoleWorld(t)
	for _, app := range componentAuth.Permissions() {
		if app.App == "letters" {
			componentAuth.UnregisterPermissions("letters")
			componentAuth.RegisterPermissions("letters", componentAuth.Licensed, app.Permissions...)
		}
	}
	componentAuth.RegisterBundle("post", "letters")
	t.Cleanup(func() { componentAuth.UnregisterBundle("post") })
	componentAuth.RegisterPermissions("parcels", componentAuth.Core, componentAuth.Permission{ID: "see", Says: "See the parcels", For: componentAuth.ForTeam,
		Money: componentAuth.NotMoney, Opens: []componentAuth.VerbResource{{Verb: "read", Resource: "app:parcels"}}})
	t.Cleanup(func() { componentAuth.UnregisterPermissions("parcels") })
	seer, packer := w.makes(w.owner, "Seer", see), w.makes(w.owner, "Packer", "parcels/see")
	w.gives(w.owner, w.member, seer)
	w.saves(w.owner, w.member, []string{stamp}, stamp)
	w.gives(w.owner, w.other, packer)
	w.exec(`insert("v1:rbac:tick", id="` + componentAuth.TickRowID(w.other, stamp) + `", payload={"userId": "` + w.other + `", "permission": "` + stamp + `", "givenBy": "` + w.owner + `", "active": true})`)

	t.Cleanup(componentAuth.SetInstanceLicense(noBundle{}, false))
	assert.Empty(t, w.holds(w.member), "the app is closed")

	w.refusesToGive("role_moves_money", w.manager, w.member, packer)
	w.refusesRole("role_moves_money", w.manager, "save", map[string]any{"roleId": seer, "name": "Seer", "permissions": []string{"parcels/see"}})
	w.refusesToGive("role_moves_money", w.manager, w.other, packer, seer)
	assert.Contains(t, w.refuses("permission_owner_only", w.manager, w.other, see), "“Buy stamps”")

	told := w.asks(w.owner, "personRolesCheck", map[string]any{"userId": w.member, "roleIds": []string{packer}})
	assert.Equal(t, []string{see, stamp}, each(told["loses"], "permission"))
	assert.Equal(t, []string{stamp}, each(told["ends"], "permission"))
	// Each says that the instance does not have its app, or that it has, and the answer what that means.
	for what, want := range map[string][]string{"gains": {"true"}, "loses": {"false", "false"}, "ends": {"false"}} {
		assert.Equal(t, want, each(told[what], "here"), what)
	}
	assert.Empty(t, told["message"], "what is taken away does not come back with its app")
	assert.Empty(t, w.asks(w.owner, "personPermissionsCheck", map[string]any{"userId": w.member, "permissions": []string{see}})["message"])
	assert.Equal(t, countsWithItsApp, w.asks(w.owner, "personRolesCheck", map[string]any{"userId": w.other, "roleIds": []string{packer, seer}})["message"])
	assert.Equal(t, countsWithItsApp, w.asks(w.owner, "personPermissionsCheck", map[string]any{"userId": w.other, "permissions": []string{stamp, see}})["message"])
	for _, call := range []string{"personPermissions", "permissionsOffered"} {
		here := map[any]any{}
		for _, app := range w.asks(w.owner, call, map[string]any{"userId": w.member})["apps"].([]any) {
			here[app.(map[string]any)["app"]] = app.(map[string]any)["here"]
		}
		assert.Equal(t, []any{false, true}, []any{here["letters"], here["parcels"]}, call)
	}
	assert.Empty(t, w.asks(w.owner, "personRolesCheck", map[string]any{"userId": w.other, "roleIds": []string{packer}})["message"], "nothing changes")
	w.makes(w.manager, "Sender", see, send) // a Manager has it, as soon as it is there
}
