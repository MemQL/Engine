package rbac

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// newOrganization is a newRoleWorld with the row of the organization that everybody is in.
func newOrganization(t *testing.T) *tickWorld {
	t.Helper()
	w := newRoleWorld(t)
	row := memorynodes.MemoryNode{ID: "v1:accounts:account:self", Concept: "v1:accounts:account", Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), CreatedBy: "test",
		Schema: json.RawMessage(`{}`), Payload: json.RawMessage(`{"name": "Ours", "status": "active", "domainStatus": "unverified", "ownerUserId": "v1:identity:user:` + w.owner + `"}`)}
	_, err := accessEngineState.db.NewInsert().Model(&row).Exec(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := accessEngineState.db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).
			Where("concept IN (?)", bun.In([]string{"v1:accounts:account", "v1:identity:groupMembership"})).Exec(context.Background())
		require.NoError(t, err)
	})
	return w
}

// The builtins, from the check to the return, as a page calls them.
func TestAPageRemovesSomebodyAndBringsThemBack(t *testing.T) {
	w := newOrganization(t)
	w.has(w.member, post)
	w.saves(w.owner, w.member, []string{stamp}, stamp)
	user := func(person string) map[string]any { return map[string]any{"userId": "v1:identity:user:" + person} }
	check := w.asks(w.manager, "personRemoveCheck", user(w.member))
	require.Equal(t, []any{true, w.member, "member", []any{map[string]any{"roleId": post, "name": "Post"}}, float64(7), float64(30), []any{}, []any{}},
		[]any{check["ok"], check["userId"], check["place"], check["roles"], check["daysToKeep"], check["daysToBringBack"], check["goesOn"], check["broughtIn"]})
	require.Equal(t, []any{map[string]any{"permission": stamp, "app": "letters", "says": "Buy stamps"}}, check["permissions"])

	remove := with(user(w.member), "revision", check["revision"])
	_, err := w.ask(w.as(w.manager, map[string]any{"class": "assistant"}), called("personRemove", remove))
	require.ErrorContains(t, err, componentAuth.PersonSessionRequired)
	refused := w.asks(w.manager, "personRemove", with(remove, "revision", "another"))
	require.Equal(t, []any{false, "roles_look_again"}, []any{refused["ok"], refused["code"]})
	_, err = w.ask(w.as(w.other, nil), called("personRemove", remove))
	require.Error(t, err)
	done := w.asks(w.manager, "personRemove", remove)
	require.Equal(t, []any{true, nil}, []any{done["ok"], done["revision"]})

	list := w.asks(w.manager, "peopleRemoved", nil)
	people := list["people"].([]any)
	require.Len(t, people, 1)
	is := people[0].(map[string]any)
	require.Equal(t, []any{w.member, "member", false, check["roles"], check["permissions"]}, []any{is["userId"], is["place"], is["left"], is["roles"], is["permissions"]})
	require.NotEmpty(t, is["address"])
	require.NotEmpty(t, is["erasedAt"])

	back := with(with(user(w.member), "revision", is["revision"]), "roleIds", []string{post})
	require.Equal(t, "role_missing", w.asks(w.manager, "personBringBack", with(back, "roleIds", []string{}))["code"])
	answer := w.asks(w.manager, "personBringBack", back)
	require.Equal(t, []any{true, check["roles"]}, []any{answer["ok"], answer["roles"]})
	require.Empty(t, w.ticks(w.member))
	require.Empty(t, w.asks(w.owner, "peopleRemoved", nil)["people"])
}

// A page removes no Manager. It says who goes with one who is gone, unless the Owner keeps them.
func TestAPageSaysWhoStaysAfterAManager(t *testing.T) {
	w := newOrganization(t)
	w.has(w.member, post)
	w.has(w.other, post)
	for _, person := range []string{w.member, w.other} {
		w.change(person, `{place: "member", broughtInBy: "`+w.second+`", leavesAt: "`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"}`)
	}
	removes := map[string]any{"userId": w.second, "revision": "any", "keep": []any{1}}
	require.Equal(t, "removal_keep_invalid", w.asks(w.owner, "personRemove", removes)["code"])
	delete(removes, "keep")
	require.Equal(t, "removal_by_passkey", w.asks(w.owner, "personRemove", removes)["code"])
	require.Equal(t, "removal_by_passkey", w.asks(w.owner, "personRemoveCheck", map[string]any{"userId": w.second})["code"])
	leaving := w.asks(w.manager, "peopleRemoved", nil)["leaving"].([]any)
	require.Len(t, leaving, 2)
	require.NotEmpty(t, leaving[0].(map[string]any)["leavesAt"])
	require.Equal(t, "keep_not_yours", w.asks(w.manager, "peopleKeep", map[string]any{"userIds": []string{w.member}})["code"])
	require.Equal(t, true, w.asks(w.owner, "peopleKeep", map[string]any{"userIds": []string{w.member}})["ok"])
	require.Len(t, w.asks(w.manager, "peopleRemoved", nil)["leaving"], 1)
}
