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
	"github.com/MemQL/Engine/component/memql"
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
	w.change(w.member, `{primaryEmail: "holds@example.test"}`)
	setting := memorynodes.MemoryNode{ID: "v1:platform:globalVariable:WRITE_TO", Concept: "v1:platform:globalVariable", Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), CreatedBy: "test",
		Schema: json.RawMessage(`{}`), Payload: json.RawMessage(`{"name": "WRITE_TO", "value": "Holds@example.test"}`)}
	_, err := accessEngineState.db.NewInsert().Model(&setting).Exec(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := accessEngineState.db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where("id = ?", setting.ID).Exec(context.Background())
		require.NoError(t, err)
	})
	check := w.asks(w.manager, "personRemoveCheck", user(w.member))
	require.Equal(t, []any{map[string]any{"kind": "v1:platform:globalVariable", "id": "WRITE_TO"}}, check["settings"])
	require.Equal(t, []any{true, w.member, "member", []any{map[string]any{"roleId": post, "name": "Post"}}, float64(7), float64(30), []any{}, []any{}},
		[]any{check["ok"], check["userId"], check["place"], check["roles"], check["daysToKeep"], check["daysToBringBack"], check["goesOn"], check["broughtIn"]})
	require.Equal(t, []any{map[string]any{"permission": stamp, "app": "letters", "says": "Buy stamps"}}, check["permissions"])

	remove := with(user(w.member), "revision", check["revision"])
	_, err = w.ask(w.as(w.manager, map[string]any{"class": "assistant"}), called("personRemove", remove))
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
	require.Equal(t, []any{map[string]any{"waits": false, "since": "", "why": ""}, false}, []any{list["erasing"], is["beingErased"]})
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

// Whom a Manager brought in: an empty list keeps nobody, and none at all decides nothing.
func TestAPageSaysWhoStaysAfterAManager(t *testing.T) {
	w := newOrganization(t)
	w.has(w.member, post)
	w.has(w.other, post)
	for _, person := range []string{w.member, w.other} {
		w.change(person, `{place: "member", broughtInBy: "`+w.second+`"}`)
	}
	args := func(more map[string]any) map[string]any {
		more["userId"] = w.second
		more["revision"] = w.asks(w.owner, "personRemoveCheck", map[string]any{"userId": w.second})["revision"]
		return more
	}
	require.Equal(t, "removal_keep_invalid", w.asks(w.owner, "personRemove", args(map[string]any{"keep": []any{1}}))["code"])
	done := w.asks(w.owner, "personRemove", args(map[string]any{}))
	require.Len(t, done["broughtIn"], 2)
	leaving := w.asks(w.manager, "peopleRemoved", nil)["leaving"].([]any)
	require.Len(t, leaving, 2)
	require.NotEmpty(t, leaving[0].(map[string]any)["leavesAt"])
	require.Equal(t, "keep_not_yours", w.asks(w.manager, "peopleKeep", map[string]any{"userIds": []string{w.member}})["code"])
	require.Equal(t, true, w.asks(w.owner, "peopleKeep", map[string]any{"userIds": []string{w.member}})["ok"])
	require.Len(t, w.asks(w.manager, "peopleRemoved", nil)["leaving"], 1)

	// Another Manager, and nobody stays.
	w.change(w.member, `{broughtInBy: "`+w.manager+`"}`)
	check := w.asks(w.owner, "personRemoveCheck", map[string]any{"userId": w.manager})
	w.asks(w.owner, "personRemove", map[string]any{"userId": w.manager, "keep": []string{}, "revision": check["revision"]})
	is, err := w.eng.PersonsTicks(t.Context(), w.member)
	require.NoError(t, err)
	require.Equal(t, memql.TickedPerson{ID: w.member, Name: is.Name, Known: true, BroughtIn: w.manager}, is)
}

// Erasing waits, and the Owner lets it go on with what the page showed.
func TestAPageShowsThatErasingWaits(t *testing.T) {
	w := newOrganization(t)
	_, err := accessEngineState.db.ExecContext(t.Context(), `INSERT INTO erasing_waits (since, why) VALUES (now(), 'Why.')`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := accessEngineState.db.ExecContext(context.Background(), `DELETE FROM erasing_waits`)
		require.NoError(t, err)
	})
	erasing := w.asks(w.manager, "peopleRemoved", nil)["erasing"].(map[string]any)
	require.Equal(t, []any{true, "Why."}, []any{erasing["waits"], erasing["why"]})
	since := map[string]any{"since": erasing["since"]}
	require.Equal(t, "erasing_not_yours", w.asks(w.manager, "erasingGoOn", since)["code"])
	_, err = w.ask(w.as(w.owner, map[string]any{"class": "assistant"}), called("erasingGoOn", since))
	require.ErrorContains(t, err, componentAuth.PersonSessionRequired)
	require.Equal(t, true, w.asks(w.owner, "erasingGoOn", since)["ok"])
	require.Equal(t, false, w.asks(w.owner, "peopleRemoved", nil)["erasing"].(map[string]any)["waits"])
}
