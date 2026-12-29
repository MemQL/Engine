package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

const (
	see, send, stamp, refund, frank = "letters/see", "letters/send", "letters/stamp", "letters/refund", "letters/frank"
	post                            = "shipped-post"
)

// newRoleWorld is a tickWorld whose program brings the role "Post", which sees and sends, and
// names a permission of an app that is not there. The test's roles are gone after it.
func newRoleWorld(t *testing.T) *tickWorld {
	t.Helper()
	w := newTickWorld(t)
	componentAuth.RegisterTeamRole("post", "Post", see, send, "gone/pack")
	t.Cleanup(func() {
		componentAuth.UnregisterTeamRole("post")
		_, err := accessEngineState.db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).
			Where("concept IN (?)", bun.In([]string{"v1:rbac:permissionSet", "v1:rbac:personSet", "v1:identity:invitation"})).Exec(context.Background())
		require.NoError(t, err)
	})
	return w
}

// called renders a call of a builtin.
func called(name string, args map[string]any) string {
	var said []string
	for arg, value := range args {
		encoded, _ := json.Marshal(value)
		if text, ok := value.(string); ok {
			encoded = []byte(langparser.QuoteString(text))
		}
		said = append(said, arg+": "+string(encoded))
	}
	slices.Sort(said)
	return name + "(" + strings.Join(said, ", ") + ")"
}

// asks is the answer to a call in somebody's own session.
func (w *tickWorld) asks(by, name string, args map[string]any) map[string]any {
	w.t.Helper()
	answer, err := w.ask(w.as(by, nil), called(name, args))
	require.NoError(w.t, err)
	return answer
}

func with(args map[string]any, name string, value any) map[string]any {
	more := map[string]any{name: value}
	for arg, value := range args {
		if arg != name {
			more[arg] = value
		}
	}
	return more
}

// checks is what a change would do, and its revision.
func (w *tickWorld) checks(by, does string, args map[string]any) map[string]any {
	w.t.Helper()
	answer := w.asks(by, "roleCheck", with(args, "change", does))
	require.Equal(w.t, true, answer["ok"], "%v", answer)
	return answer
}

var savedWith = map[string]string{"save": "roleSave", "reset": "roleReset", "delete": "roleDelete"}

// does makes a change as somebody who has looked at it first. What it did is what they saw.
func (w *tickWorld) does(by, does string, args map[string]any) map[string]any {
	w.t.Helper()
	seen := w.checks(by, does, args)
	did := w.asks(by, savedWith[does], with(args, "revision", seen["revision"]))
	require.Equal(w.t, true, did["ok"], "%v", did)
	for _, what := range []string{"message", "sameAs", "people", "onlyThisRole", "invitations"} {
		assert.Equal(w.t, seen[what], did[what], what)
	}
	return did
}

// makes is a new role, and its id.
func (w *tickWorld) makes(by, name string, permissions ...string) string {
	w.t.Helper()
	return w.does(by, "save", map[string]any{"name": name, "permissions": permissions})["role"].(map[string]any)["roleId"].(string)
}

// roleRows is how many versions of roles, of who has them and of invitations are stored.
func (w *tickWorld) roleRows() int {
	w.t.Helper()
	n, err := accessEngineState.db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).
		Where("concept IN (?)", bun.In([]string{"v1:rbac:permissionSet", "v1:rbac:personSet", "v1:identity:invitation"})).Count(context.Background())
	require.NoError(w.t, err)
	return int(n)
}

// refusesRole expects a change to be refused with this code, in words, both when somebody asks
// what it would do and when they make it, and nothing to be written.
func (w *tickWorld) refusesRole(code, by, does string, args map[string]any) string {
	w.t.Helper()
	before := w.roleRows()
	seen := w.asks(by, "roleCheck", with(args, "change", does))
	did := w.asks(by, savedWith[does], with(args, "revision", "any"))
	assert.Equal(w.t, seen, did, "what is told before is what is told then")
	assert.Equal(w.t, []any{false, code}, []any{did["ok"], did["code"]}, "%v", did)
	message, _ := did["message"].(string)
	assert.NotEmpty(w.t, message)
	assert.NotContains(w.t, message, "letters/", "no name of a permission is in the words")
	assert.Equal(w.t, before, w.roleRows(), message)
	return message
}

func (w *tickWorld) revision(person string) string {
	w.t.Helper()
	revision, _ := w.asks(w.owner, "personPermissions", map[string]any{"userId": person})["rolesRevision"].(string)
	return revision
}

// gives makes somebody's roles these.
func (w *tickWorld) gives(by, person string, roles ...string) map[string]any {
	w.t.Helper()
	answer := w.asks(by, "personRolesSet", map[string]any{"userId": person, "roleIds": append([]string{}, roles...), "revision": w.revision(person)})
	require.Equal(w.t, true, answer["ok"], "%v", answer)
	require.ElementsMatch(w.t, roles, w.rolesOf(person))
	require.Equal(w.t, w.revision(person), answer["rolesRevision"], "the revision for the next change")
	return answer
}

func (w *tickWorld) refusesToGive(code, by, person string, roles ...string) string {
	w.t.Helper()
	before := w.roleRows()
	answer := w.asks(by, "personRolesSet", map[string]any{"userId": person, "roleIds": append([]string{}, roles...), "revision": w.revision(person)})
	assert.Equal(w.t, []any{false, code}, []any{answer["ok"], answer["code"]}, "%v", answer)
	assert.Equal(w.t, before, w.roleRows())
	message, _ := answer["message"].(string)
	assert.NotEmpty(w.t, message)
	return message
}

func (w *tickWorld) rolesOf(person string) []string {
	w.t.Helper()
	read, err := w.eng.PersonsTicks(context.Background(), person)
	require.NoError(w.t, err)
	ids := []string{}
	for _, role := range read.Roles {
		ids = append(ids, role.ID)
	}
	return ids
}

// holds is which of the team's permissions somebody holds.
func (w *tickWorld) holds(person string) []string {
	w.t.Helper()
	read, err := w.eng.PersonsTicks(context.Background(), person)
	require.NoError(w.t, err)
	held := []string{}
	for _, name := range []string{frank, refund, see, send, stamp} {
		if app, id, _ := strings.Cut(name, "/"); read.Standing.HoldsPermission(app, id) {
			held = append(held, name)
		}
	}
	return held
}

func (w *tickWorld) theRole(id string) map[string]any {
	w.t.Helper()
	for _, role := range w.asks(w.owner, "rolesList", nil)["roles"].([]any) {
		if role := role.(map[string]any); role["roleId"] == id {
			return role
		}
	}
	return nil
}

// each is one field of every entry of a list.
func each(list any, field string) []string {
	out := []string{}
	for _, one := range list.([]any) {
		out = append(out, fmt.Sprint(one.(map[string]any)[field]))
	}
	return out
}

// effects is who gains and loses what, by the start of their id.
func effects(answer map[string]any) map[string]string {
	out := map[string]string{}
	for _, one := range answer["people"].([]any) {
		person := one.(map[string]any)
		name, _, _ := strings.Cut(person["userId"].(string), "-")
		out[name] = fmt.Sprintf("+%s -%s", strings.Join(each(person["gains"], "permission"), " "), strings.Join(each(person["loses"], "permission"), " "))
	}
	return out
}

func (w *tickWorld) invites(id string, fields map[string]any) {
	w.t.Helper()
	payload := map[string]any{"active": true, "kind": "user", "status": "pending", "inviterId": w.owner, "inviteeEmail": id + "@example.test",
		"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)}
	for name, value := range fields {
		payload[name] = value
	}
	encoded, _ := json.Marshal(payload)
	w.exec(fmt.Sprintf(`insert("v1:identity:invitation", id=%q, payload=%s)`, id, encoded))
}

func (w *tickWorld) brings(id string) []any {
	w.t.Helper()
	var row memorynodes.MemoryNode
	require.NoError(w.t, accessEngineState.db.NewSelect().Model(&row).Where("concept = ?", "v1:identity:invitation").
		Where("id = ?", "v1:identity:invitation:"+id).OrderExpr(`"createdAt" DESC`).Limit(1).Scan(context.Background()))
	var payload map[string]any
	require.NoError(w.t, json.Unmarshal(row.Payload, &payload))
	roles, _ := payload["roleIds"].([]any)
	return roles
}

// WHO MAY DO WHAT. Everybody who may come, with every call about roles.
func TestWhoMakesAndGivesRoles(t *testing.T) {
	w := newRoleWorld(t)
	made := w.makes(w.owner, "Seer", see)
	w.gives(w.owner, w.member, made)
	w.gives(w.owner, w.other, made)
	callers := map[string]context.Context{
		"the Owner": w.as(w.owner, nil), "a Manager": w.as(w.manager, nil),
		"the Owner's token":        w.as(w.owner, map[string]any{"pat_id": "one"}),
		"the Owner's assistant":    w.as(w.owner, map[string]any{"class": "assistant"}),
		"work in the Owner's name": componentAuth.ContextWithUserActor(context.Background(), "v1:identity:user:"+w.owner),
		"the Owner's badge":        w.as(w.owner, map[string]any{"class": "badge", "role_ceiling": "owner"}),
		"a member":                 w.as(w.member, nil),
	}
	const does, session, right = "", componentAuth.PersonSessionRequired, "capability_not_held"
	saves := []string{does, does, session, session, session, right, right}
	reads := []string{does, does, does, does, does, right, right}
	who := []string{"the Owner", "a Manager", "the Owner's token", "the Owner's assistant", "work in the Owner's name", "the Owner's badge", "a member"}
	for _, row := range []struct {
		name string
		args func() map[string]any
		want []string
	}{
		{"rolesList", func() map[string]any { return nil }, reads},
		{"roleCheck", func() map[string]any { return map[string]any{"change": "reset", "roleId": post} }, reads},
		{"personRolesCheck", func() map[string]any { return map[string]any{"userId": w.other, "roleIds": []string{post}} }, reads},
		{"roleSave", func() map[string]any {
			return map[string]any{"name": w.id(fmt.Sprint(time.Now().UnixNano())), "permissions": []string{see}}
		}, saves},
		{"roleReset", func() map[string]any {
			return map[string]any{"roleId": post, "revision": w.checks(w.owner, "reset", map[string]any{"roleId": post})["revision"]}
		}, saves},
		{"roleDelete", func() map[string]any {
			gone := map[string]any{"roleId": w.makes(w.owner, "Gone"+fmt.Sprint(time.Now().UnixNano()), send)}
			return with(gone, "revision", w.checks(w.owner, "delete", gone)["revision"])
		}, saves},
		{"personRolesSet", func() map[string]any {
			return map[string]any{"userId": w.other, "roleIds": []string{made, post}, "revision": w.revision(w.other)}
		}, saves},
	} {
		for i, name := range who {
			args := row.args()
			before := w.roleRows()
			answer, err := w.ask(callers[name], called(row.name, args))
			if row.want[i] == does {
				require.NoError(t, err, "%s, by %s", row.name, name)
				assert.Equal(t, true, answer["ok"], "%s, by %s: %v", row.name, name, answer)
			} else {
				require.ErrorContains(t, err, row.want[i], "%s, by %s", row.name, name)
				assert.Equal(t, before, w.roleRows(), "%s, by %s", row.name, name)
			}
		}
	}

	// Whose roles are given. Nobody gives their own.
	assert.Contains(t, w.refusesToGive("roles_own", w.manager, w.manager, made), "their own")
	w.refusesToGive("roles_own", w.owner, w.owner, made)
	assert.Contains(t, w.refusesToGive("roles_not_a_member", w.manager, w.owner, made), "Owner")
	for _, by := range []string{w.owner, w.manager} {
		assert.Contains(t, w.refusesToGive("roles_not_a_member", by, w.second, made), "Manager")
		w.refusesToGive("roles_unknown_person", by, w.id("nobody"), made)
		w.refusesToGive("roles_unknown_person", by, "v1:accounts:account:"+w.member, made)
		w.refusesToGive("role_unknown", by, w.member, made, "nowhere")
	}
	w.change(w.other, `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	assert.Contains(t, w.refusesToGive("roles_person_suspended", w.owner, w.other, made), "suspended")
	w.change(w.other, `{suspendedAt: "", active: false}`)
	w.refusesToGive("roles_person_closed", w.owner, w.other, made)
	w.change(w.other, `{active: true}`)

	// A Manager whose place ended after they signed in is one no more inside the save either.
	stale := w.as(w.second, nil)
	w.change(w.second, `{place: "member"}`)
	n := New(w.eng, nil)
	before := w.roleRows()
	for name, call := range map[string]func() ([]memorynodes.MemoryNode, error){
		"rolesList": func() ([]memorynodes.MemoryNode, error) { return n.handleRolesList(stale, nil, 0) },
		"roleCheck": func() ([]memorynodes.MemoryNode, error) {
			return n.handleRoleCheck(stale, map[string]any{"change": "save", "name": "Mine", "permissions": []any{see}}, 0)
		},
		"roleSave": func() ([]memorynodes.MemoryNode, error) {
			return n.handleRoleSave(stale, map[string]any{"name": "Mine", "permissions": []any{see}}, 0)
		},
		"personRolesSet": func() ([]memorynodes.MemoryNode, error) {
			return n.handlePersonRolesSet(stale, map[string]any{"userId": w.other, "roleIds": []any{post}, "revision": w.revision(w.other)}, 0)
		},
	} {
		nodes, err := call()
		require.NoError(t, err, name)
		var answer map[string]any
		require.NoError(t, json.Unmarshal(nodes[0].Payload, &answer))
		assert.Equal(t, false, answer["ok"], "%s: %v", name, answer)
		assert.Contains(t, answer["message"], "Only the Owner and Managers", name)
	}
	assert.Equal(t, before, w.roleRows())
}

func TestWhatEverybodyIsToldOfTheRoles(t *testing.T) {
	w := newRoleWorld(t)
	seer := w.makes(w.manager, "Seer", see)
	twin := w.makes(w.owner, "Looker", see)
	w.gives(w.manager, w.member, seer, post)
	w.gives(w.owner, w.other, seer)
	w.change(w.other, `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	list := w.asks(w.manager, "rolesList", nil)
	assert.Equal(t, []any{true, true}, []any{list["ok"], list["mayChange"]})
	assert.Equal(t, []string{"Looker", "Post", "Seer"}, each(list["roles"], "name"))
	role := w.theRole(seer)
	assert.Equal(t, []string{w.member, w.other}, each(role["people"], "userId"))
	assert.Equal(t, []string{"member", "other"}, each(role["people"], "name"))
	assert.Equal(t, []string{"false", "true"}, each(role["people"], "suspended"))
	assert.Equal(t, []string{twin}, each(role["sameAs"], "roleId"))
	shipped := w.theRole(post)
	assert.Equal(t, []any{true, false}, []any{shipped["shipped"], shipped["edited"]})
	assert.Equal(t, []string{"gone/pack", see, send}, each(shipped["permissions"], "permission"))
	assert.Equal(t, []string{"", "See the letters", "Send letters"}, each(shipped["permissions"], "says"))
	assert.Equal(t, []string{"false", "true", "true"}, each(shipped["permissions"], "gives"))

	mine := w.asks(w.member, "myPermissions", nil)
	assert.Equal(t, []any{"Post", "Seer"}, mine["roles"])
	assert.Equal(t, []any{}, w.asks(w.manager, "myPermissions", nil)["roles"])
	shown := w.asks(w.manager, "personPermissions", map[string]any{"userId": w.member})
	assert.Equal(t, []string{post, seer}, each(shown["roles"], "roleId"))
	assert.Equal(t, []any{false, true}, []any{permissionIn(t, shown, send)["ticked"], permissionIn(t, shown, send)["held"]})
	assistant, err := w.ask(w.as(w.owner, map[string]any{"class": "assistant"}), "rolesList()")
	require.NoError(t, err)
	assert.Equal(t, false, assistant["mayChange"])
	assert.NotEmpty(t, assistant["message"])
}

func TestWhatARoleMayBe(t *testing.T) {
	w := newRoleWorld(t)
	role := func(name string, permissions ...string) map[string]any {
		return map[string]any{"name": name, "permissions": append([]string{}, permissions...)}
	}
	for _, by := range []string{w.owner, w.manager} {
		assert.Contains(t, w.refusesRole("role_empty", by, "save", role("Empty")), "at least one")
		w.refusesRole("role_name_missing", by, "save", role(" \t", see))
		w.refusesRole("role_name_long", by, "save", role(strings.Repeat("a", 61), see))
		w.refusesRole("role_name_letters", by, "save", role("Se\u200ber", see))
		for _, place := range []string{"Owner", " MANAGER", "man ager"} {
			assert.Contains(t, w.refusesRole("role_name_place", by, "save", role(place, see)), "is not a role")
		}
		// The money is in no role, whoever saves it.
		assert.Contains(t, w.refusesRole("role_money", by, "save", role("Rich", see, stamp)), "“Buy stamps” is about money")
		assert.Contains(t, w.refusesRole("permission_needs", by, "save", role("Franker", frank)), "“Print postage” needs “Buy stamps”, which is about money")
		for name, code := range map[string]string{"letters/help": "permission_not_given", "letters/people": "permission_not_given",
			"letters/close": "permission_not_given", "letters/nothing": "permission_unknown", "gone/pack": "permission_unknown", "": "permission_unknown"} {
			w.refusesRole(code, by, "save", role("A", see, name))
		}
		w.refusesRole("role_unknown", by, "save", with(role("A", see), "roleId", "nowhere"))
		w.refusesRole("role_unknown", by, "reset", map[string]any{"roleId": "nowhere"})
		w.refusesRole("role_unknown", by, "delete", map[string]any{"roleId": "nowhere"})
	}
	// The Owner's own money does not change that, nor a Manager's.
	w.saves(w.owner, w.manager, []string{stamp}, stamp)
	w.refusesRole("role_money", w.manager, "save", role("Rich", see, stamp))

	// What a permission needs comes along.
	seen := w.checks(w.manager, "save", role("  Post \n office ", send))
	assert.Equal(t, []string{see, send}, each(seen["role"].(map[string]any)["permissions"], "permission"))
	id := w.makes(w.manager, "  Post \n office ", send)
	assert.Equal(t, "Post office", w.theRole(id)["name"])
	assert.Equal(t, []string{see, send}, each(w.theRole(id)["permissions"], "permission"))

	// Two roles have two names, capitals and spaces aside.
	for _, name := range []string{"POST OFFICE", "postoffice", " post", "p o s t"} {
		assert.Contains(t, w.refusesRole("role_name_taken", w.owner, "save", role(name, see)), "already")
	}
	w.refusesRole("role_name_taken", w.owner, "save", with(role("Post", see), "roleId", id))
	w.does(w.owner, "save", with(role("POST Office", see), "roleId", id)) // its own
	w.refusesRole("role_name_place", w.owner, "save", with(role("owner", see), "roleId", id))
	assert.Equal(t, "POST Office", w.theRole(id)["name"])

	// The same permissions as another are told of, before the save and after, and stop nothing.
	twin := w.does(w.owner, "save", role("Looker", see))
	assert.Equal(t, []string{id}, each(twin["sameAs"], "roleId"))
	assert.Contains(t, twin["message"], "“POST Office”")
	assert.NotNil(t, w.theRole(twin["role"].(map[string]any)["roleId"].(string)))
	other := w.does(w.owner, "save", role("Sender", send))
	assert.Empty(t, other["sameAs"], "Post has one more, though nobody declares it")
	assert.Empty(t, other["message"])

	// The same again writes nothing.
	before := w.roleRows()
	w.does(w.owner, "save", with(role("POST Office", see), "roleId", id))
	assert.Equal(t, before, w.roleRows())

	// A list that is none changes nothing.
	for _, call := range []string{`roleSave(name: "A")`, `roleSave(name: "A", permissions: null)`, `roleSave(name: "A", permissions: [1])`, `roleCheck(change: "burn")`} {
		answer, err := w.ask(w.as(w.owner, nil), call)
		assert.True(t, err != nil || answer["ok"] == false, call)
	}
	assert.Equal(t, before, w.roleRows())
}

func TestAChangedRoleCountsForWhoeverHasIt(t *testing.T) {
	w := newRoleWorld(t)
	seer := w.makes(w.owner, "Seer", see)
	sender := w.makes(w.owner, "Sender", send)
	w.gives(w.owner, w.member, seer, sender)
	w.gives(w.manager, w.other, seer)
	w.saves(w.owner, w.other, []string{stamp}, stamp)
	assert.Equal(t, []string{see, send}, w.holds(w.member))
	assert.Equal(t, []string{see, stamp}, w.holds(w.other))

	// Whoever has it by another role as well gains nothing.
	more := map[string]any{"roleId": seer, "name": "Seer", "permissions": []string{send}}
	assert.Equal(t, map[string]string{"other": "+letters/send -"}, effects(w.checks(w.manager, "save", more)))
	w.does(w.manager, "save", more)
	assert.Equal(t, []string{see, send, stamp}, w.holds(w.other))
	less := with(more, "permissions", []string{see})
	assert.Equal(t, map[string]string{"other": "+ -letters/send"}, effects(w.does(w.owner, "save", less)))
	assert.Equal(t, []string{see, send}, w.holds(w.member), "the other role gives it still")

	// What is ticked for one person goes with what it needs, and that is told as well.
	componentAuth.RegisterPermissions("parcels", componentAuth.Own, componentAuth.Permission{ID: "see", Says: "See the parcels", For: componentAuth.ForTeam,
		Money: componentAuth.NotMoney, Opens: []componentAuth.VerbResource{{Verb: "read", Resource: "app:parcels"}}})
	t.Cleanup(func() { componentAuth.UnregisterPermissions("parcels") })
	away := w.checks(w.owner, "save", with(more, "permissions", []string{"parcels/see"}))
	assert.Equal(t, map[string]string{"member": "+parcels/see -", "other": "+parcels/see -letters/see letters/stamp"}, effects(away))

	// Of somebody who is suspended it is told as if they were not, and nothing of who is shut out.
	w.change(w.other, `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	assert.Contains(t, effects(w.checks(w.owner, "save", with(more, "permissions", []string{"parcels/see"}))), "other")
	w.change(w.other, `{suspendedAt: "", active: false}`)
	assert.NotContains(t, effects(w.checks(w.owner, "save", with(more, "permissions", []string{"parcels/see"}))), "other")
}

func TestARoleThatComesWithTheProgramIsChangedAndPutBack(t *testing.T) {
	w := newRoleWorld(t)
	w.gives(w.owner, w.member, post)
	ship := func(name string, permissions ...string) {
		componentAuth.UnregisterTeamRole("post")
		componentAuth.RegisterTeamRole("post", name, permissions...)
	}
	is := func(name string, edited bool, permissions ...string) {
		t.Helper()
		role := w.theRole(post)
		assert.Equal(t, []any{name, true, edited}, []any{role["name"], role["shipped"], role["edited"]})
		assert.Equal(t, permissions, each(role["permissions"], "permission"))
	}
	assert.Contains(t, w.refusesRole("role_shipped", w.owner, "delete", map[string]any{"roleId": post}), "can't be deleted")

	// Not edited, it follows the program.
	is("Post", false, "gone/pack", see, send)
	ship("Mail", see, "gone/pack")
	is("Mail", false, "gone/pack", see)
	assert.Equal(t, []string{see}, w.holds(w.member))

	// Edited, it is what somebody made of it. What no app declares stays, though nobody said it.
	edit := map[string]any{"roleId": post, "name": "Letters", "permissions": []string{send}}
	did := w.does(w.manager, "save", edit)
	assert.Equal(t, map[string]string{"member": "+letters/send -"}, effects(did))
	is("Letters", true, "gone/pack", see, send)
	ship("Mailing", see)
	is("Letters", true, "gone/pack", see, send)

	// Put back, it is the original that there is by now, and follows the program again.
	back := map[string]any{"roleId": post}
	assert.Equal(t, map[string]string{"member": "+ -letters/send"}, effects(w.does(w.manager, "reset", back)))
	is("Mailing", false, see)
	ship("Post", see, send)
	is("Post", false, see, send)
	before := w.roleRows()
	w.does(w.owner, "reset", back)
	assert.Equal(t, before, w.roleRows(), "there is nothing to put back")

	// Whoever types the original in again has not edited it.
	w.does(w.owner, "save", with(edit, "permissions", []string{see}))
	is("Letters", true, see)
	w.does(w.owner, "save", map[string]any{"roleId": post, "name": "Post", "permissions": []string{see, send}})
	is("Post", false, see, send)

	// Its name can be another role's by then.
	w.does(w.owner, "save", edit)
	made := w.makes(w.owner, "Post", see)
	taken := w.refusesRole("role_name_taken", w.owner, "reset", back)
	assert.Contains(t, taken, "“Post”")
	assert.Contains(t, taken, "Give that one another name")
	assert.Contains(t, w.refusesRole("role_not_shipped", w.owner, "reset", map[string]any{"roleId": made}), "original")
	w.does(w.owner, "delete", map[string]any{"roleId": made})
	w.does(w.owner, "reset", back)

	// A program that brings the role no more leaves what was made of it. It is still no role of
	// the instance's own: another node can have it.
	w.does(w.owner, "save", edit)
	componentAuth.UnregisterTeamRole("post")
	assert.Equal(t, []any{true, true}, []any{w.theRole(post)["shipped"], w.theRole(post)["edited"]})
	assert.Equal(t, []string{see, send}, w.holds(w.member))
	w.refusesRole("role_shipped", w.owner, "delete", map[string]any{"roleId": post, "replacementRoleId": w.makes(w.owner, "Seer", see)})
	assert.Contains(t, w.refusesRole("role_original_away", w.owner, "reset", back), "not here at the moment")
	w.does(w.owner, "save", with(edit, "name", "Letters too"))
	assert.Equal(t, []any{"Letters too", true}, []any{w.theRole(post)["name"], w.theRole(post)["edited"]})
	componentAuth.RegisterTeamRole("post", "Post", see)
}

// A node of another version of the program does not have every role that people have. What it
// does not know it leaves as it is, and says so.
func TestARoleOfAnotherVersionStaysWithItsPeople(t *testing.T) {
	w := newRoleWorld(t)
	sender := w.makes(w.owner, "Sender", send)
	w.gives(w.owner, w.member, post)
	w.gives(w.owner, w.other, post, sender)
	assert.Empty(t, w.asks(w.owner, "rolesList", nil)["withoutRole"])
	componentAuth.UnregisterTeamRole("post")
	assert.Equal(t, []string{w.member}, each(w.asks(w.manager, "rolesList", nil)["withoutRole"], "userId"))
	assert.Equal(t, []any{post}, w.asks(w.owner, "personPermissions", map[string]any{"userId": w.member})["unknownRoles"])
	assert.Empty(t, w.holds(w.member))
	assert.Equal(t, []any{post}, w.gives(w.manager, w.member, sender)["kept"])
	w.gives(w.owner, w.other, sender)
	assert.Empty(t, w.asks(w.owner, "rolesList", nil)["withoutRole"])
	componentAuth.RegisterTeamRole("post", "Post", see, send)
	for _, person := range []string{w.member, w.other} {
		assert.ElementsMatch(t, []string{post, sender}, w.rolesOf(person))
	}
	assert.Empty(t, w.gives(w.owner, w.member, sender)["kept"])
	assert.Equal(t, []string{sender}, w.rolesOf(w.member), "now it is known, and was left out")
}

// ONLY THE OWNER TURNS MONEY ON AND OFF. It is ticked for one person and needs something that a
// role may give, so whoever takes that away or gives it would do so too.
func TestMoneyIsNotTurnedOnOrOffThroughRoles(t *testing.T) {
	w := newRoleWorld(t)
	componentAuth.RegisterPermissions("parcels", componentAuth.Own, componentAuth.Permission{ID: "see", Says: "See the parcels", For: componentAuth.ForTeam,
		Money: componentAuth.NotMoney, Opens: []componentAuth.VerbResource{{Verb: "read", Resource: "app:parcels"}}})
	t.Cleanup(func() { componentAuth.UnregisterPermissions("parcels") })
	const parcels = "parcels/see"
	seer, packer := w.makes(w.owner, "Seer", see), w.makes(w.owner, "Packer", parcels)
	w.gives(w.owner, w.member, seer)
	w.saves(w.owner, w.member, []string{stamp}, stamp)

	// A Manager is refused, whichever way they go.
	moves := func(message string) {
		t.Helper()
		for _, word := range []string{"“Buy stamps”", "about money", "member", "The Owner can"} {
			assert.Contains(t, message, word)
		}
	}
	other := map[string]any{"roleId": seer, "name": "Seer", "permissions": []string{parcels}}
	gone := map[string]any{"roleId": seer, "replacementRoleId": packer}
	for _, suspendedAt := range []string{"", "2026-01-01T00:00:00Z"} {
		w.change(w.member, fmt.Sprintf(`{suspendedAt: %q}`, suspendedAt))
		moves(w.refusesRole("role_moves_money", w.manager, "save", other))
		moves(w.refusesRole("role_moves_money", w.manager, "delete", gone))
	}
	w.change(w.member, `{suspendedAt: ""}`)
	moves(w.refusesToGive("role_moves_money", w.manager, w.member, packer))
	told := w.asks(w.manager, "personRolesCheck", map[string]any{"userId": w.member, "roleIds": []string{packer}})
	assert.Equal(t, []any{false, "role_moves_money", []any{stamp}}, []any{told["ok"], told["code"], told["about"]})
	assert.Equal(t, []string{w.member}, each(told["people"], "userId"))
	assert.Equal(t, true, w.checks(w.manager, "delete", map[string]any{"roleId": seer})["needsReplacement"], "they can still choose another one")
	w.does(w.owner, "save", map[string]any{"roleId": post, "name": "Post", "permissions": []string{see}})
	componentAuth.UnregisterTeamRole("post")
	componentAuth.RegisterTeamRole("post", "Post", parcels)
	w.gives(w.manager, w.member, post) // it gives the same, so nothing moves
	moves(w.refusesRole("role_moves_money", w.manager, "reset", map[string]any{"roleId": post}))
	assert.Equal(t, []string{see, stamp}, w.holds(w.member))

	// By the Owner's change it ends, which they are told before, and does not come back with
	// what it needs.
	told = w.asks(w.owner, "personRolesCheck", map[string]any{"userId": w.member, "roleIds": []string{packer}})
	assert.Equal(t, []string{see, stamp}, each(told["loses"], "permission"))
	assert.Equal(t, []string{stamp}, each(told["ends"], "permission"))
	entries := len(w.entries(w.member))
	did := w.gives(w.owner, w.member, packer)
	assert.Equal(t, []string{stamp}, each(did["ends"], "permission"))
	assert.Empty(t, w.ticks(w.member))
	require.Len(t, w.entries(w.member), entries+1)
	assert.Equal(t, map[string]any{"userId": w.member, "given": []any{}, "taken": []any{stamp}, "actorPlace": "owner"}, w.entries(w.member)[entries]["detail"])
	w.gives(w.manager, w.member, seer)
	assert.Equal(t, []string{see}, w.holds(w.member))
	for _, change := range []struct {
		does string
		args map[string]any
	}{{"save", other}, {"delete", gone}} {
		w.does(w.owner, "save", with(other, "permissions", []string{see}))
		w.saves(w.owner, w.member, []string{refund, stamp}, refund, stamp)
		people := w.does(w.owner, change.does, change.args)["people"].([]any)
		require.Len(t, people, 1)
		assert.Equal(t, []string{refund, stamp}, each(people[0].(map[string]any)["ends"], "permission"), change.does)
		assert.Empty(t, w.ticks(w.member), change.does)
	}

	// One that sleeps all the same is not woken by a Manager either.
	w.gives(w.owner, w.other, packer)
	w.exec(fmt.Sprintf(`insert("v1:rbac:tick", id=%q, payload={"userId": %q, "permission": %q, "givenBy": %q, "active": true})`,
		componentAuth.TickRowID(w.other, stamp), w.other, stamp, w.owner))
	w.refusesToGive("role_moves_money", w.manager, w.other, post, packer, w.makes(w.owner, "Looker", see))
	assert.Contains(t, w.refuses("permission_owner_only", w.manager, w.other, see), "“Buy stamps”")
	w.gives(w.owner, w.other, sameAs(w, see))
	assert.Equal(t, []string{see, stamp}, w.holds(w.other))
}

// sameAs is a role that gives exactly this.
func sameAs(w *tickWorld, permission string) string {
	w.t.Helper()
	for _, role := range w.asks(w.owner, "rolesList", nil)["roles"].([]any) {
		if role := role.(map[string]any); slices.Equal([]string{permission}, each(role["permissions"], "permission")) {
			return role["roleId"].(string)
		}
	}
	require.Fail(w.t, "there is no such role")
	return ""
}

// What a role has and no app here declares stays until somebody names it to take it out.
func TestWhatNoAppDeclaresIsTakenOutByName(t *testing.T) {
	w := newRoleWorld(t)
	edit := map[string]any{"roleId": post, "name": "Post", "permissions": []string{see}}
	has := func() []string { return each(w.theRole(post)["permissions"], "permission") }
	assert.Equal(t, []any{"gone/pack"}, w.does(w.manager, "save", edit)["stayed"])
	assert.Equal(t, []string{"gone/pack", see}, has())
	assert.Empty(t, w.does(w.manager, "save", with(edit, "permissions", []string{"gone/pack", see}))["stayed"], "whoever says it knows of it")
	assert.Empty(t, w.does(w.manager, "save", with(edit, "drop", []string{"gone/pack"}))["stayed"])
	assert.Equal(t, []string{see}, has())
	answer, err := w.ask(w.as(w.owner, nil), `roleSave(roleId: "shipped-post", name: "Post", permissions: ["letters/see"], drop: [1], revision: "any")`)
	assert.True(t, err != nil || answer["ok"] == false)
}

func TestADeletedRoleIsReplacedWhereItIsTheOnlyOne(t *testing.T) {
	w := newRoleWorld(t)
	seer, sender := w.makes(w.owner, "Seer", see), w.makes(w.owner, "Sender", send)
	third := w.person("third", "viewer")
	w.gives(w.owner, w.member, sender)
	w.gives(w.owner, w.other, sender, seer)
	w.gives(w.owner, third, sender)
	w.change(third, `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	w.invites("only", map[string]any{"roleIds": []string{sender}})
	w.invites("both", map[string]any{"roleIds": []string{sender, seer}})
	w.invites("not", map[string]any{"roleIds": []string{seer}})
	w.invites("late", map[string]any{"roleIds": []string{sender}, "expiresAt": "2026-01-01T00:00:00Z"})
	w.invites("used", map[string]any{"roleIds": []string{sender}, "status": "accepted"})
	w.invites("none", nil)

	gone := map[string]any{"roleId": sender}
	seen := w.checks(w.manager, "delete", gone)
	assert.Equal(t, true, seen["needsReplacement"])
	assert.Equal(t, []string{w.member, third}, each(seen["onlyThisRole"], "userId"))
	assert.EqualValues(t, 2, seen["invitations"])
	assert.Equal(t, map[string]string{"member": "+ -letters/see letters/send", "other": "+ -letters/send", "third": "+ -letters/see letters/send"}, effects(seen))
	before := w.roleRows()
	refused := w.asks(w.manager, "roleDelete", with(gone, "revision", seen["revision"]))
	assert.Equal(t, "role_replacement_needed", refused["code"], "%v", refused)
	for _, not := range []string{"nowhere", sender} {
		w.refusesRole("role_replacement_unknown", w.manager, "delete", with(gone, "replacementRoleId", not))
	}
	// With the one chosen it is another change, and the list is another one.
	refused = w.asks(w.manager, "roleDelete", with(with(gone, "revision", seen["revision"]), "replacementRoleId", seer))
	assert.Equal(t, "roles_look_again", refused["code"], "%v", refused)
	assert.Equal(t, before, w.roleRows())

	did := w.does(w.manager, "delete", with(gone, "replacementRoleId", seer))
	assert.Equal(t, map[string]string{"member": "+ -letters/send", "other": "+ -letters/send", "third": "+ -letters/send"}, effects(did))
	assert.Nil(t, w.theRole(sender))
	for _, person := range []string{w.member, w.other, third} {
		assert.Equal(t, []string{seer}, w.rolesOf(person))
	}
	assert.Equal(t, [][]any{{seer}, {seer}, {seer}, {seer}, {sender}, nil},
		[][]any{w.brings("only"), w.brings("both"), w.brings("not"), w.brings("late"), w.brings("used"), w.brings("none")})

	// An invitation alone asks for another role too. One that nobody has goes as it is.
	alone := w.makes(w.owner, "Alone", send)
	w.invites("last", map[string]any{"roleIds": []string{alone}})
	seen = w.checks(w.owner, "delete", map[string]any{"roleId": alone})
	assert.Equal(t, []any{true, 0}, []any{seen["needsReplacement"], len(seen["onlyThisRole"].([]any))})
	w.does(w.owner, "delete", map[string]any{"roleId": alone, "replacementRoleId": post})
	assert.Equal(t, []any{post}, w.brings("last"))

	// One whose app is away for now stays with whoever has it, and is no role until it is back.
	free := w.makes(w.owner, "Free", send)
	w.gives(w.owner, w.member, seer, free, post)
	w.invites("away", map[string]any{"roleIds": []string{free, seer, post}})
	w.invites("over", map[string]any{"roleIds": []string{free}, "expiresAt": "2026-01-01T00:00:00Z"})
	componentAuth.UnregisterTeamRole("post")
	w.does(w.owner, "delete", map[string]any{"roleId": free})
	assert.Equal(t, []string{seer}, w.rolesOf(w.member))
	componentAuth.RegisterTeamRole("post", "Post", see, send)
	assert.ElementsMatch(t, []string{seer, post}, w.rolesOf(w.member))
	assert.Equal(t, []any{seer, post}, w.brings("away"))
	assert.Nil(t, w.brings("over"), "it has run out, and nobody chose another one for it")
	assert.Nil(t, w.theRole(free))
	w.makes(w.owner, "FREE", send) // its name is free again
}

// Somebody has at least one role.
func TestNobodyLosesTheirLastRole(t *testing.T) {
	w := newRoleWorld(t)
	seer, sender := w.makes(w.owner, "Seer", see), w.makes(w.owner, "Sender", send)
	w.gives(w.owner, "v1:identity:user:"+w.member, seer)
	assert.Contains(t, w.refusesToGive("roles_last", w.owner, w.member), "at least one role")
	w.refusesToGive("roles_last", w.manager, w.member)
	w.gives(w.manager, w.member, sender) // swapped for another one
	answer := w.gives(w.manager, w.member, sender, seer)
	assert.Equal(t, []string{"Seer", "Sender"}, each(answer["roles"], "name"))
	before := w.roleRows()
	w.gives(w.owner, w.member, seer, sender)
	assert.Equal(t, before, w.roleRows(), "the same again writes nothing")
	for _, call := range []string{`personRolesSet(userId: %q, revision: "any")`, `personRolesSet(userId: %q, roleIds: null, revision: "any")`, `personRolesSet(userId: %q, roleIds: [1], revision: "any")`} {
		answer, err := w.ask(w.as(w.owner, nil), fmt.Sprintf(call, w.member))
		assert.True(t, err != nil || answer["ok"] == false, call)
	}
	assert.Equal(t, before, w.roleRows())
}

// Two people take a role from somebody at the same moment, each another one of the two that
// they have. One of them is told to look again.
func TestTheLastRoleTwiceAtOnce(t *testing.T) {
	w := newRoleWorld(t)
	seer, sender := w.makes(w.owner, "Seer", see), w.makes(w.owner, "Sender", send)
	engines := []*memql.MemQLEngine{w.eng, otherReplica(t)}
	deletes := func(role string) string {
		return called("roleDelete", map[string]any{"roleId": role, "revision": w.checks(w.owner, "delete", map[string]any{"roleId": role})["revision"]})
	}
	for name, calls := range map[string]func() [2]string{
		"both take one away": func() [2]string {
			revision := w.revision(w.member)
			keep := func(role string) string {
				return called("personRolesSet", map[string]any{"userId": w.member, "roleIds": []string{role}, "revision": revision})
			}
			return [2]string{keep(seer), keep(sender)}
		},
		"one is deleted and the other taken away": func() [2]string {
			return [2]string{deletes(seer), called("personRolesSet", map[string]any{"userId": w.member, "roleIds": []string{seer}, "revision": w.revision(w.member)})}
		},
		"both are deleted": func() [2]string { return [2]string{deletes(seer), deletes(sender)} },
	} {
		t.Run(name, func(t *testing.T) {
			w.t = t
			if w.theRole(seer) == nil {
				seer = w.makes(w.owner, "Seer", see)
			}
			if w.theRole(sender) == nil {
				sender = w.makes(w.owner, "Sender", send)
			}
			w.gives(w.owner, w.member, seer, sender)
			both := calls()
			answers, errs := make([]string, 2), make([]error, 2)
			var wg sync.WaitGroup
			w.whileAuthorityIsHeld(func(_ bun.Tx, waiting func(int)) {
				for i, by := range []string{w.owner, w.manager} {
					ctx := w.as(by, nil)
					wg.Add(1)
					go func() {
						defer wg.Done()
						res, err := engines[i].Execute(componentAuth.ContextWithGrantMemo(ctx), "builtin "+both[i])
						if errs[i] = err; err == nil {
							encoded, _ := json.Marshal(memql.MaterializeRows(res))
							answers[i] = string(encoded)
						}
					}()
				}
				waiting(2)
			})
			wg.Wait()
			require.NoError(t, errs[0])
			require.NoError(t, errs[1])
			again := 0
			for _, answer := range answers {
				if strings.Contains(answer, "roles_look_again") {
					again++
				} else {
					assert.Contains(t, answer, `"ok":true`)
				}
			}
			assert.Equal(t, 1, again, "%v", answers)
			assert.Len(t, w.rolesOf(w.member), 1)
			assert.NotEmpty(t, w.holds(w.member))
		})
	}
	w.t = t
}

// What somebody confirmed is what is done, or nothing is.
func TestAChangeThatIsNoLongerWhatWasSeen(t *testing.T) {
	w := newRoleWorld(t)
	seer, sender := w.makes(w.owner, "Seer", see), w.makes(w.owner, "Sender", send)
	w.gives(w.owner, w.member, seer)
	w.gives(w.owner, w.other, sender)
	save := map[string]any{"roleId": seer, "name": "Seer", "permissions": []string{send}}
	again := func(name string, args map[string]any, meanwhile func()) {
		t.Helper()
		meanwhile()
		before := w.roleRows()
		answer := w.asks(w.owner, name, args)
		assert.Equal(t, []any{false, "roles_look_again"}, []any{answer["ok"], answer["code"]}, "%s: %v", name, answer)
		assert.Contains(t, answer["message"], "Look again")
		assert.Equal(t, before, w.roleRows())
	}
	seen := func() map[string]any { return with(save, "revision", w.checks(w.owner, "save", save)["revision"]) }

	again("roleSave", seen(), func() { w.gives(w.manager, w.other, seer) })
	again("roleSave", seen(), func() {
		w.does(w.manager, "save", map[string]any{"roleId": seer, "name": "Looker", "permissions": []string{see}})
	})
	again("roleSave", seen(), func() { w.saves(w.owner, w.member, []string{see, send}, see, send) })
	again("roleSave", seen(), func() { w.makes(w.manager, "The same", send) })
	again("roleSave", with(seen(), "permissions", []string{see}), func() {})
	again("roleSave", save, func() {})
	again("roleSave", map[string]any{"name": "New", "permissions": []string{see}, "revision": "of something else"}, func() {})
	w.does(w.owner, "save", map[string]any{"roleId": post, "name": "Mail", "permissions": []string{see}})
	back := map[string]any{"roleId": post}
	again("roleReset", with(back, "revision", w.checks(w.owner, "reset", back)["revision"]), func() { w.gives(w.owner, w.other, seer, post) })
	gone := map[string]any{"roleId": seer, "replacementRoleId": sender}
	again("roleDelete", with(gone, "revision", w.checks(w.owner, "delete", gone)["revision"]), func() {
		w.does(w.owner, "save", map[string]any{"roleId": sender, "name": "Sender", "permissions": []string{see}})
	})

	// A role that changed since is not given for what it was.
	give := map[string]any{"userId": w.other, "roleIds": []string{sender}, "revision": w.revision(w.other)}
	again("personRolesSet", give, func() {
		w.does(w.owner, "save", map[string]any{"roleId": sender, "name": "Sender", "permissions": []string{send}})
	})
	give["revision"] = w.revision(w.other)
	again("personRolesSet", with(give, "userId", w.member), func() {})
	assert.Equal(t, true, w.asks(w.owner, "personRolesSet", give)["ok"])

	// A save that waits is judged by what is stored when its turn comes.
	waits := called("personRolesSet", map[string]any{"userId": w.other, "roleIds": []string{seer}, "revision": w.revision(w.other)})
	var answer map[string]any
	var err error
	done := make(chan struct{})
	w.whileAuthorityIsHeld(func(holder bun.Tx, waiting func(int)) {
		ctx := w.as(w.manager, nil)
		go func() {
			defer close(done)
			answer, err = w.ask(ctx, waits)
		}()
		waiting(1)
		_, changed := holder.ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id, concept, "createdAt", "createdBy", "type", schema, payload, metadata, provenance)
			SELECT id, concept, clock_timestamp(), "createdBy", "type", schema, payload || '{"place": "manager"}'::jsonb, metadata, provenance FROM "MemoryNodes"
			WHERE concept = 'v1:identity:user' AND id = ? ORDER BY "createdAt" DESC LIMIT 1`, "v1:identity:user:"+w.other)
		require.NoError(t, changed)
	})
	<-done
	require.NoError(t, err)
	assert.Equal(t, "roles_not_a_member", answer["code"], "%v", answer)
}

// A save that cannot be read or stored says to try again, and leaves nothing behind.
func TestARoleThatCannotBeSavedLeavesNothing(t *testing.T) {
	w := newRoleWorld(t)
	seer, sender := w.makes(w.owner, "Seer", see), w.makes(w.owner, "Sender", send)
	w.gives(w.owner, w.member, seer)
	w.invites("open", map[string]any{"roleIds": []string{seer}})
	gone := map[string]any{"roleId": seer, "replacementRoleId": sender}
	gone["revision"] = w.checks(w.owner, "delete", gone)["revision"]
	give := map[string]any{"userId": w.member, "roleIds": []any{sender}, "revision": w.revision(w.member)}
	signIn, before := w.as(w.owner, nil), w.roleRows()
	for _, on := range []string{"v1:identity:user", "v1:rbac:permissionSet", "v1:rbac:personSet", `INSERT INTO "MemoryNodes"`} {
		hook := &failsOn{names: on}
		n := New(replicaThatFails(t, hook), nil)
		componentAuth.SetStandingSource(w.eng) // the gate lets them in
		for name, call := range map[string]func() ([]memorynodes.MemoryNode, error){
			"roleDelete":     func() ([]memorynodes.MemoryNode, error) { return n.handleRoleDelete(signIn, gone, 0) },
			"personRolesSet": func() ([]memorynodes.MemoryNode, error) { return n.handlePersonRolesSet(signIn, give, 0) },
		} {
			hook.armed.Store(true)
			_, err := call()
			hook.armed.Store(false)
			require.ErrorContains(t, err, "access_unavailable", "%s, %s", name, on)
			require.ErrorContains(t, err, "try again", "%s, %s", name, on)
			assert.Equal(t, before, w.roleRows(), "%s, %s", name, on)
			assert.Equal(t, []string{seer}, w.rolesOf(w.member))
		}
	}
	// Whichever of its rows cannot be stored, the ones before it are not either.
	calls := map[string]func(*Integration) ([]memorynodes.MemoryNode, error){
		"personRolesSet": func(n *Integration) ([]memorynodes.MemoryNode, error) {
			return n.handlePersonRolesSet(signIn, give, 0)
		},
		"roleDelete": func(n *Integration) ([]memorynodes.MemoryNode, error) {
			gone["revision"] = w.checks(w.owner, "delete", gone)["revision"]
			return n.handleRoleDelete(signIn, gone, 0)
		},
	}
	for _, name := range []string{"personRolesSet", "roleDelete"} {
		call := calls[name]
		if name == "roleDelete" {
			w.gives(w.owner, w.member, seer)
		}
		give["revision"], before = w.revision(w.member), w.roleRows()
		for fails := int32(1); ; fails++ {
			require.Less(t, fails, int32(20))
			hook := &failsAtRow{at: fails}
			n := New(replicaThatFails(t, hook), nil)
			componentAuth.SetStandingSource(w.eng)
			_, err := call(n)
			if hook.stored.Load() < fails {
				require.NoError(t, err)
				assert.Greater(t, fails, int32(3), "%s stores several rows", name)
				assert.Greater(t, w.roleRows(), before)
				break
			}
			require.ErrorContains(t, err, "try again", "%s, row %d", name, fails)
			assert.Equal(t, before, w.roleRows(), "%s, row %d", name, fails)
			assert.Equal(t, []string{seer}, w.rolesOf(w.member))
		}
	}
	seer = w.makes(w.owner, "Seer", see)
	hook := &failsOn{names: "v1:rbac:permissionSet"}
	n := New(replicaThatFails(t, hook), nil)
	componentAuth.SetStandingSource(w.eng)
	hook.armed.Store(true)
	_, err := n.handleRoleCheck(signIn, map[string]any{"change": "delete", "roleId": seer}, 0)
	require.ErrorContains(t, err, "try again")
	hook.armed.Store(false)
}

// failsAtRow fails the row of this number that is stored.
type failsAtRow struct {
	at     int32
	stored atomic.Int32
}

func (f *failsAtRow) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if strings.HasPrefix(q.Query, `INSERT INTO "MemoryNodes"`) && f.stored.Add(1) == f.at {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*failsAtRow) AfterQuery(context.Context, *bun.QueryEvent) {}

func TestWithoutPlacesThereAreNoRoles(t *testing.T) {
	w := newRoleWorld(t)
	t.Cleanup(componentAuth.SetPlacesDecide(false))
	for name, args := range map[string]map[string]any{
		"rolesList": nil, "personRolesCheck": {"userId": w.member, "roleIds": []string{post}}, "roleCheck": {"change": "reset", "roleId": post}, "roleSave": {"name": "A", "permissions": []string{see}},
		"roleReset": {"roleId": post, "revision": "any"}, "roleDelete": {"roleId": post, "revision": "any"},
		"personRolesSet": {"userId": w.member, "roleIds": []string{post}, "revision": "any"},
	} {
		_, err := w.ask(accessCaller(w.owner, "owner"), called(name, args))
		require.ErrorIs(t, err, memql.ErrNoPermissionsHere, name)
		_, err = w.ask(accessCaller(w.member, "viewer"), called(name, args))
		require.ErrorContains(t, err, memql.CodeCapabilityNotHeld, name)
	}
	_, err := w.eng.ChangeRoles(context.Background(), w.owner, memql.RoleChange{Does: memql.RoleSaved, Name: "A", Permissions: []string{see}})
	require.ErrorIs(t, err, memql.ErrNoPermissionsHere)
	_, err = w.eng.GiveRoles(context.Background(), w.owner, w.member, []string{post}, "")
	require.ErrorIs(t, err, memql.ErrNoPermissionsHere)
	assert.Zero(t, w.roleRows())
}

// roleEntries is what the log says about roles since the entries that were there, the oldest
// first, each as its action, whom it is about, who did it and the rest.
func (w *tickWorld) roleEntries(since int) [][]any {
	w.t.Helper()
	var rows []memorynodes.MemoryNode
	require.NoError(w.t, accessEngineState.db.NewSelect().Model(&rows).Where("concept = ?", "v1:identity:auditEvent").
		Where("payload->>'action' LIKE 'team_role_%' OR payload->>'action' = 'person_roles_changed'").
		OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
	var out [][]any
	for _, row := range rows[since:] {
		var entry map[string]any
		require.NoError(w.t, json.Unmarshal(row.Payload, &entry))
		out = append(out, []any{entry["action"], entry["targetType"], entry["targetId"], entry["actorUserId"], entry["detail"], entry["correlationId"]})
	}
	return out
}

// THE LOG SAYS WHO DID WHAT TO WHOM: with every role that is made, changed, given or taken, what
// was gained and lost by it and the place of whoever did it.
func TestTheLogSaysWhoGaveWhichRole(t *testing.T) {
	w := newRoleWorld(t)
	since := len(w.roleEntries(0))
	newest := func(n int) [][]any {
		t.Helper()
		entries := w.roleEntries(since)
		require.Len(t, entries, n, "%v", entries)
		since += n
		return entries
	}
	none, user := []any{}, "v1:identity:user:"
	role := func(id, name string) map[string]any { return map[string]any{"roleId": id, "name": name} }

	seer := w.makes(w.manager, "Seer", see)
	made := newest(1)[0]
	assert.Equal(t, []any{"team_role_created", "permissionSet", seer, user + w.manager, map[string]any{
		"roleId": seer, "name": "Seer", "given": []any{see}, "taken": none, "people": none, "actorPlace": "manager"}}, made[:5])
	w.gives(w.owner, w.member, seer)
	assert.Equal(t, []any{"person_roles_changed", "user", w.member, user + w.owner, map[string]any{
		"userId": w.member, "given": []any{role(seer, "Seer")}, "taken": none, "gained": []any{see}, "lost": none, "actorPlace": "owner"}}, newest(1)[0][:5])
	w.gives(w.manager, w.member, post)
	assert.Equal(t, []any{"person_roles_changed", "user", w.member, user + w.manager, map[string]any{
		"userId": w.member, "given": []any{role(post, "Post")}, "taken": []any{role(seer, "Seer")}, "gained": []any{send}, "lost": none, "actorPlace": "manager"}}, newest(1)[0][:5])

	w.does(w.owner, "save", map[string]any{"roleId": post, "name": "Mail", "permissions": []string{see}})
	assert.Equal(t, []any{"team_role_changed", "permissionSet", post, user + w.owner, map[string]any{
		"roleId": post, "name": "Mail", "oldName": "Post", "given": none, "taken": []any{send}, "actorPlace": "owner",
		"people": []any{map[string]any{"userId": w.member, "gained": none, "lost": []any{send}}}}}, newest(1)[0][:5])
	w.does(w.manager, "reset", map[string]any{"roleId": post})
	assert.Equal(t, []any{"team_role_reset", "permissionSet", post, user + w.manager, map[string]any{
		"roleId": post, "name": "Post", "oldName": "Mail", "given": []any{send}, "taken": none, "actorPlace": "manager",
		"people": []any{map[string]any{"userId": w.member, "gained": []any{send}, "lost": none}}}}, newest(1)[0][:5])

	// A deleted role: one entry for the role and one for each who had it, of one change.
	sender := w.makes(w.owner, "Sender", send)
	w.gives(w.owner, w.member, sender)
	w.gives(w.owner, w.other, sender, post)
	w.change(w.other, `{active: false}`)
	w.invites("open", map[string]any{"roleIds": []string{sender}})
	newest(3)
	w.does(w.owner, "delete", map[string]any{"roleId": sender, "replacementRoleId": seer})
	entries := newest(3)
	assert.Equal(t, []any{"team_role_deleted", "permissionSet", sender, user + w.owner, map[string]any{
		"roleId": sender, "name": "Sender", "given": none, "taken": []any{see, send}, "actorPlace": "owner", "invitations": 1.0, "replacement": role(seer, "Seer"),
		"people": []any{map[string]any{"userId": w.member, "gained": none, "lost": []any{send}}}}}, entries[0][:5])
	assert.Equal(t, []any{"person_roles_changed", "user", w.member, user + w.owner, map[string]any{
		"userId": w.member, "given": []any{role(seer, "Seer")}, "taken": []any{role(sender, "Sender")}, "gained": none, "lost": []any{send}, "actorPlace": "owner"}}, entries[1][:5])
	assert.Equal(t, []any{"person_roles_changed", "user", w.other, user + w.owner, map[string]any{
		"userId": w.other, "given": none, "taken": []any{role(sender, "Sender")}, "gained": none, "lost": none, "actorPlace": "owner"}}, entries[2][:5])
	assert.NotEmpty(t, entries[0][5])
	assert.Equal(t, []any{entries[0][5], entries[0][5]}, []any{entries[1][5], entries[2][5]})

	// Nothing is said of a save that changes nothing, and of one that is refused.
	w.gives(w.owner, w.member, seer)
	w.does(w.owner, "save", map[string]any{"roleId": seer, "name": "Seer", "permissions": []string{see}})
	w.does(w.owner, "reset", map[string]any{"roleId": post})
	w.refusesToGive("roles_last", w.owner, w.member)
	w.refusesRole("role_money", w.owner, "save", map[string]any{"name": "Rich", "permissions": []string{stamp}})
	newest(0)
}
