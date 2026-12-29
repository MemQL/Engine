package rbac

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	componentAuth "github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// tickWorld is an instance where places decide, with an Owner, two Managers and two
// members, and an app with permissions of each sort.
type tickWorld struct {
	*accessWorld
	owner, manager, second, member, other string
}

func newTickWorld(t *testing.T) *tickWorld {
	t.Helper()
	w := &tickWorld{accessWorld: newAccessWorld(t)}
	standings := componentAuth.InstalledStandingSource()
	t.Cleanup(func() { componentAuth.SetStandingSource(standings) })
	componentAuth.SetStandingSource(w.eng)
	t.Cleanup(func() { componentAuth.UnregisterPermissions("letters") })
	permission := func(id, says, needs string, who componentAuth.PermissionFor, money componentAuth.MoneyAnswer) componentAuth.Permission {
		return componentAuth.Permission{ID: id, Says: says, For: who, Money: money, Needs: needs,
			Opens: []componentAuth.VerbResource{{Verb: "execute", Resource: "app:letters/" + id}}}
	}
	const team, free, money = componentAuth.ForTeam, componentAuth.NotMoney, componentAuth.IsMoney
	componentAuth.RegisterPermissions("letters", componentAuth.Own,
		permission("help", "Read the help", "", componentAuth.ForEverybody, free),
		permission("see", "See the letters", "help", team, free),
		permission("send", "Send letters", "see", team, free),
		permission("stamp", "Buy stamps", "see", team, money),
		permission("refund", "Give money back", "stamp", team, money),
		permission("frank", "Print postage", "stamp", team, free),
		permission("people", "Choose who sends", "", componentAuth.ForOwnerAndManager, free),
		permission("close", "Close the post room", "", componentAuth.ForOwner, free))
	w.owner, w.manager, w.second = w.person("owner", "owner"), w.person("manager", "viewer"), w.person("second", "viewer")
	w.member, w.other = w.person("member", "viewer"), w.person("other", "viewer")
	for _, id := range []string{w.manager, w.second} {
		w.change(id, `{place: "manager"}`)
	}
	t.Cleanup(componentAuth.SetPlacesDecide(true))
	return w
}

func (w *tickWorld) change(person, fields string) {
	w.t.Helper()
	w.exec(fmt.Sprintf(`mutation updateUser(userId: %s, payload: %s)`, langparser.QuoteString("v1:identity:user:"+person), fields))
}

// as is somebody's own sign-in, as a node makes it from their row. limits are more claims.
func (w *tickWorld) as(person string, limits map[string]any) context.Context {
	w.t.Helper()
	claims := map[string]any{"sub": "v1:identity:user:" + person}
	for claim, value := range limits {
		claims[claim] = value
	}
	ac, err := componentAuth.NewIdentityResolver(componentAuth.QueryRunnerFunc(func(ctx context.Context, query string) (any, error) {
		res, err := w.eng.Execute(ctx, query)
		if err != nil {
			return nil, err
		}
		return res.OutputPayload(), nil
	}), nil).LoadFromClaims(context.Background(), claims)
	require.NoError(w.t, err)
	ctx := componentAuth.ContextWithToken(componentAuth.ContextWithClaims(context.Background(), claims), componentAuth.BuildTokenInfo(claims))
	return componentAuth.ContextWithAccess(ctx, ac)
}

// ask runs one of the builtins on a request of its own.
func (w *tickWorld) ask(ctx context.Context, call string) (map[string]any, error) {
	w.t.Helper()
	return w.askOn(w.eng, ctx, call)
}

func (w *tickWorld) askOn(e *memql.MemQLEngine, ctx context.Context, call string) (map[string]any, error) {
	w.t.Helper()
	res, err := e.Execute(componentAuth.ContextWithGrantMemo(ctx), "builtin "+call)
	if err != nil {
		return nil, err
	}
	rows := memql.MaterializeRows(res)
	require.Len(w.t, rows, 1)
	if payload, ok := rows[0]["payload"].(map[string]any); ok {
		return payload, nil
	}
	return rows[0], nil
}

// setCall is the call of somebody who has looked at the person just now.
func (w *tickWorld) setCall(person string, permissions ...string) string {
	w.t.Helper()
	list, _ := json.Marshal(append([]string{}, permissions...))
	_, revision, _ := w.eng.PersonsRoles(context.Background(), person) // where it cannot be read, the save cannot either
	return fmt.Sprintf(`personPermissionsSet(userId: %s, permissions: %s, revision: %q)`, langparser.QuoteString(person), list, revision)
}

// saves expects a save to go through, and what is ticked after it.
func (w *tickWorld) saves(by, person string, want []string, permissions ...string) map[string]any {
	w.t.Helper()
	answer, err := w.ask(w.as(by, nil), w.setCall(person, permissions...))
	require.NoError(w.t, err)
	require.Equal(w.t, true, answer["ok"], "%v", answer)
	require.Equal(w.t, want, w.ticks(person))
	return answer
}

// refuses expects the answer to be no, with this code, in words, and nothing to be written.
func (w *tickWorld) refuses(code string, by, person string, permissions ...string) string {
	w.t.Helper()
	before, entries := w.ticks(person), len(w.entries(person))
	answer, err := w.ask(w.as(by, nil), w.setCall(person, permissions...))
	require.NoError(w.t, err)
	assert.Equal(w.t, false, answer["ok"], "%v", answer)
	assert.Equal(w.t, code, answer["code"], "%v", answer)
	message, _ := answer["message"].(string)
	assert.NotEmpty(w.t, message)
	assert.NotContains(w.t, message, "letters/", "no name of a permission is in the words")
	assert.Equal(w.t, before, w.ticks(person), "%s", message)
	assert.Len(w.t, w.entries(person), entries)
	return message
}

func (w *tickWorld) ticks(person string) []string {
	w.t.Helper()
	read, err := w.eng.PersonsTicks(context.Background(), person)
	require.NoError(w.t, err)
	return read.Ticks
}

// entries is what the log says about a person's permissions, the oldest first.
func (w *tickWorld) entries(person string) []map[string]any {
	w.t.Helper()
	var rows []memorynodes.MemoryNode
	require.NoError(w.t, accessEngineState.db.NewSelect().Model(&rows).Where("concept = ?", "v1:identity:auditEvent").
		Where("payload->>'action' = ?", "person_permissions_changed").Where("payload->>'targetId' = ?", person).
		OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
	out := make([]map[string]any, len(rows))
	for i, row := range rows {
		require.NoError(w.t, json.Unmarshal(row.Payload, &out[i]))
	}
	return out
}

func (w *tickWorld) versions(person string) int {
	w.t.Helper()
	n, err := accessEngineState.db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).Where("concept = ?", "v1:rbac:tick").
		Where("payload->>'userId' = ?", person).Count(context.Background())
	require.NoError(w.t, err)
	return int(n)
}

// permissionIn is one permission of an answer's list.
func permissionIn(t *testing.T, answer map[string]any, name string) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(answer["apps"])
	require.NoError(t, err)
	var apps []struct{ Permissions []map[string]any }
	require.NoError(t, json.Unmarshal(encoded, &apps))
	for _, app := range apps {
		for _, p := range app.Permissions {
			if p["permission"] == name {
				return p
			}
		}
	}
	t.Fatalf("%s is not in the answer", name)
	return nil
}

func TestWhoMayGiveWhat(t *testing.T) {
	w := newTickWorld(t)
	const see, send, stamp, refund, frank = "letters/see", "letters/send", "letters/stamp", "letters/refund", "letters/frank"
	manager := w.as(w.manager, nil)

	// The Owner gives everything that is the team's, and takes it away.
	w.saves(w.owner, w.member, []string{frank, refund, see, send, stamp}, see, send, stamp, refund, frank)
	w.saves(w.owner, w.member, nil)

	// A Manager gives what is not money, by either spelling of the person's id.
	w.saves(w.manager, "v1:identity:user:"+w.member, []string{see, send}, send, see, send)
	assert.Contains(t, w.refuses("permission_owner_only", w.manager, w.member, see, send, stamp), "Buy stamps")

	// A money permission that the Owner gave stays, named or not, and is shown for what it is.
	w.saves(w.owner, w.member, []string{see, send, stamp}, see, send, stamp)
	answer := w.saves(w.manager, w.member, []string{see, stamp}, see)
	for _, shown := range []map[string]any{answer, func() map[string]any {
		read, err := w.ask(manager, fmt.Sprintf(`personPermissions(userId: %q)`, w.member))
		require.NoError(t, err)
		return read
	}()} {
		assert.Equal(t, "member", shown["place"])
		assert.Equal(t, true, shown["mayChange"])
		money, free := permissionIn(t, shown, stamp), permissionIn(t, shown, send)
		assert.Equal(t, []any{true, true, false, true}, []any{money["ticked"], money["held"], money["mayGive"], money["money"]})
		assert.Contains(t, money["message"], "Only the Owner")
		assert.Equal(t, []any{false, false, true, false}, []any{free["ticked"], free["held"], free["mayGive"], free["money"]})
		assert.Equal(t, "Send letters", free["says"])
		assert.Equal(t, "See the letters", free["needsSays"])
	}
	w.saves(w.manager, w.member, []string{see, send, stamp}, see, send, stamp)
	assert.Contains(t, w.refuses("permission_owner_only", w.manager, w.member, see, stamp, refund), "Give money back", "one that is not there yet")
	w.saves(w.owner, w.member, []string{see, send}, see, send)
	w.refuses("permission_owner_only", w.manager, w.member, see, send, stamp)

	// One that no app declares any more may be money: a Manager's save keeps it, the Owner's
	// ends it.
	w.exec(fmt.Sprintf(`mutation writeTick(tickId: %q, userId: %q, permission: "gone/pay", active: true)`, componentAuth.TickRowID(w.member, "gone/pay"), w.member))
	w.saves(w.manager, w.member, []string{"gone/pay", see}, see)
	w.saves(w.owner, w.member, []string{see}, see)

	// Nobody gives what is not given one by one.
	for _, by := range []string{w.owner, w.manager} {
		for name, code := range map[string]string{"letters/help": "permission_not_given", "letters/people": "permission_not_given",
			"letters/close": "permission_not_given", "letters/nothing": "permission_unknown", "see": "permission_unknown", "": "permission_unknown", " letters/send": "permission_unknown"} {
			w.refuses(code, by, w.member, see, name)
		}
	}

	// Whose permissions they are.
	w.refuses("permissions_own", w.owner, w.owner, see)
	w.refuses("permissions_own", w.manager, w.manager, see)
	w.refuses("permissions_not_a_member", w.manager, w.owner, see)
	w.refuses("permissions_not_a_member", w.manager, w.second, see)
	assert.Equal(t, "A Manager has this already.", w.refuses("permission_not_given", w.owner, w.manager, see))
	w.refuses("permissions_unknown_person", w.owner, w.id("nobody"), see)
	w.refuses("permissions_unknown_person", w.owner, "v1:accounts:account:"+w.member, see)
	w.refuses("permissions_unknown_person", w.manager, "v1:identity:user:v1:identity:user:"+w.member, see)
	w.change(w.other, `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	assert.Contains(t, w.refuses("permissions_person_suspended", w.owner, w.other, see), "suspended")
	w.refuses("permissions_person_suspended", w.manager, w.other)
	w.change(w.other, `{suspendedAt: "", active: false}`)
	w.refuses("permissions_person_closed", w.owner, w.other, see)
	w.change(w.other, `{active: true}`)

	// Who gives nothing at all.
	for who, call := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"a member":                  {w.as(w.member, nil), "capability_not_held"},
		"a member, for themselves":  {w.as(w.other, nil), "capability_not_held"},
		"the Owner's badge":         {w.as(w.owner, map[string]any{"class": "badge", "role_ceiling": "owner"}), "capability_not_held"},
		"a personal access token":   {w.as(w.owner, map[string]any{"pat_id": "one"}), componentAuth.PersonSessionRequired},
		"an assistant's connection": {w.as(w.owner, map[string]any{"class": "assistant"}), componentAuth.PersonSessionRequired},
		"the server in their name":  {componentAuth.ContextWithUserActor(context.Background(), "v1:identity:user:"+w.owner), componentAuth.PersonSessionRequired},
	} {
		_, err := w.ask(call.ctx, w.setCall(w.other, see))
		require.ErrorContains(t, err, call.want, who)
		assert.Empty(t, w.ticks(w.other), who)
	}
	// A Manager's place that ended after they signed in is over inside the save as well.
	stale := w.as(w.second, nil)
	w.change(w.second, `{place: "member"}`)
	_, err := w.ask(stale, w.setCall(w.other, see))
	require.Error(t, err)
	refused, err := w.save(stale, w.other, []string{see})
	require.NoError(t, err)
	assert.Equal(t, "permissions_not_yours_to_give", refused["code"])
	assert.Empty(t, w.ticks(w.other))
	// Asking is answered in the same way as saving.
	n := New(w.eng, nil)
	for name, handler := range map[string]func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error){"personPermissions": n.handlePersonPermissions, "permissionsOffered": n.handlePermissionsOffered} {
		nodes, err := handler(stale, map[string]any{"userId": w.other}, 0)
		require.NoError(t, err, name)
		var answer map[string]any
		require.NoError(t, json.Unmarshal(nodes[0].Payload, &answer))
		assert.Equal(t, refused, answer, name)
	}

	// A list that is not one takes nothing away.
	for _, call := range []string{`personPermissionsSet(userId: %q, revision: "one")`, `personPermissionsSet(userId: %q, permissions: null, revision: "one")`, `personPermissionsSet(userId: %q, permissions: [1], revision: "one")`} {
		answer, err := w.ask(w.as(w.owner, nil), fmt.Sprintf(call, w.member))
		assert.True(t, err != nil || answer["ok"] == false, call)
		assert.Equal(t, []string{see}, w.ticks(w.member), call)
	}

	// What may be offered, to nobody in particular and to somebody.
	offered := func(ctx context.Context, call string) map[string]any {
		answer, err := w.ask(ctx, call)
		require.NoError(t, err)
		return answer
	}
	all := offered(manager, `permissionsOffered()`)
	for name, want := range map[string]bool{see: true, send: true, frank: true, stamp: false, "letters/help": false, "letters/people": false, "letters/close": false} {
		assert.Equal(t, want, permissionIn(t, all, name)["mayGive"], name)
		assert.NotContains(t, permissionIn(t, all, name), "ticked")
	}
	assert.Equal(t, "ownerAndManager", permissionIn(t, all, "letters/people")["for"])
	assert.Equal(t, true, permissionIn(t, offered(w.as(w.owner, nil), `permissionsOffered()`), stamp)["mayGive"])
	toTheOwner := offered(manager, fmt.Sprintf(`permissionsOffered(userId: %q)`, w.owner))
	assert.Equal(t, false, permissionIn(t, toTheOwner, see)["mayGive"])
	assert.NotEmpty(t, toTheOwner["message"])
	_, err = w.ask(w.as(w.member, nil), `permissionsOffered()`)
	require.ErrorContains(t, err, "capability_not_held")
	_, err = w.ask(w.as(w.member, nil), fmt.Sprintf(`personPermissions(userId: %q)`, w.member))
	require.ErrorContains(t, err, "capability_not_held")
}

// The Owner turns the money on and off for a Manager, who has everything else already.
func TestTheOwnerOpensTheMoneyToAManager(t *testing.T) {
	w := newTickWorld(t)
	const see, send, stamp, refund, frank = "letters/see", "letters/send", "letters/stamp", "letters/refund", "letters/frank"
	const already, everybodys = "A Manager has this already.", "letters/help"
	asks := func(by, call, person string) map[string]any {
		t.Helper()
		answer, err := w.ask(w.as(by, nil), fmt.Sprintf(`%s(userId: %q)`, call, person))
		require.NoError(t, err)
		return answer
	}
	shows := func(answer map[string]any, name string, ticked, held, mayGive bool, message string) {
		t.Helper()
		one := permissionIn(t, answer, name)
		assert.Equal(t, []any{ticked, held, mayGive, message}, []any{one["ticked"], one["held"], one["mayGive"], one["message"]}, name)
	}

	// It is off until the Owner turns it on. The list says what there is to choose.
	before := asks(w.owner, "personPermissions", w.manager)
	assert.Equal(t, []any{"manager", true, ""}, []any{before["place"], before["mayChange"], before["message"]})
	shows(before, stamp, false, false, true, "")
	shows(before, refund, false, false, true, "")
	shows(before, see, false, true, false, already)
	shows(before, frank, false, true, false, already)
	shows(before, everybodys, false, true, false, "")
	shows(before, "letters/people", false, true, false, "")
	shows(before, "letters/close", false, false, false, "")
	offered := asks(w.owner, "permissionsOffered", w.manager)
	assert.Equal(t, true, offered["mayChange"])
	assert.Equal(t, []any{true, ""}, []any{permissionIn(t, offered, stamp)["mayGive"], permissionIn(t, offered, stamp)["message"]})
	assert.Equal(t, []any{false, already}, []any{permissionIn(t, offered, send)["mayGive"], permissionIn(t, offered, send)["message"]})

	// What it needs and is no money is there by their place.
	shows(w.saves(w.owner, w.manager, []string{stamp}, stamp), stamp, true, true, true, "")
	w.saves(w.owner, w.manager, []string{refund, stamp}, refund, stamp)
	assert.Contains(t, w.refuses("permission_needs", w.owner, w.manager, refund), "Give both or neither.")

	// Nothing else is given to them.
	for name, code := range map[string]string{see: "permission_not_given", frank: "permission_not_given", "letters/people": "permission_not_given",
		everybodys: "permission_not_given", "letters/close": "permission_not_given", "letters/nothing": "permission_unknown"} {
		message := w.refuses(code, w.owner, w.manager, stamp, refund, name)
		if name == see || name == frank || name == "letters/people" {
			assert.Equal(t, already, message, name)
		} else {
			assert.NotEqual(t, already, message, name)
		}
	}

	// A Manager who has it gives it to nobody and takes it from nobody.
	assert.Contains(t, w.refuses("permission_owner_only", w.manager, w.member, see, stamp), "Only the Owner")
	w.saves(w.owner, w.member, []string{see, stamp}, see, stamp)
	w.refuses("permission_owner_only", w.manager, w.member, see, stamp, refund)
	w.saves(w.manager, w.member, []string{see, send, stamp}, see, send)
	shows(asks(w.manager, "personPermissions", w.member), stamp, true, true, false, "The Owner gave this. Only the Owner can take it away.")
	shows(asks(w.manager, "personPermissions", w.member), refund, false, false, false, "Only the Owner can give this.")
	for _, list := range [][]string{nil, {stamp}, {stamp, refund}, {see}} {
		w.refuses("permissions_own", w.manager, w.manager, list...)
		w.refuses("permissions_not_a_member", w.manager, w.second, list...)
	}
	w.saves(w.owner, w.second, []string{stamp}, stamp)
	for _, person := range []string{w.manager, w.second} {
		shown := asks(w.manager, "personPermissions", person)
		assert.Equal(t, false, shown["mayChange"])
		assert.NotEmpty(t, shown["message"])
		shows(shown, stamp, true, true, false, "")
	}
	w.refuses("permissions_not_a_member", w.second, w.manager)

	// Off again.
	shows(w.saves(w.owner, w.manager, nil), stamp, false, false, true, "")
	entries := w.entries(w.manager)
	last := entries[len(entries)-1]["detail"].(map[string]any)
	assert.Equal(t, []any{"owner", []any{}, []any{refund, stamp}}, []any{last["actorPlace"], last["given"], last["taken"]})
	assert.Equal(t, []string{stamp}, w.ticks(w.second), "the other one's stays")
}

// What was ticked for a Manager when they were a member, and is no money, is not shown as
// chosen, stops no save, and ends with the next one.
func TestTicksFromBeforeStopNoSaveForAManager(t *testing.T) {
	w := newTickWorld(t)
	const see, send, stamp = "letters/see", "letters/send", "letters/stamp"
	w.saves(w.owner, w.member, []string{see, send}, see, send)
	w.exec(fmt.Sprintf(`mutation writeTick(tickId: %q, userId: %q, permission: "gone/pay", active: true)`, componentAuth.TickRowID(w.member, "gone/pay"), w.member))
	w.change(w.member, `{place: "manager"}`)
	shown, err := w.ask(w.as(w.owner, nil), fmt.Sprintf(`personPermissions(userId: %q)`, w.member))
	require.NoError(t, err)
	one := permissionIn(t, shown, see)
	assert.Equal(t, []any{false, true, false}, []any{one["ticked"], one["held"], one["mayGive"]})
	w.saves(w.owner, w.member, []string{stamp}, stamp)
	w.exec(fmt.Sprintf(`mutation writeTick(tickId: %q, userId: %q, permission: %q, active: true)`, componentAuth.TickRowID(w.member, see), w.member, see))
	w.saves(w.owner, w.member, nil)
}

// Two saves for one Manager are done one after the other, and one that waits is judged by the
// place that the person then has.
func TestSavesForAManagerThatWait(t *testing.T) {
	w := newTickWorld(t)
	const see, stamp, refund = "letters/see", "letters/stamp", "letters/refund"
	engines := []*memql.MemQLEngine{w.eng, otherReplica(t)}
	lists := [][]string{{stamp}, {refund, stamp}}
	var wg sync.WaitGroup
	answers, errs := make([]map[string]any, 2), make([]error, 2)
	w.whileAuthorityIsHeld(func(_ bun.Tx, waiting func(int)) {
		for i := range engines {
			ctx := w.as(w.owner, nil)
			wg.Add(1)
			go func() {
				defer wg.Done()
				answers[i], errs[i] = w.askOn(engines[i], ctx, w.setCall(w.manager, lists[i]...))
			}()
		}
		waiting(2)
		require.Empty(t, w.ticks(w.manager))
	})
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	first := w.oneOfThemSaved(answers)
	require.Len(t, w.entries(w.manager), 1)
	assert.Equal(t, lists[first], w.ticks(w.manager))

	for _, tc := range []struct {
		person, place string
		asked         []string
	}{
		{w.member, "manager", []string{see, stamp}},
		{w.second, "member", []string{stamp}},
	} {
		var answer map[string]any
		var err error
		done := make(chan struct{})
		w.whileAuthorityIsHeld(func(holder bun.Tx, waiting func(int)) {
			ctx := w.as(w.owner, nil)
			go func() {
				defer close(done)
				answer, err = w.ask(ctx, w.setCall(tc.person, tc.asked...))
			}()
			waiting(1)
			_, changed := holder.ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id, concept, "createdAt", "createdBy", "type", schema, payload, metadata, provenance)
				SELECT id, concept, clock_timestamp(), "createdBy", "type", schema, payload || jsonb_build_object('place', ?::text), metadata, provenance FROM "MemoryNodes"
				WHERE concept = 'v1:identity:user' AND id = ? ORDER BY "createdAt" DESC LIMIT 1`, tc.place, "v1:identity:user:"+tc.person)
			require.NoError(t, changed)
		})
		<-done
		require.NoError(t, err)
		assert.Equal(t, "roles_look_again", answer["code"], "%v", answer)
		assert.Empty(t, w.ticks(tc.person))
	}
}

// save is the handler alone, behind its gate.
func (w *tickWorld) save(ctx context.Context, person string, permissions []string) (map[string]any, error) {
	w.t.Helper()
	list := make([]any, len(permissions))
	for i, name := range permissions {
		list[i] = name
	}
	nodes, err := New(w.eng, nil).handlePersonPermissionsSet(ctx, map[string]any{"userId": person, "permissions": list}, 0)
	if err != nil {
		return nil, err
	}
	var answer map[string]any
	require.NoError(w.t, json.Unmarshal(nodes[0].Payload, &answer))
	return answer, nil
}

func TestWhatIsNeededComesAlong(t *testing.T) {
	w := newTickWorld(t)
	const see, send, stamp, refund, frank = "letters/see", "letters/send", "letters/stamp", "letters/refund", "letters/frank"
	names := func(message string, both ...string) {
		t.Helper()
		for _, says := range both {
			assert.Contains(t, message, says)
		}
	}
	names(w.refuses("permission_needs", w.manager, w.member, send), "Send letters", "See the letters")
	names(w.refuses("permission_needs", w.owner, w.member, see, refund), "Give money back", "Buy stamps")
	names(w.refuses("permission_needs", w.manager, w.member, see, frank), "Print postage", "Buy stamps", "Only the Owner")

	// Taking away what another one needs.
	w.saves(w.manager, w.member, []string{see, send}, see, send)
	names(w.refuses("permission_needs", w.manager, w.member, send), "Send letters", "See the letters")
	w.saves(w.owner, w.member, []string{see, stamp}, see, stamp)
	names(w.refuses("permission_needs", w.manager, w.member), "Buy stamps", "See the letters", "Only the Owner")
	// With the Owner's money there, a Manager gives what needs it.
	w.saves(w.manager, w.member, []string{frank, see, stamp}, see, frank)
	names(w.refuses("permission_needs", w.owner, w.member, see, frank), "Print postage", "Buy stamps")
	w.saves(w.owner, w.member, nil)

	// A money permission that stands without what it needs is not the Manager's doing. It
	// gives nothing, and does not keep them from the rest.
	w.exec(fmt.Sprintf(`mutation writeTick(tickId: %q, userId: %q, permission: %q, active: true)`, componentAuth.TickRowID(w.member, refund), w.member, refund))
	w.saves(w.manager, w.member, []string{refund, see}, see)
	w.saves(w.manager, w.member, []string{refund})
}

// What an app declares can change. A tick that is stored for a permission which is not the
// team's any more is not shown, holds nothing back, and ends with the next save.
func TestATickThatIsNotTheTeamsAnyMoreIsInNobodysWay(t *testing.T) {
	const see, stamp, refund = "letters/see", "letters/stamp", "letters/refund"
	redeclare := func(change func(p *componentAuth.Permission)) {
		for _, app := range componentAuth.Permissions() {
			if app.App == "letters" {
				for i := range app.Permissions {
					change(&app.Permissions[i])
				}
				componentAuth.UnregisterPermissions("letters")
				componentAuth.RegisterPermissions("letters", app.Offer, app.Permissions...)
			}
		}
	}
	for _, who := range []componentAuth.PermissionFor{componentAuth.ForOwnerAndManager, componentAuth.ForOwner, componentAuth.ForEverybody} {
		t.Run(forInWords[who], func(t *testing.T) {
			w := newTickWorld(t)
			w.saves(w.owner, w.member, []string{refund, see, stamp}, see, stamp, refund)
			redeclare(func(p *componentAuth.Permission) {
				if p.ID == "stamp" {
					p.For = who
					if who != componentAuth.ForOwner {
						p.Money = componentAuth.NotMoney // money is for the team or the Owner
					}
				}
			})
			shown, err := w.ask(w.as(w.manager, nil), fmt.Sprintf(`personPermissions(userId: %q)`, w.member))
			require.NoError(t, err)
			one := permissionIn(t, shown, stamp)
			assert.Equal(t, []any{false, false, who == componentAuth.ForEverybody}, []any{one["ticked"], one["mayGive"], one["held"]})
			assert.Empty(t, one["message"])
			assert.Equal(t, true, permissionIn(t, shown, refund)["ticked"])

			// The money that needed it stays the Owner's, and does not stop a Manager.
			w.saves(w.manager, w.member, []string{refund}, refund)
			w.refuses("permission_not_given", w.manager, w.member, stamp)
			w.saves(w.owner, w.member, nil)
		})
	}
}

// whileAuthorityIsHeld runs fn while another session has the lock of all authority. waiting
// returns once so many others wait for it. What fn does with that session is stored when the
// lock is let go.
func (w *tickWorld) whileAuthorityIsHeld(fn func(holder bun.Tx, waiting func(int))) {
	w.t.Helper()
	ctx := context.Background()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	defer func() { _ = db.Close() }()
	holder, err := db.BeginTx(ctx, nil)
	require.NoError(w.t, err)
	defer func() { _ = holder.Rollback() }()
	_, err = holder.ExecContext(ctx, `SELECT pg_advisory_xact_lock(1297173610, 0)`)
	require.NoError(w.t, err)
	fn(holder, func(want int) {
		require.Eventually(w.t, func() bool {
			var n int
			err := db.NewRaw(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = 1297173610 AND objid = 0 AND NOT granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(ctx, &n)
			return err == nil && n == want
		}, 5*time.Second, 10*time.Millisecond, "%d saves wait for the lock", want)
	})
	require.NoError(w.t, holder.Commit())
}

// Whoever saves is asked again when it is their turn, and so is whom it is for.
func TestASaveThatWaitsIsJudgedByWhatIsThenStored(t *testing.T) {
	for name, tc := range map[string]struct {
		who  func(w *tickWorld) string
		turn string
		code string
	}{
		"the saver is no Manager any more": {func(w *tickWorld) string { return w.manager }, `{"place": "member"}`, "permissions_not_yours_to_give"},
		"the saver is suspended":           {func(w *tickWorld) string { return w.manager }, `{"suspendedAt": "2026-01-01T00:00:00Z"}`, "permissions_not_yours_to_give"},
		"the member becomes a Manager":     {func(w *tickWorld) string { return w.member }, `{"place": "manager"}`, "permissions_not_a_member"},
		"the member becomes the Owner":     {func(w *tickWorld) string { return w.member }, `{"role": "owner"}`, "permissions_not_a_member"},
		"the member is suspended":          {func(w *tickWorld) string { return w.member }, `{"suspendedAt": "2026-01-01T00:00:00Z"}`, "permissions_person_suspended"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newTickWorld(t)
			var answer map[string]any
			var err error
			done := make(chan struct{})
			w.whileAuthorityIsHeld(func(holder bun.Tx, waiting func(int)) {
				ctx := w.as(w.manager, nil)
				go func() {
					defer close(done)
					answer, err = w.ask(ctx, w.setCall(w.member, "letters/see"))
				}()
				waiting(1)
				res, err := holder.ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id, concept, "createdAt", "createdBy", "type", schema, payload, metadata, provenance)
					SELECT id, concept, clock_timestamp(), "createdBy", "type", schema, payload || ?::jsonb, metadata, provenance FROM "MemoryNodes"
					WHERE concept = 'v1:identity:user' AND id = ? ORDER BY "createdAt" DESC LIMIT 1`, tc.turn, "v1:identity:user:"+tc.who(w))
				require.NoError(t, err)
				n, err := res.RowsAffected()
				require.NoError(t, err)
				require.EqualValues(t, 1, n)
			})
			<-done
			require.NoError(t, err)
			assert.Equal(t, tc.code, answer["code"], "%v", answer)
			assert.Empty(t, w.ticks(w.member))
			assert.Empty(t, w.entries(w.member))
		})
	}
}

func TestTwoSavesAtOnce(t *testing.T) {
	w := newTickWorld(t)
	const see, send, stamp = "letters/see", "letters/send", "letters/stamp"
	w.saves(w.owner, w.member, []string{see}, see)
	w.saves(w.owner, w.member, nil)
	require.Len(t, w.entries(w.member), 2)

	other := otherReplica(t)
	engines := []*memql.MemQLEngine{w.eng, other}
	lists := [][]string{{see, stamp}, {see, send}} // the Owner's, and a Manager's
	var wg sync.WaitGroup
	answers, errs := make([]map[string]any, 2), make([]error, 2)
	w.whileAuthorityIsHeld(func(_ bun.Tx, waiting func(int)) {
		for i, by := range []string{w.owner, w.manager} {
			ctx := w.as(by, nil)
			wg.Add(1)
			go func() {
				defer wg.Done()
				answers[i], errs[i] = w.askOn(engines[i], ctx, w.setCall(w.member, lists[i]...))
			}()
		}
		waiting(2)
		require.Empty(t, w.ticks(w.member))
	})
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])

	first := w.oneOfThemSaved(answers)
	entries := w.entries(w.member)[2:]
	require.Len(t, entries, 1)
	by, place := []string{w.owner, w.manager}[first], []string{"owner", "manager"}[first]
	assert.Equal(t, []any{"v1:identity:user:" + by, "user", w.member + "@example.test"}, []any{entries[0]["actorUserId"], entries[0]["targetType"], entries[0]["targetEmail"]})
	assert.Equal(t, map[string]any{"userId": w.member, "given": []any{lists[first][0], lists[first][1]}, "taken": []any{}, "actorPlace": place}, entries[0]["detail"])
	assert.Equal(t, lists[first], w.ticks(w.member))

	// The same again writes nothing.
	versions := w.versions(w.member)
	w.saves(w.owner, w.member, lists[first], lists[first]...)
	assert.Equal(t, versions, w.versions(w.member))
	assert.Len(t, w.entries(w.member), 3)
}

// oneOfThemSaved is which of two saves went through, when the other one is told to look again.
func (w *tickWorld) oneOfThemSaved(answers []map[string]any) int {
	w.t.Helper()
	first := 0
	if answers[0]["ok"] != true {
		first = 1
	}
	require.Equal(w.t, true, answers[first]["ok"], "%v", answers)
	require.Equal(w.t, "roles_look_again", answers[1-first]["code"], "%v", answers)
	return first
}

// Whoever saves sees before what it would do, and saves that and nothing else.
func TestWhatASaveDoesIsSaidBefore(t *testing.T) {
	w := newTickWorld(t)
	const see, send, stamp = "letters/see", "letters/send", "letters/stamp"
	list := func(names ...string) string {
		said, _ := json.Marshal(append([]string{}, names...))
		return string(said)
	}
	asks := func(by, call string) map[string]any {
		t.Helper()
		answer, err := w.ask(w.as(by, nil), call)
		require.NoError(t, err)
		return answer
	}
	checks := func(by string, names ...string) map[string]any {
		t.Helper()
		return asks(by, fmt.Sprintf(`personPermissionsCheck(userId: %q, permissions: %s)`, w.member, list(names...)))
	}
	sets := func(revision string, names ...string) map[string]any {
		t.Helper()
		return asks(w.manager, fmt.Sprintf(`personPermissionsSet(userId: %q, permissions: %s, revision: %q)`, w.member, list(names...), revision))
	}
	w.saves(w.owner, w.member, []string{see, stamp}, see, stamp)
	w.exec(fmt.Sprintf(`mutation updateUser(userId: %q, payload: {displayName: "A Member"})`, "v1:identity:user:"+w.member))
	versions, entries := w.versions(w.member), len(w.entries(w.member))
	told := checks(w.owner, see, send)
	assert.Equal(t, []any{true, w.member, "A Member"}, []any{told["ok"], told["userId"], told["name"]})
	assert.Equal(t, [][]string{{send}, {stamp}}, [][]string{each(told["gains"], "permission"), each(told["loses"], "permission")})
	assert.Equal(t, []string{"Send letters"}, each(told["gains"], "says"))
	assert.Equal(t, "permission_needs", checks(w.owner, send)["code"], "it is refused as the save is")
	assert.Equal(t, []any{versions, entries}, []any{w.versions(w.member), len(w.entries(w.member))}, "nothing is written")

	// A Manager is told that the money stays.
	told = checks(w.manager, see, send)
	assert.Equal(t, [][]string{{send}, {}}, [][]string{each(told["gains"], "permission"), each(told["loses"], "permission")})
	revision := told["rolesRevision"].(string)
	done := sets(revision, see, send)
	require.Equal(t, true, done["ok"], "%v", done)
	assert.Equal(t, []string{send}, each(done["gains"], "permission"))
	assert.Equal(t, []string{see, send, stamp}, w.ticks(w.member))

	// By what was so before it nobody saves once more, nor without having looked.
	for _, stale := range []string{revision, "", "another"} {
		assert.Equal(t, "roles_look_again", sets(stale, see)["code"], stale)
	}
	assert.Equal(t, []string{see, send, stamp}, w.ticks(w.member))
	assert.Equal(t, "roles_look_again", asks(w.manager, fmt.Sprintf(`personPermissionsSet(userId: %q, permissions: [])`, w.member))["code"])
	assert.Equal(t, true, sets(done["rolesRevision"].(string), see)["ok"], "the answer has the revision for the next one")

	_, err := w.ask(w.as(w.other, nil), fmt.Sprintf(`personPermissionsCheck(userId: %q, permissions: [])`, w.member))
	require.ErrorContains(t, err, memql.CodeCapabilityNotHeld)
}

// The Owner and Managers are told who brought somebody in.
func TestWhoBroughtSomebodyInIsToldToTheOwnerAndManagers(t *testing.T) {
	w := newTickWorld(t)
	w.exec(fmt.Sprintf(`mutation updateUser(userId: %q, payload: {displayName: "The Second"})`, "v1:identity:user:"+w.second))
	call := fmt.Sprintf(`personPermissions(userId: %q)`, w.member)
	for by, want := range map[string]map[string]any{
		"": {"userId": "", "name": ""}, "v1:identity:user:nobody-" + w.member: {"userId": "", "name": ""},
		w.second: {"userId": w.second, "name": "The Second"}, "v1:identity:user:" + w.second: {"userId": w.second, "name": "The Second"},
	} {
		w.change(w.member, fmt.Sprintf(`{broughtInBy: %q}`, by))
		for _, asker := range []string{w.owner, w.manager} {
			answer, err := w.ask(w.as(asker, nil), call)
			require.NoError(t, err)
			assert.Equal(t, want, answer["broughtInBy"], by)
		}
	}
	_, err := w.ask(w.as(w.member, nil), call)
	require.ErrorContains(t, err, memql.CodeCapabilityNotHeld)
}

// failsOn fails every statement that names a kind, while it is armed.
type failsOn struct {
	names string
	armed atomic.Bool
}

func (f *failsOn) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if f.armed.Load() && strings.Contains(q.Query, f.names) {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*failsOn) AfterQuery(context.Context, *bun.QueryEvent) {}

// replicaThatFails is another replica over the same rows, whose statements the hook sees.
func replicaThatFails(t *testing.T, hook bun.QueryHook) *memql.MemQLEngine {
	t.Helper()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	db.AddQueryHook(hook)
	eng, err := memql.New(db)
	require.NoError(t, err)
	eng.Logger = slog.New(slog.DiscardHandler)
	require.NoError(t, eng.Init(memorynodes.DefaultRegistry()))
	return eng
}

// A save that cannot be read or stored says to try again, and leaves nothing behind.
func TestASaveThatFailsWritesNothing(t *testing.T) {
	w := newTickWorld(t)
	const see, send = "letters/see", "letters/send"
	w.saves(w.owner, w.member, []string{see}, see)
	entries, versions := len(w.entries(w.member)), w.versions(w.member)
	signIn := w.as(w.owner, nil)
	for _, concept := range []string{"v1:identity:user", "v1:rbac:tick", "v1:identity:auditEvent"} {
		hook := &failsOn{names: concept}
		eng := replicaThatFails(t, hook)
		componentAuth.SetStandingSource(w.eng) // the gate lets them in
		_, revision, err := w.eng.PersonsRoles(context.Background(), w.member)
		require.NoError(t, err)
		hook.armed.Store(true)
		_, err = New(eng, nil).handlePersonPermissionsSet(signIn, map[string]any{"userId": w.member, "revision": revision, "permissions": []any{see, send}}, 0)
		hook.armed.Store(false)
		require.ErrorContains(t, err, "access_unavailable", concept)
		require.ErrorContains(t, err, "try again", concept)
		assert.Equal(t, []string{see}, w.ticks(w.member), concept)
		assert.Len(t, w.entries(w.member), entries)
		assert.Equal(t, versions, w.versions(w.member))
	}
}

func TestWithoutPlacesNobodyIsGivenPermissionsThisWay(t *testing.T) {
	w := newTickWorld(t)
	t.Cleanup(componentAuth.SetPlacesDecide(false))
	calls := []string{w.setCall(w.member, "letters/see"), fmt.Sprintf(`personPermissions(userId: %q)`, w.member), `permissionsOffered()`}
	for _, call := range append(calls, `myPermissions()`) {
		_, err := w.ask(accessCaller(w.owner, "owner"), call)
		require.ErrorIs(t, err, memql.ErrNoPermissionsHere, call)
	}
	// Who may call it is asked first.
	member := accessCaller(w.member, "viewer")
	for _, call := range calls {
		_, err := w.ask(member, call)
		require.ErrorContains(t, err, memql.CodeCapabilityNotHeld, call)
	}
	_, err := w.ask(member, `myPermissions()`)
	require.ErrorIs(t, err, memql.ErrNoPermissionsHere)
	// A call that no gate of a plan has seen is refused by what it calls.
	n := New(w.eng, nil)
	args := map[string]any{"userId": w.member, "permissions": []any{"letters/see"}}
	for _, handler := range []func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error){n.handlePersonPermissionsSet, n.handlePersonPermissionsCheck, n.handlePersonPermissions, n.handlePermissionsOffered} {
		_, err := handler(w.as(w.owner, nil), args, 0)
		require.ErrorIs(t, err, memql.ErrNoPermissionsHere)
	}
	assert.Zero(t, w.versions(w.member))
	assert.Empty(t, w.entries(w.member))
}

// role stores a role of the team, as the server does, and answers its id.
func (w *tickWorld) role(name string, permissions ...string) string {
	w.t.Helper()
	id := w.id(strings.ToLower(name))
	payload, _ := json.Marshal(map[string]any{"name": name, "permissions": permissions, "active": true})
	w.exec(fmt.Sprintf(`insert("v1:rbac:permissionSet", id=%q, payload=%s)`, id, payload))
	return id
}

// has gives a person a role, as the server does.
func (w *tickWorld) has(person, role string) {
	w.t.Helper()
	w.exec(fmt.Sprintf(`insert("v1:rbac:personSet", id=%q, payload={"userId": %q, "setId": %q, "active": true})`, componentAuth.PersonsRoleRowID(person, role), person, role))
}

// What is ticked for one person stands beside their roles: what a role gives is there for a
// permission that needs it, and is not ticked.
func TestTicksStandBesideTheRoles(t *testing.T) {
	w := newTickWorld(t)
	const see, send, stamp = "letters/see", "letters/send", "letters/stamp"
	w.has(w.member, w.role("Seer", see))
	shown := w.saves(w.owner, w.member, []string{stamp}, stamp)
	for name, want := range map[string][]any{see: {false, true}, stamp: {true, true}, send: {false, false}} {
		assert.Equal(t, want, []any{permissionIn(t, shown, name)["ticked"], permissionIn(t, shown, name)["held"]}, name)
	}
	w.saves(w.manager, w.member, []string{send, stamp}, send)
	w.saves(w.manager, w.member, []string{see, stamp}, see) // ticked as well, for them alone
	w.saves(w.owner, w.member, nil)
	assert.Contains(t, w.refuses("permission_needs", w.owner, w.other, stamp), "Give both or neither.", "whoever has no role")
	entries := w.entries(w.member)
	assert.Equal(t, []any{see, stamp}, entries[len(entries)-1]["detail"].(map[string]any)["taken"])
}
