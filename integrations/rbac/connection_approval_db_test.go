package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/memql"
)

const approvalKind = "v1:identity:approvalRequest"

// through is a call of somebody through a connection of theirs, which works in the organization
// itself, with this approval.
func (w *tickWorld) through(person, approval string) context.Context {
	w.t.Helper()
	return componentAuth.ContextWithAssistantSession(w.as(person, map[string]any{"class": "assistant"}), componentAuth.AssistantCaller{
		UserID: "v1:identity:user:" + person, SessionID: "session-of-" + person, Label: "helper", Account: "self", Approval: approval})
}

// approved stores an approval of these lines that this person gave and their connection took,
// with changes to its row, and answers its id.
func (w *tickWorld) approved(person string, lines []string, changes map[string]any) string {
	w.t.Helper()
	id := fmt.Sprintf("approval-%d", time.Now().UnixNano())
	row := map[string]any{"requestHash": id, "says": "Shall this be done?", "details": append([]string{"In words of the app."}, lines...), "digest": "digest", "subject": "people.change",
		"assistant": "helper", "userId": "v1:identity:user:" + person, "sessionId": "session-of-" + person, "account": "self", "state": "taken",
		"approvedBy": "v1:identity:user:" + person, "identityId": "v1:identity:identity:passkey-of-" + person, "expiresAt": time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)}
	maps.Copy(row, changes)
	w.stores(approvalKind, id, row)
	return id
}

func (w *tickWorld) stores(concept, id string, row map[string]any) {
	w.t.Helper()
	payload, err := json.Marshal(row)
	require.NoError(w.t, err)
	node := memorynodes.MemoryNode{ID: concept + ":" + id, Concept: concept, Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), CreatedBy: "test", Schema: json.RawMessage(`{}`), Payload: payload}
	_, err = accessEngineState.db.NewInsert().Model(&node).Exec(w.t.Context())
	require.NoError(w.t, err)
}

// passkey stores one of this person, which works or has ended.
func (w *tickWorld) passkey(id, person, kind string, active bool) {
	w.t.Helper()
	w.stores("v1:identity:identity", id, map[string]any{"active": active, "userId": "v1:identity:user:" + person, "identityType": kind, "label": "A passkey", "credentials": map[string]any{"credentialId": id, "publicKey": "key"}})
}

func (w *tickWorld) isUsed(approval string) (used bool) {
	w.t.Helper()
	require.NoError(w.t, accessEngineState.db.NewRaw(`SELECT coalesce(payload->>'usedAt', '') <> '' FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`, approvalKind+":"+approval).Scan(w.t.Context(), &used))
	return used
}

// writes is how many versions of rows there are.
func (w *tickWorld) writes() (count int) {
	w.t.Helper()
	require.NoError(w.t, accessEngineState.db.NewRaw(`SELECT count(*) FROM "MemoryNodes"`).Scan(w.t.Context(), &count))
	return count
}

func newConnectedOrganization(t *testing.T) *tickWorld {
	t.Helper()
	w := newOrganization(t)
	t.Cleanup(func() {
		_, err := accessEngineState.db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where("concept IN (?)", bun.In([]string{approvalKind, "v1:identity:identity"})).Exec(context.Background())
		require.NoError(t, err)
	})
	for _, person := range []string{w.owner, w.manager} {
		w.passkey("passkey-of-"+person, person, "passkey", true)
	}
	w.passkey("ended", w.owner, "passkey", false)
	w.passkey("no-passkey", w.owner, "badge", true)
	return w
}

// linesOf is what an approval has to say, as an answer gives it.
func linesOf(t *testing.T, answer any) (lines []string) {
	t.Helper()
	for _, line := range answer.(map[string]any)["approval"].([]any) {
		lines = append(lines, line.(string))
	}
	require.NotEmpty(t, lines)
	return lines
}

func about(t *testing.T, list any, person string) map[string]any {
	t.Helper()
	for _, one := range list.([]any) {
		if one := one.(map[string]any); one["userId"] == person {
			return one
		}
	}
	t.Fatalf("%s is not in %v", person, list)
	return nil
}

// A CHANGE THROUGH A CONNECTION NEEDS AN APPROVAL OF ITS PERSON FOR JUST THAT, AND USES IT UP.
//
// Any other is refused as none is, and nothing is stored.
func TestAConnectionChangesTheTeamWithAnApproval(t *testing.T) {
	type change struct {
		name  string
		args  map[string]any
		lines []string
	}
	user := func(person string) map[string]any { return map[string]any{"userId": person} }
	leaves := func(w *tickWorld, people ...string) {
		for _, person := range people {
			w.has(person, post)
			w.change(person, `{place: "member", broughtInBy: "`+w.second+`", leavesAt: "`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"}`)
		}
	}
	role := func(w *tickWorld, does string, args map[string]any) change {
		checked := w.asks(w.owner, "roleCheck", with(args, "change", does))
		require.Equal(t, true, checked["ok"], "%v", checked)
		call := map[string]string{"save": "roleSave", "reset": "roleReset", "delete": "roleDelete"}[does]
		if args["roleId"] != nil {
			args = with(args, "revision", checked["revision"])
		}
		return change{call, args, linesOf(t, checked)}
	}
	removed := func(w *tickWorld) {
		w.has(w.member, post)
		check := w.asks(w.owner, "personRemoveCheck", user(w.member))
		require.Equal(t, true, w.asks(w.owner, "personRemove", with(user(w.member), "revision", check["revision"]))["ok"])
	}
	// Each is the change, and the same about another role or person.
	for name, makes := range map[string]func(w *tickWorld) (is change, another []string){
		"a new role": func(w *tickWorld) (change, []string) {
			return role(w, "save", map[string]any{"name": "Desk", "permissions": []string{see}}), []string{"Make the role “Till”."}
		},
		"a role changed": func(w *tickWorld) (change, []string) {
			desk, till := w.makes(w.owner, "Desk", see), w.makes(w.owner, "Till", see)
			return role(w, "save", map[string]any{"roleId": desk, "name": "Counter", "permissions": []string{see, send}}),
				role(w, "save", map[string]any{"roleId": till, "name": "Till", "permissions": []string{see, send}}).lines
		},
		"a role put back": func(w *tickWorld) (change, []string) {
			save := role(w, "save", map[string]any{"roleId": post, "name": "Mail", "permissions": []string{see}})
			require.Equal(t, true, w.asks(w.owner, "roleSave", save.args)["ok"])
			return role(w, "reset", map[string]any{"roleId": post}), []string{"Put back the role “Mail” (another)."}
		},
		"a role deleted": func(w *tickWorld) (change, []string) {
			desk, till := w.makes(w.owner, "Desk", see), w.makes(w.owner, "Till", see)
			return role(w, "delete", map[string]any{"roleId": desk}), role(w, "delete", map[string]any{"roleId": till}).lines
		},
		"the roles of a person": func(w *tickWorld) (change, []string) {
			args := func(person string) map[string]any { return with(user(person), "roleIds", []string{post}) }
			check, other := w.asks(w.owner, "personRolesCheck", args(w.member)), w.asks(w.owner, "personRolesCheck", args(w.other))
			return change{"personRolesSet", with(args(w.member), "revision", check["rolesRevision"]), linesOf(t, check)}, linesOf(t, other)
		},
		"the permissions of a person": func(w *tickWorld) (change, []string) {
			args := func(person string) map[string]any { return with(user(person), "permissions", []string{see, stamp}) }
			check, other := w.asks(w.owner, "personPermissionsCheck", args(w.member)), w.asks(w.owner, "personPermissionsCheck", args(w.other))
			return change{"personPermissionsSet", with(args(w.member), "revision", check["rolesRevision"]), linesOf(t, check)}, linesOf(t, other)
		},
		"a removal": func(w *tickWorld) (change, []string) {
			w.has(w.member, post)
			w.has(w.other, post)
			check := w.asks(w.owner, "personRemoveCheck", user(w.member))
			return change{"personRemove", with(user(w.member), "revision", check["revision"]), linesOf(t, check)},
				linesOf(t, w.asks(w.owner, "personRemoveCheck", user(w.other)))
		},
		"one person kept": func(w *tickWorld) (change, []string) {
			leaves(w, w.member, w.other)
			leaving := w.asks(w.owner, "peopleRemoved", nil)["leaving"]
			one, both := linesOf(t, about(t, leaving, w.member)), linesOf(t, about(t, leaving, w.other))
			return change{"peopleKeep", map[string]any{"userIds": []string{w.member}}, one}, append(both, one...)
		},
		"two people kept": func(w *tickWorld) (change, []string) {
			leaves(w, w.member, w.other)
			leaving := w.asks(w.owner, "peopleRemoved", nil)["leaving"]
			one, two := linesOf(t, about(t, leaving, w.member)), linesOf(t, about(t, leaving, w.other))
			return change{"peopleKeep", map[string]any{"userIds": []string{w.member, w.other}}, append(slices.Clone(two), one...)}, one
		},
		"a return": func(w *tickWorld) (change, []string) {
			removed(w)
			is := about(t, w.asks(w.owner, "peopleRemoved", nil)["people"], w.member)
			return change{"personBringBack", map[string]any{"userId": w.member, "roleIds": []string{post}, "revision": is["revision"]}, linesOf(t, is)},
				[]string{"Bring “member” (another) back to the team."}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newConnectedOrganization(t)
			is, another := makes(w)
			by := w.owner
			refused := func(why string, ctx context.Context) {
				t.Helper()
				before := w.writes()
				answer, err := w.ask(ctx, called(is.name, is.args))
				require.ErrorContains(t, err, componentAuth.PersonSessionRequired, "%s: %v", why, answer)
				require.Equal(t, before, w.writes(), why)
			}
			refused("no approval", w.through(by, ""))
			refused("one that is not there", w.through(by, "nobodys"))
			ago := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339Nano) }
			for why, changes := range map[string]map[string]any{
				"somebody else's":              {"userId": "v1:identity:user:" + w.manager},
				"approved by somebody else":    {"approvedBy": "v1:identity:user:" + w.manager},
				"a device's":                   {"userId": "", "sessionId": "", "account": "", "assistant": ""},
				"another connection's":         {"sessionId": "another-session"},
				"of another account":           {"account": "client"},
				"used":                         {"usedAt": ago(time.Second)},
				"over":                         {"expiresAt": ago(memql.ApprovalServesAfter + time.Second)},
				"nobody has answered yet":      {"state": "waiting"},
				"not given out":                {"state": "approved"},
				"declined":                     {"state": "declined"},
				"about another":                {"details": another},
				"about nothing":                {"details": []string{}},
				"only in the app's own words":  {"details": []string{}, "says": is.lines[0]},
				"with the line inside another": {"details": []string{"Not this: " + is.lines[0]}},
				"by a passkey that ended":      {"identityId": "v1:identity:identity:ended"},
				"by somebody else's passkey":   {"identityId": "v1:identity:identity:passkey-of-" + w.manager},
				"by what is no passkey":        {"identityId": "v1:identity:identity:no-passkey"},
				"by none that is there":        {"identityId": "v1:identity:identity:nobodys"},
				"by none":                      {"identityId": ""},
			} {
				refused(why, w.through(by, w.approved(by, is.lines, changes)))
			}
			// Every other operation, about the same people or role.
			operations := [][2]string{{"Change the role ", "."}, {"Put back the role ", "."}, {"Delete the role ", "."}, {"Change the roles of ", "."}, {"Change the permissions of ", "."},
				{"Take ", " off the team."}, {"Keep ", " on the team."}, {"Bring ", " back to the team."}}
			swapped := 0
			for _, does := range operations {
				line := is.lines[0]
				if !strings.HasPrefix(line, does[0]+"“") {
					continue
				}
				whom := strings.TrimSuffix(strings.TrimPrefix(line, does[0]), does[1])
				for _, other := range operations {
					if other != does {
						swapped++
						refused("to "+other[0], w.through(by, w.approved(by, []string{other[0] + whom + other[1]}, nil)))
					}
				}
			}
			require.Equal(t, name != "a new role", swapped == 7)
			// The right line, and beside it one of each other change.
			for _, does := range append(operations, [2]string{"Make the role ", "."}) {
				refused("and to "+does[0], w.through(by, w.approved(by, append(slices.Clone(is.lines), does[0]+"“Somebody” (another)"+does[1]), nil)))
			}

			// The connection works in a client's account, whatever the approval says.
			good := w.approved(by, is.lines, map[string]any{"account": "client"})
			elsewhere := componentAuth.ContextWithAssistantSession(w.as(by, map[string]any{"class": "assistant"}), componentAuth.AssistantCaller{
				UserID: "v1:identity:user:" + by, SessionID: "session-of-" + by, Account: "client", Approval: good})
			refused("a connection in a client's account", elsewhere)

			// The right one, taken in its last second, is used once.
			right := w.approved(by, is.lines, map[string]any{"expiresAt": ago(memql.ApprovalServesAfter - 30*time.Second)})
			answer, err := w.ask(w.through(by, right), called(is.name, is.args))
			require.NoError(t, err)
			require.Equal(t, true, answer["ok"], "%v", answer)
			require.True(t, w.isUsed(right))
			var noted int
			require.NoError(t, accessEngineState.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->'detail'->>'approvalId' = ? AND payload->'detail'->>'assistant' = 'helper'`, right).Scan(t.Context(), &noted))
			require.Positive(t, noted, "the log")
			refused("the same one again", w.through(by, right))
		})
	}
}

// AN APPROVAL GIVES NO RIGHT. Whoever may not make the change is refused as in their own session,
// and the approval is not used up by that.
func TestAnApprovalGivesNoRight(t *testing.T) {
	w := newConnectedOrganization(t)
	w.has(w.member, post)
	w.has(w.other, post)
	user := func(person string) map[string]any { return map[string]any{"userId": person} }
	refused := func(by, name string, args map[string]any, lines []string) {
		t.Helper()
		own := w.asks(by, name, args)
		require.Equal(t, false, own["ok"], "%v", own)
		approval := w.approved(by, lines, nil)
		before := w.writes()
		answer, err := w.ask(w.through(by, approval), called(name, args))
		require.NoError(t, err)
		require.Equal(t, own, answer)
		require.Equal(t, before, w.writes())
		require.False(t, w.isUsed(approval))
	}
	shown := w.asks(w.manager, "personPermissions", user(w.member))
	money := with(with(user(w.member), "permissions", []string{stamp}), "revision", shown["rolesRevision"])
	refused(w.manager, "personPermissionsSet", money, memql.ApprovalOfTicks("member", w.member))
	require.Empty(t, w.ticks(w.member))
	refused(w.manager, "roleSave", map[string]any{"name": "Till", "permissions": []string{stamp}}, []string{"Make the role “Till”."})
	refused(w.owner, "roleSave", map[string]any{"name": "Till", "permissions": []string{stamp}}, []string{"Make the role “Till”."})

	own := w.asks(w.owner, "personPermissions", user(w.owner))
	refused(w.owner, "personRolesSet", map[string]any{"userId": w.owner, "roleIds": []string{post}, "revision": own["rolesRevision"]}, memql.ApprovalOfRoles("owner", w.owner))
	refused(w.manager, "personRemove", with(user(w.owner), "revision", "any"), memql.ApprovalOfRemoval("owner", w.owner))
	refused(w.owner, "personRemove", with(user(w.second), "revision", "any"), memql.ApprovalOfRemoval("second", w.second))
	refused(w.owner, "personRolesSet", map[string]any{"userId": w.member, "roleIds": []string{}, "revision": shown["rolesRevision"]}, memql.ApprovalOfRoles("member", w.member))
	refused(w.owner, "personRolesSet", map[string]any{"userId": w.member, "roleIds": []string{post}, "revision": "another"}, memql.ApprovalOfRoles("member", w.member))
	w.change(w.member, `{place: "member", leavesAt: "`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"}`)
	refused(w.manager, "peopleKeep", map[string]any{"userIds": []string{w.member}}, memql.ApprovalOfKeeping("member", w.member))

	// Whom the Owner removed the Owner alone brings back.
	check := w.asks(w.owner, "personRemoveCheck", user(w.other))
	require.Equal(t, true, w.asks(w.owner, "personRemove", with(user(w.other), "revision", check["revision"]))["ok"])
	gone := about(t, w.asks(w.manager, "peopleRemoved", nil)["people"], w.other)
	refused(w.manager, "personBringBack", map[string]any{"userId": w.other, "roleIds": []string{post}, "revision": gone["revision"]}, linesOf(t, gone))
	// What stays with the person's own session, whatever was approved.
	_, err := w.ask(w.through(w.owner, w.approved(w.owner, []string{"Go on."}, nil)), called("erasingGoOn", map[string]any{"since": "any"}))
	require.ErrorContains(t, err, componentAuth.PersonSessionRequired)
}

// EACH LINE HAS ROOM ON THE PAGE, with the longest name and an id as the Engine makes them, and
// the page shows it as it is. Two long names that differ at either end differ there too.
func TestALineOfAnApprovalHasRoomOnThePage(t *testing.T) {
	const id = "2b8b1950-ea60-4f9f-8fb6-df0a991785ee"
	long := strings.Repeat("W", 300)
	role := func(id, does, name string) []string {
		is := memql.TeamRole{TeamRole: componentAuth.TeamRole{ID: id, Name: name}}
		return memql.RoleOutcome{Before: is, Role: is}.Approval(does)
	}
	for does, says := range map[string]func(name string) []string{
		"make":        func(name string) []string { return role("", memql.RoleSaved, name[:min(len(name), 60)]) },
		"change":      func(name string) []string { return role(id, memql.RoleSaved, name) },
		"put back":    func(name string) []string { return role(id, memql.RoleReset, name) },
		"delete":      func(name string) []string { return role(id, memql.RoleDeleted, name) },
		"roles":       func(name string) []string { return memql.ApprovalOfRoles(name, id) },
		"permissions": func(name string) []string { return memql.ApprovalOfTicks(name, id) },
		"remove":      func(name string) []string { return memql.ApprovalOfRemoval(name, id) },
		"bring back":  func(name string) []string { return memql.ApprovalOfReturn(name, id) },
		"keep":        func(name string) []string { return memql.ApprovalOfKeeping(name, id) },
	} {
		lines := says(long)
		require.Len(t, lines, 1, does)
		require.LessOrEqual(t, utf8.RuneCountInString(lines[0]), identity.MostApprovalLineCharacters, does)
		require.Equal(t, lines[0], identity.ShownName(lines[0]), does)
		require.Contains(t, says("\u3164")[0], "“a name that does not show”", does)
		if does != "make" {
			require.Contains(t, lines[0], id, does)
			require.NotEqual(t, says("A"+long), says("B"+long), does)
			require.NotEqual(t, says(long+"A"), says(long+"B"), does)
			require.Contains(t, says(strings.Repeat("W", 52))[0], "“"+strings.Repeat("W", 52)+"”", does)
		}
	}
}

// One approval serves one of two calls at once.
func TestAnApprovalIsUsedOnceOfTwoAtOnce(t *testing.T) {
	w := newConnectedOrganization(t)
	approval := w.approved(w.owner, []string{"Make the role “Desk”."}, nil)
	ctx := w.through(w.owner, approval)
	call := called("roleSave", map[string]any{"name": "Desk", "permissions": []string{see}})
	var errs [2]error
	var both sync.WaitGroup
	w.whileAuthorityIsHeld(func(_ bun.Tx, waiting func(int)) {
		for i := range errs {
			both.Add(1)
			go func() {
				defer both.Done()
				_, errs[i] = w.eng.Execute(componentAuth.ContextWithGrantMemo(ctx), "builtin "+call)
			}()
		}
		waiting(2)
	})
	both.Wait()
	if errs[0] != nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	require.NoError(t, errs[0])
	require.ErrorContains(t, errs[1], componentAuth.PersonSessionRequired)
	require.True(t, w.isUsed(approval))
}

// What somebody may change is told by their place and rights, and beside it that a connection
// needs an approval for it.
func TestAConnectionIsToldThatAChangeNeedsAnApproval(t *testing.T) {
	w := newConnectedOrganization(t)
	for name, args := range map[string]map[string]any{"rolesList": nil, "permissionsOffered": nil, "personPermissions": {"userId": w.member}} {
		own := w.asks(w.manager, name, args)
		require.Equal(t, []any{true, false}, []any{own["mayChange"], own["needsApproval"]}, name)
		answer, err := w.ask(w.through(w.manager, ""), called(name, args))
		require.NoError(t, err)
		require.Equal(t, []any{true, true, ""}, []any{answer["mayChange"], answer["needsApproval"], answer["message"]}, name)
		answer["needsApproval"] = false
		require.Equal(t, own, answer, name)
		token, err := w.ask(w.as(w.manager, map[string]any{"pat_id": "a-token"}), called(name, args))
		require.NoError(t, err)
		require.Equal(t, []any{false, false}, []any{token["mayChange"], token["needsApproval"]}, name)
	}
	answer, err := w.ask(w.through(w.manager, ""), called("personPermissions", map[string]any{"userId": w.manager}))
	require.NoError(t, err)
	require.Equal(t, []any{false, true}, []any{answer["mayChange"], answer["needsApproval"]}, "their own")
}
