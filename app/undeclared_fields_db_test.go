package app

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// mountFolder puts a folder into MEMQL_DSL_PATH that declares concepts of a namespace.
func mountFolder(t *testing.T, folder, namespace, concepts string) {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, folder), 0o755))
	for name, body := range map[string]string{
		"memql.toml":     dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render(),
		"namespace.pin":  namespace,
		"concepts.memql": concepts,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(root, folder, name), []byte(body), 0o644))
	}
	t.Setenv("MEMQL_DSL_PATH", root)
	t.Cleanup(func() { memqldsl.UnregisterTree(folder) })
}

// peopleWithMore mounts a folder that declares the engine's person once more, with a
// nickname and with a theme among the preferences. The engine's declaration stands, and
// has neither.
func peopleWithMore(t *testing.T) {
	t.Helper()
	mountFolder(t, "people", "identity", "/// A person, and what they are called.\n@rowAuthz(clusterOwner)\n@belongsTo(cluster)\nconcept user {\n  nickname string @pii\n  preferences { theme string }\n}\n")
}

// holds stores this person's row with more in it, as a node stored it whose person has
// that.
func (n *ruleNode) holds(t *testing.T, user string, more map[string]any) {
	t.Helper()
	row := n.stored(t, personKind)[user]
	require.NotEmpty(t, row)
	maps.Copy(row, more)
	payload, err := json.Marshal(row)
	require.NoError(t, err)
	_, err = n.db.NewInsert().Model(&concept.MemoryNode{
		ID: user, Concept: personKind, Type: concept.NodeTypeObject, CreatedAt: time.Now(),
		CreatedBy: "system:test", Schema: json.RawMessage(`{}`), Payload: payload,
	}).Exec(context.Background())
	require.NoError(t, err)
	n.app.engine.InvalidateCacheForConcept(personKind)
}

// A person whose row holds what the concept does not declare, in the row or in a block of
// it, is changed like any other: they change what is theirs, in that block too, and whoever
// administers them changes the rest and suspends them. Every version keeps it, but for the
// one that their erasure writes. A write that names it is refused.
func TestAPersonIsChangedWhateverElseTheirRowHolds(t *testing.T) {
	bothWays(t, aPersonIsChangedWhateverElseTheirRowHolds)
}

func aPersonIsChangedWhateverElseTheirRowHolds(t *testing.T) {
	peopleWithMore(t)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", "https://identity.example.test")
	n := startRuleNode(t)
	administers := func(msg *memqlv1.IdentityAdminMsg) string {
		reply := n.owner.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: msg}}).GetIdentityAdminResult()
		require.NotNil(t, reply)
		if reply.GetOk() {
			return ""
		}
		return n.reason(t, reply.GetErrorId(), msg.String())
	}
	server := func(user, payload string) string {
		_, err := n.app.engine.Execute(standingWriter(), `mutation identity.updateUser(userId: `+langparser.QuoteString(user)+`, payload: `+payload+`)`)
		if err == nil {
			return ""
		}
		return err.Error()
	}
	held := []struct {
		field  string // of the row
		value  any
		names  string // what the concept does not declare
		named  string // a write that names it
		erased any    // the field once the person is erased
	}{
		{"nickname", "Ace", "nickname", `{nickname: "Bee"}`, nil},
		{"preferences", map[string]any{"language": "en-US", "theme": "dark"}, "theme", `{preferences: {language: "en-US", theme: "dark"}}`, map[string]any{"language": "en-US"}},
	}
	for _, more := range held {
		t.Run(more.field, func(t *testing.T) {
			p := n.someone(t, "writer")
			n.holds(t, p.user, map[string]any{more.field: more.value})
			row := n.stored(t, personKind)[p.user]
			require.Equal(t, more.value, row[more.field])

			// Their preferences, one at a time. The others, and what else is there, stay.
			prefers := map[string]any{}
			if had, ok := row["preferences"].(map[string]any); ok {
				maps.Copy(prefers, had)
			}
			for _, change := range []struct {
				name  string
				value any
			}{{"language", "es-MX"}, {"timezone", "America/Mexico_City"}, {"notifications", true}} {
				t.Run("the person changes their "+change.name, func(t *testing.T) {
					value, err := json.Marshal(change.value)
					require.NoError(t, err)
					assert.Empty(t, p.overHTTP(t, `mutation updateMyPreferences(`+change.name+`: `+string(value)+`)`).refused)
					prefers[change.name] = change.value
					row = n.stored(t, personKind)[p.user]
					assert.Equal(t, prefers, row["preferences"])
				})
			}
			value := row[more.field]

			for _, act := range []struct {
				what  string
				do    func() string
				field string
				want  any
			}{
				{"a write names it", func() string {
					assert.Contains(t, server(p.user, more.named), "additionalProperties '"+more.names+"' not allowed")
					return ""
				}, "active", true},
				{"the person changes their own name", func() string {
					return p.overHTTP(t, `mutation updateMyName(firstName: "Ada", displayName: "Ada")`).refused
				}, "displayName", "Ada"},
				{"the person asks for the deletion of their account and calls it off", func() string {
					return p.overTheStream(t, `mutation scheduleMyAccountDeletion()`).refused + p.overTheStream(t, `mutation cancelMyScheduledDeletion()`).refused
				}, "deletionScheduledAt", ""},
				{"the owner changes the profile", func() string {
					return administers(&memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_UpdateUserProfile{
						UpdateUserProfile: &memqlv1.UpdateUserProfileRequest{UserId: p.user, DisplayName: "Another Name"}}})
				}, "displayName", "Another Name"},
				{"the owner gives a lower role", func() string {
					if auth.PlacesDecide() { // no role is given there
						return server(p.user, `{role: "reader"}`)
					}
					return administers(&memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_SetUserRole{
						SetUserRole: &memqlv1.SetUserRoleRequest{UserId: p.user, Role: "reader"}}})
				}, "role", "reader"},
				{"the owner suspends the person", func() string {
					return administers(&memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{
						SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: p.user, Suspended: true, Reason: "left"}}})
				}, "active", false},
			} {
				t.Run(act.what, func(t *testing.T) {
					assert.Empty(t, act.do())
					row := n.stored(t, personKind)[p.user]
					assert.Equal(t, act.want, row[act.field])
					assert.Equal(t, value, row[more.field])
				})
			}
		})
	}

	t.Run("those whose deletion is due", func(t *testing.T) {
		users := make([]string, len(held))
		for i, more := range held {
			users[i] = n.person(t, "writer")
			n.holds(t, users[i], map[string]any{more.field: more.value, "deletionScheduledAt": time.Now().UTC().AddDate(0, 0, -60).Format(time.RFC3339)})
		}
		done, err := n.app.automationScheduler.TriggerAutomationWithEvent(context.Background(), "accountDeletionSweep", nil)
		require.NoError(t, err)
		require.Equal(t, "completed", done.Status, done.Error)
		for i, more := range held {
			row := n.stored(t, personKind)[users[i]]
			assert.Equal(t, false, row["active"], more.field)
			assert.Empty(t, row["displayName"], more.field)
			assert.Equal(t, more.erased, row[more.field])
		}
	})
}
