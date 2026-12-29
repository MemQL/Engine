package app

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/badge"
	"github.com/MemQL/Engine/component/identity/pat"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// WHAT PEOPLE STILL WRITE THEMSELVES, OF THE RECORDS THE SERVER WRITES.
//
// Their own name, picture and preferences, a personal access token and a badge
// of their own, and whoever manages people makes one of a lower role. Asked of
// a node over both of its routes, by a person of each role and by one of each
// other name a role goes by.

const aHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestPeopleKeepTheWritesThatAreTheirs(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	user, viewer := n.someone(t, "user"), n.someone(t, "viewer")
	const picture = "data:image/png;base64,iVBORw0KGgo="
	of := func(p *rulePerson) map[string]any { return n.stored(t, personKind)[p.user] }

	own := []struct {
		name  string
		args  map[string]any
		field string
		want  any
	}{
		{"updateMyName", map[string]any{"firstName": "Given", "lastName": "Family", "displayName": "Given Family"}, "displayName", "Given Family"},
		{"updateMyPreferences", map[string]any{"language": "en-US", "notifications": true, "timezone": "UTC"}, "preferences",
			map[string]any{"language": "en-US", "notifications": true, "timezone": "UTC"}},
		{"setMyAvatar", map[string]any{"avatar": picture}, "avatar", picture},
		{"clearMyAvatar", nil, "avatar", ""},
	}
	for _, p := range []*rulePerson{n.owner, n.developer, n.admin, n.writer, user} {
		before := of(p)
		for _, w := range own {
			for _, got := range p.everyRoute(t, rendered("mutation", w.name, w.args)) {
				require.Empty(t, got.refused, "%s, as the %s: %s", got.route, p.role, w.name)
			}
			assert.Equal(t, w.want, of(p)[w.field], "%s, as the %s", w.name, p.role)
		}
		after := of(p)
		assert.Equal(t, before["role"], after["role"], "a change to one's own row keeps the role")
		assert.Equal(t, before["primaryEmail"], after["primaryEmail"], "and the address")
	}
	// Whoever only reads writes none of that, their own row included. They ask for the
	// deletion of their account and call it off, as anybody does who may read.
	for _, p := range []*rulePerson{n.reader, viewer} {
		before := of(p)
		for _, w := range own {
			for _, got := range p.everyRoute(t, rendered("mutation", w.name, w.args)) {
				assert.Contains(t, got.refused, "holds no create capability on the data plane", "%s, as the %s: %s", got.route, p.role, w.name)
			}
		}
		assert.Equal(t, before, of(p))
		for _, name := range []string{"scheduleMyAccountDeletion", "cancelMyScheduledDeletion"} {
			for _, got := range p.everyRoute(t, rendered("mutation", name, nil)) {
				assert.Empty(t, got.refused, "%s, as the %s: %s", got.route, p.role, name)
			}
		}
		assert.Equal(t, with(before, "deletionScheduledAt", ""), of(p))
	}

	// A person is made by somebody who manages people, below their own role.
	makes := map[*rulePerson]map[string]bool{
		n.owner:     {"developer": true, "admin": true, "writer": true, "user": true, "reader": true, "viewer": true, "owner": false},
		n.developer: {"admin": true, "writer": true, "user": true, "reader": true, "viewer": true, "developer": false, "owner": false},
		n.admin:     {"writer": true, "user": true, "reader": true, "viewer": true, "admin": false, "developer": false, "owner": false},
		n.writer:    {"viewer": false, "reader": false, "user": false, "writer": false, "admin": false},
		user:        {"viewer": false, "reader": false, "user": false, "writer": false, "admin": false},
		n.reader:    {"viewer": false, "reader": false},
		viewer:      {"viewer": false, "reader": false},
	}
	for by, roles := range makes {
		for role, may := range roles {
			for i, over := range []func(*testing.T, string) ruleAnswer{by.overTheStream, by.overHTTP} {
				id := fmt.Sprintf("a-%s-by-the-%s-%d", role, by.role, i)
				got := over(t, rendered("mutation", "createUser", map[string]any{
					"userId": id, "displayName": "Made", "primaryEmail": id + "@example.test", "role": role}))
				made := n.stored(t, personKind)[personKind+":"+id]
				if !may {
					assert.NotEmpty(t, got.refused, "%s: %s", got.route, id)
					assert.Nil(t, made, "%s: %s", got.route, id)
					continue
				}
				assert.Empty(t, got.refused, "%s: %s", got.route, id)
				assert.Equal(t, role, made["role"], "%s: %s", got.route, id)
			}
		}
	}

	// A personal access token of one's own: made, listed, ended, and good for its
	// person in between, to the verifier as the identity node builds it.
	tokens := &pat.Verifier{Store: &pat.Store{Engine: n.app.engine}, Users: &patUserLookup{store: n.store}}
	for _, p := range []*rulePerson{n.owner, n.developer, n.admin, n.writer, user} {
		for i, over := range []func(*testing.T, string) ruleAnswer{p.overTheStream, p.overHTTP} {
			id := fmt.Sprintf("a-token-of-the-%s-%d", p.role, i)
			token, hash, err := pat.Mint()
			require.NoError(t, err)
			got := over(t, rendered("mutation", "createPATIdentity", map[string]any{"identityId": id, "userId": p.user, "label": id, "keyHash": hash}))
			require.Empty(t, got.refused, "%s, as the %s", got.route, p.role)
			claims, err := tokens.VerifyToken(context.Background(), token)
			require.NoError(t, err, "%s: the %s's token", got.route, p.role)
			assert.Equal(t, p.user, claims.UserId)
			listed := map[any]any{}
			for _, row := range over(t, "query patIdentitiesForSelf()").rows {
				listed[row["label"]] = row["active"]
			}
			assert.Equal(t, true, listed[id], "%s: the %s's own list: %v", got.route, p.role, listed)
			require.Empty(t, over(t, rendered("mutation", "revokePATIdentity", map[string]any{"identityId": id})).refused, "%s, as the %s", got.route, p.role)
			_, err = tokens.VerifyToken(context.Background(), token)
			assert.ErrorIs(t, err, pat.ErrPATRevoked, "%s: the %s's token", got.route, p.role)
		}
	}
}

// A REQUEST WITH A PERSONAL ACCESS TOKEN IS ON ITS PERSON'S TRAIL, which says which
// of their tokens it was. It is about no session, and names none. The verifier and
// the trail are as the identity node builds them.
func TestARequestWithAPersonalAccessTokenIsOnItsPersonsTrail(t *testing.T) {
	n := startRuleNode(t)
	var log strings.Builder
	tokens := &pat.Verifier{Store: &pat.Store{Engine: n.app.engine}, Users: &patUserLookup{store: n.store}, Audit: &identity.SlogAuditLogger{
		Logger: slog.New(slog.NewTextHandler(&log, nil)), DB: &identity.EngineAuditSink{Engine: n.app.engine}, Activity: &identity.ActivitySink{Engine: n.app.engine}}}
	token, hash, err := pat.Mint()
	require.NoError(t, err)
	made := n.writer.overTheStream(t, rendered("mutation", "createPATIdentity", map[string]any{"identityId": "their-token", "userId": n.writer.user, "label": "Theirs", "keyHash": hash}))
	require.Empty(t, made.refused)
	_, err = tokens.VerifyToken(t.Context(), token)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(log.String(), "\n"), "the request alone is on the node's log: %s", log.String())

	for _, got := range n.writer.everyRoute(t, "query authActivityForSelf()") {
		require.Len(t, got.rows, 1, "%s: %s%s", got.route, got.text, got.refused)
		assert.Equal(t, "pat_auth_accepted", got.rows[0]["action"], got.route)
		assert.Equal(t, "their-token", got.rows[0]["actorIdentityId"], got.route)
		assert.Empty(t, got.rows[0]["sessionId"], got.route)
	}
	assert.Empty(t, n.reader.overTheStream(t, "query authActivityForSelf()").rows)
}

// A person is themselves whichever form of their id their token has. The sign-in
// that makes a person gives them a token with the bare form, later ones have the
// canonical form, and a program sends either. What whoever manages people does
// to an account of a lower role, they do to their own, and to no equal's.
func TestAPersonIsThemselvesInEitherFormOfTheirId(t *testing.T) {
	rolesDecide(t)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", "https://identity.example.test")
	n := startRuleNode(t)
	tokens := &pat.Store{Engine: n.app.engine}
	forms := map[string]func(string) string{
		"bare":      memqlengine.BareShortId,
		"canonical": func(id string) string { return personKind + ":" + memqlengine.BareShortId(id) },
	}
	// asked is the node's own line about a refusal of an administrator's
	// message, and empty when it was done.
	asked := func(t *testing.T, p *rulePerson, msg *memqlv1.IdentityAdminMsg) string {
		t.Helper()
		reply := p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: msg}}).GetIdentityAdminResult()
		require.NotNil(t, reply)
		if reply.GetOk() {
			return ""
		}
		return n.reason(t, reply.GetErrorId(), msg.String())
	}

	for _, role := range []string{"admin", "developer"} {
		for inToken, token := range forms {
			for inRequest, request := range forms {
				t.Run(role+", "+inToken+" in the token, "+inRequest+" in the request", func(t *testing.T) {
					me, equal := n.connect(t, role, token(n.person(t, role))), n.someone(t, role)
					lowered := n.connect(t, role, token(n.person(t, role)))
					setRole := func(user string) *memqlv1.IdentityAdminMsg {
						return &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_SetUserRole{
							SetUserRole: &memqlv1.SetUserRoleRequest{UserId: request(user), Role: "writer"}}}
					}
					// The equal first: the last of these ends the session they ask with.
					for _, whose := range []*rulePerson{equal, me} {
						id := request(whose.user)
						_, hash, err := pat.Mint()
						require.NoError(t, err)
						require.NoError(t, tokens.Create(standingWriter(), "token-of-"+whose.sid, whose.user, "a laptop", hash))
						another := n.signIn(t, n.cluster, whose.user)
						require.Empty(t, whose.overHTTP(t, "mutation scheduleMyAccountDeletion()").refused)

						for _, did := range []struct{ what, refused string }{
							{"change the name", me.overHTTP(t, rendered("builtin", "setUserDisplayName", map[string]any{"userId": id, "displayName": "Another Name"})).refused},
							{"change the profile", asked(t, me, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_UpdateUserProfile{
								UpdateUserProfile: &memqlv1.UpdateUserProfileRequest{UserId: id, DisplayName: "A Third Name"}}})},
							{"call the deletion off", me.overHTTP(t, rendered("builtin", "cancelUserDeletion", map[string]any{"userId": id})).refused},
							{"issue a link to enrol a passkey", asked(t, me, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_IssueEnrolmentLink{
								IssueEnrolmentLink: &memqlv1.IssueEnrolmentLinkRequest{UserId: id}}})},
							{"end a token", asked(t, me, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_RevokeUserToken{
								RevokeUserToken: &memqlv1.RevokeUserTokenRequest{IdentityId: "token-of-" + whose.sid}}})},
							{"end another session", me.overTheStream(t, rendered("builtin", "revokeUserSession", map[string]any{"sessionId": another.sid})).refused},
							{"end the session they ask with", me.overHTTP(t, rendered("builtin", "revokeUserSession", map[string]any{"sessionId": whose.sid})).refused},
						} {
							if whose == me {
								assert.Empty(t, did.refused, "%s, of their own", did.what)
							} else {
								assert.Contains(t, did.refused, "not one your role may act on", "%s, of an equal's", did.what)
							}
						}
					}

					assert.Contains(t, asked(t, lowered, setRole(equal.user)), "you do not outrank that person")
					assert.Empty(t, asked(t, lowered, setRole(lowered.user)), "take a lower role")
					people := n.stored(t, personKind)
					assert.Equal(t, role, people[equal.user]["role"])
					assert.Equal(t, "writer", people[forms["canonical"](lowered.user)]["role"])
				})
			}
		}
	}
}

// with is the arguments and one more.
func with(args map[string]any, name string, value any) map[string]any {
	out := maps.Clone(args)
	out[name] = value
	return out
}

// The two messages that register and end an operator badge, over the stream.
// Who may act on whom is adminops' table (component/identity/adminops,
// badges_test.go). This holds the messages to it with real rows.
func TestBadgesAreRegisteredAndEndedOverTheStream(t *testing.T) {
	bothWays(t, badgesAreRegisteredAndEndedOverTheStream)
}

func badgesAreRegisteredAndEndedOverTheStream(t *testing.T) {
	n := startRuleNode(t)
	const kind = "v1:identity:identity"

	register := func(p *rulePerson, number, owner string) *memqlv1.CreateBadgeResult {
		t.Helper()
		reply := p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_CreateBadge{
			CreateBadge: &memqlv1.CreateBadgeMsg{RequestId: "register-" + p.role, BadgeId: number, Label: "floor badge " + number, OwnerUserId: owner}}})
		require.NotNil(t, reply.GetCreateBadgeResult(), "%v", reply)
		return reply.GetCreateBadgeResult()
	}
	end := func(p *rulePerson, identityId string) *memqlv1.RevokeBadgeResult {
		t.Helper()
		reply := p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_RevokeBadge{
			RevokeBadge: &memqlv1.RevokeBadgeMsg{RequestId: "end-" + p.role, IdentityId: identityId}}})
		require.NotNil(t, reply.GetRevokeBadgeResult(), "%v", reply)
		return reply.GetRevokeBadgeResult()
	}
	stored := func(identityId string) map[string]any {
		t.Helper()
		row := n.stored(t, kind)[identityId]
		require.NotNil(t, row, "no row %s", identityId)
		return row
	}

	// One's own: registered, listed, ended.
	own := register(n.writer, "1", "")
	require.True(t, own.GetSuccess(), "%s", own.GetErrorCode())
	assert.Equal(t, "register-writer", own.GetRequestId())
	assert.Equal(t, n.writer.user, own.GetOwnerUserId())
	row := stored(own.GetIdentityId())
	assert.Equal(t, "badge", row["identityType"])
	assert.Equal(t, n.writer.user, row["userId"])
	assert.Equal(t, badge.HashBadgeId("1"), row["credentials"].(map[string]any)["keyHash"])
	listed := n.writer.overTheStream(t, "query badgesForSelf()")
	require.Len(t, listed.rows, 1, listed.text)
	assert.Equal(t, "floor badge 1", listed.rows[0]["label"])
	assert.Equal(t, "already_registered", register(n.admin, "1", "").GetErrorCode(), "one number is one person's")

	// Somebody else's: an admin for a person below them, and for nobody above.
	writers := register(n.admin, "2", n.writer.user)
	require.True(t, writers.GetSuccess(), "%s", writers.GetErrorCode())
	for _, refused := range []struct {
		by          *rulePerson
		owner, code string
	}{
		{n.admin, n.owner.user, "permission_denied"},
		{n.writer, n.owner.user, "permission_denied"},
		{n.writer, n.admin.user, "permission_denied"},
		{n.owner, "nobody", "not_found"},
	} {
		got := register(refused.by, "3", refused.owner)
		assert.False(t, got.GetSuccess())
		assert.Equal(t, refused.code, got.GetErrorCode(), "the %s registers a badge for %s", refused.by.role, refused.owner)
		assert.NotEmpty(t, got.GetErrorId())
	}
	owners := register(n.owner, "4", "")
	require.True(t, owners.GetSuccess(), "%s", owners.GetErrorCode())

	// Whoever manages people finds the badges of one of them, without the hash of
	// a number, and ends one with the id as it was found.
	ofTheWriter := rendered("query", "badgeIdentitiesForUser", map[string]any{"userId": n.writer.user})
	var found string
	others := []*rulePerson{n.writer, n.reader}
	if auth.PlacesDecide() {
		others = append(others, n.developer)
	}
	for _, p := range n.administrators() {
		for _, got := range p.everyRoute(t, ofTheWriter) {
			require.Empty(t, got.refused, "%s, as the %s", got.route, p.role)
			require.Len(t, got.rows, 2, "%s, as the %s: %s", got.route, p.role, got.text)
			for i, want := range []*memqlv1.CreateBadgeResult{writers, own} {
				assert.Equal(t, memqlengine.BareShortId(want.GetIdentityId()), got.rows[i]["id"], "%s, as the %s", got.route, p.role)
				assert.Equal(t, true, got.rows[i]["active"], "%s, as the %s", got.route, p.role)
			}
			assert.Equal(t, "floor badge 2", got.rows[0]["label"], "%s, as the %s", got.route, p.role)
			assert.NotContains(t, got.text, badge.HashBadgeId("1"), "%s, as the %s", got.route, p.role)
			assert.NotContains(t, got.text, badge.HashBadgeId("2"), "%s, as the %s", got.route, p.role)
			found, _ = got.rows[0]["id"].(string)
		}
	}
	for _, p := range others {
		for _, got := range p.everyRoute(t, ofTheWriter) {
			assert.Contains(t, got.refused, "update on principal", "%s, as the %s", got.route, p.role)
		}
	}

	assert.Equal(t, "permission_denied", end(n.writer, owners.GetIdentityId()).GetErrorCode())
	assert.Equal(t, "permission_denied", end(n.admin, owners.GetIdentityId()).GetErrorCode())
	assert.Equal(t, true, stored(owners.GetIdentityId())["active"])
	assert.Equal(t, "permission_denied", end(n.developer, found).GetErrorCode(), "the shared terminals are the owner's and the admins'")
	assert.True(t, end(n.admin, found).GetSuccess())
	assert.Equal(t, false, stored(writers.GetIdentityId())["active"])
	assert.True(t, end(n.writer, own.GetIdentityId()).GetSuccess())
	assert.Equal(t, false, stored(own.GetIdentityId())["active"])
	assert.True(t, end(n.owner, owners.GetIdentityId()).GetSuccess())

	// Another credential is not a badge, whoever asks to end it.
	require.NoError(t, n.store.CreateIdentityMagicLink(standingWriter(), "link", n.writer.user, "a link"))
	assert.Equal(t, "not_found", end(n.owner, kind+":link").GetErrorCode())
	assert.Equal(t, "permission_denied", end(n.writer, kind+":link").GetErrorCode())
	assert.Equal(t, true, stored(kind + ":link")["active"])

	// Each of them left its entry, naming who asked. The node has entries of its own there, as
	// for the group of the organization, which it makes when it starts.
	var actions []string
	for _, event := range n.stored(t, "v1:identity:auditEvent") {
		if action := fmt.Sprint(event["action"]); event["outcome"] == "success" && strings.HasPrefix(action, "badge_") {
			actions = append(actions, fmt.Sprintf("%s by %s", action, event["actorUserId"]))
		}
	}
	assert.ElementsMatch(t, []string{
		"badge_registered by " + n.writer.user, "badge_registered by " + n.admin.user, "badge_registered by " + n.owner.user,
		"badge_revoked by " + n.admin.user, "badge_revoked by " + n.writer.user, "badge_revoked by " + n.owner.user,
	}, actions)
}
