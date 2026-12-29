package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/badge"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/pat"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/publicerror"
	"github.com/MemQL/Engine/sdk/go/client"
)

// AN ADMINISTRATOR ENDS WHAT SOMEBODY SIGNS IN WITH, WHATEVER STATE THAT PERSON
// IS IN, AND IS TOLD WHAT CAME OF IT.
//
// Three administrators ask one API node, each through the SDK over a stream of
// their own sign-in: for a session, a personal access token, a badge and an
// enrolment link. They find each in the list that they have of such things, and end
// it with the operation beside that list.
//
//   - Whether the person is suspended makes no difference. A session, a token and a
//     badge are ended by whoever outranks the person, and by nobody else. A developer
//     ends nobody else's badge. A link is ended by whoever lets people in.
//
//   - A person who is not there has no rank, so what goes by rank is an owner's to
//     end.
//
//   - A session that has ended already is said to have ended, and its row keeps
//     how it did.
//
//   - A refusal reaches the caller with a code of its own, and the node's log
//     has it as a refusal.
//
//   - Where places decide the two who may are the Owner and a Manager. A Manager ends nothing
//     of the Owner's and nothing of another Manager's, but the link, and does end a member's
//     badge.
//
// Each asking leaves one audit event, and the event names the person as they
// are, where the operation reads who they are.
func TestAdministratorsEndWhatAPersonSignsInWith(t *testing.T) {
	bothWays(t, administratorsEndWhatAPersonSignsInWith)
}

func administratorsEndWhatAPersonSignsInWith(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cluster, api, log := startAPINode(t, ctx, "an API node whose administrators end sign-ins")
	n := &signInEndings{api: api, cluster: cluster, tokens: &pat.Store{Engine: api.app.engine},
		badges: &badge.Store{Engine: api.app.engine}, links: &enrolment.Store{Engine: api.app.engine}}
	admin, owner := n.administrator(t, ctx, "admin"), n.administrator(t, ctx, "owner")
	administrators := []*administrator{admin, owner}
	places := auth.PlacesDecide()
	if !places {
		administrators = append(administrators, n.administrator(t, ctx, "developer"))
	}

	// asks has an administrator end everything that somebody of a role signs in with.
	// The role is "" for somebody who is not there.
	asks := func(t *testing.T, by *administrator, theirs somebodysSignIns, role string) {
		t.Helper()
		for _, one := range n.signIns(t, ctx) {
			what := fmt.Sprintf("the %s of a person of role %q, asked by the %s", one.what, role, by.role)
			var found []string
			for _, row := range one.listed(by, theirs.user) {
				if user, _ := row["userId"].(string); memqlengine.BareShortId(user) == memqlengine.BareShortId(theirs.user) {
					found = append(found, row["id"].(string))
				}
			}
			// The owner has the session that they ask with, too, and what was not ended.
			at := slices.IndexFunc(found, func(id string) bool { return memqlengine.BareShortId(id) == one.of(theirs) })
			require.GreaterOrEqual(t, at, 0, "%s: the administrators' list", what)
			if role != "owner" || !places {
				require.Len(t, found, 1, "%s: the administrators' list", what)
			}
			ended := found[at]
			id := memqlengine.BareShortId(ended)

			event, says := auditEvent{Action: one.action, Outcome: "success", ActorRole: actsAs(by.role)}, ""
			why := one.isKeptFrom(by.role, role)
			if one.readsThePerson(by.role) {
				event.TargetId, event.TargetEmail, event.Role = theirs.user, theirs.email, actsAs(role)
			}
			if one.what == "badge" && theirs.user == by.user {
				event.Role = "" // their own badge is ended without asking how they stand to its person
			}
			if why != "" {
				event.Outcome, event.FailureReason, says = "blocked", why, codes.PermissionDenied.String()
			}
			if why == "role_not_admin" {
				event.Action = "admin_auth_forbidden"
			}
			assert.Equal(t, says, one.end(by, ended), what)
			assert.Equal(t, why != "", one.stands(theirs), "%s: it stands", what)
			assert.Equal(t, []auditEvent{event}, n.recorded(t, ctx, id), "%s: the event", what)
		}
	}

	for _, suspended := range []bool{false, true} {
		t.Run(fmt.Sprintf("suspended=%t", suspended), func(t *testing.T) {
			for _, role := range []string{"writer", "admin", "developer", "owner"} {
				if role == "owner" && (places || !suspended) {
					continue // there is one owner, who asks
				}
				for _, by := range administrators {
					theirs := n.somebody(t, ctx, role)
					switch {
					case role == "owner":
						// No operation suspends them.
						api.change(t, theirs.user, map[string]any{"role": "owner", "active": false,
							"suspendedAt": time.Now().UTC().Format(time.RFC3339Nano), "suspendedReason": "left"})
					case suspended && slices.Contains(above(role), by.role):
						by.suspend(t, ctx, theirs.user)
					case suspended:
						owner.suspend(t, ctx, theirs.user)
					}
					asks(t, by, theirs, role)
				}
			}
		})
	}

	t.Run("of the owner, where places decide", func(t *testing.T) {
		if !places {
			t.Skip("somebody who was the owner is asked about above")
		}
		for _, by := range administrators {
			asks(t, by, n.signInsOf(t, ctx, owner.user), "owner")
		}
	})

	t.Run("of a person who is not there", func(t *testing.T) {
		for _, by := range administrators {
			theirs := n.somebody(t, ctx, "writer")
			_, err := api.db.NewDelete().Table("MemoryNodes").Where("concept = 'v1:identity:user' AND id = ?", theirs.user).Exec(ctx)
			require.NoError(t, err)
			theirs.email = "" // nobody has it to tell
			asks(t, by, theirs, "")
		}
	})

	t.Run("a session that has ended", func(t *testing.T) {
		theirs := n.somebody(t, ctx, "writer")
		says := func(alreadyEnded bool) {
			t.Helper()
			result, err := admin.queries.RevokeUserSession(ctx, client.RevokeUserSessionArgs{SessionId: theirs.sid})
			require.NoError(t, err)
			require.Len(t, result.Rows(), 1)
			said := result.Rows()[0]
			require.Equal(t, theirs.sid, said["sessionId"], "%v", said)
			assert.Equal(t, alreadyEnded, said["alreadyEnded"], "%v", said)
		}
		_, err := api.store.RevokeAuthSession(identity.ContextWithSystemActor(ctx), theirs.sid, "reuse_detected")
		require.NoError(t, err)
		before := n.versions(t, ctx, theirs.sid)
		require.NotZero(t, before)
		says(true)
		assert.Equal(t, "reuse_detected", n.ended(t, ctx, theirs.sid))
		assert.Equal(t, before, n.versions(t, ctx, theirs.sid), "a session that had ended was written")
		assert.Equal(t, []auditEvent{{Action: "session_revoked_admin", Outcome: "success", TargetId: theirs.user, TargetEmail: theirs.email, ActorRole: actsAs("admin"),
			Role: actsAs("writer"), AlreadyEnded: true, EndedReason: "reuse_detected"}}, n.recorded(t, ctx, theirs.sid))

		// One that stands, and the second asking.
		theirs = n.somebody(t, ctx, "writer")
		says(false)
		says(true)
		require.Equal(t, "admin", n.ended(t, ctx, theirs.sid))
	})

	t.Run("a refusal", func(t *testing.T) {
		theirs := n.somebody(t, ctx, "developer")
		if places {
			theirs = n.signInsOf(t, ctx, owner.user)
		}
		for _, tc := range []struct{ what, sid, code, protocolCode, why string }{
			{"somebody who outranks the caller", theirs.sid, "PermissionDenied", "target_outranks_caller", "not one your role may act on"},
			{"an id no session has", "no-such-session", "NotFound", "session_not_found", "no such session"},
			{"no id", " ", "InvalidArgument", "missing_session_id", "sessionId is required"},
		} {
			_, err := admin.queries.RevokeUserSession(ctx, client.RevokeUserSessionArgs{SessionId: tc.sid})
			var refused *client.QueryError
			require.ErrorAs(t, err, &refused, tc.what)
			assert.Equal(t, tc.code, refused.Code, tc.what)
			assert.Equal(t, tc.protocolCode, refused.ProtocolCode, tc.what)
			assert.Equal(t, publicerror.Message, refused.Message, "%s: the sentence is the log's", tc.what)
			lines := log.linesWith(refused.Reference)
			require.Len(t, lines, 1, tc.what)
			for _, part := range []string{"level=INFO", "failure_kind=refusal", "code=" + tc.protocolCode, tc.protocolCode + ": ", tc.why} {
				assert.Contains(t, lines[0], part, tc.what)
			}
		}
	})
}

// outranks are the administrators above a person of each role. Somebody who is not
// there has no role, and an owner stands above everybody.
var outranks = map[string][]string{
	"writer": {"admin", "developer", "owner"}, "admin": {"developer", "owner"}, "developer": {"owner"}, "owner": {"owner"}, "": {"owner"},
}

// above are the administrators above a person of a role. Where places decide the admin is a
// manager, who stands above every member, and a developer is one.
func above(role string) []string {
	if auth.PlacesDecide() && role == "developer" {
		role = "writer"
	}
	return outranks[role]
}

// actsAs is what the trail calls somebody of a role.
func actsAs(role string) string {
	switch {
	case !auth.PlacesDecide() || role == "" || role == "owner":
		return role
	case role == "admin":
		return "manager"
	}
	return "member"
}

// signInEndings is the node and what its people sign in with.
type signInEndings struct {
	api     *replica
	cluster *standingCluster
	tokens  *pat.Store
	badges  *badge.Store
	links   *enrolment.Store
}

// signIn is one of the things that a person signs in with.
type signIn struct {
	what, action string
	// of is the id of the one that is this person's.
	of func(somebodysSignIns) string
	// listed is what the administrators' list of them shows, for a list of one
	// person's that of this person.
	listed func(by *administrator, user string) []map[string]any
	// end asks for its end, and gives the code of a refusal.
	end func(by *administrator, id string) (refused string)
	// stands says whether its person can still use it.
	stands func(somebodysSignIns) bool
}

// isKeptFrom is why an administrator may not end this of a person of a role, "" when
// they may.
func (s signIn) isKeptFrom(administrator, role string) string {
	switch {
	case s.what == "enrolment link":
		return ""
	case s.what == "badge" && administrator == "developer":
		return "role_not_admin"
	case slices.Contains(above(role), administrator):
		return ""
	case role == "":
		return "target_rank_unknown"
	}
	return "target_outranks_caller"
}

// readsThePerson says whether the operation comes to look at whose it is.
func (s signIn) readsThePerson(administrator string) bool {
	return s.what != "enrolment link" && !(s.what == "badge" && administrator == "developer")
}

func (n *signInEndings) signIns(t *testing.T, ctx context.Context) []signIn {
	rows := func(result *client.Result, err error) []map[string]any {
		t.Helper()
		require.NoError(t, err)
		return result.Rows()
	}
	refusal := func(answer *memqlv1.IdentityAdminResult) string {
		if answer.GetOk() {
			return ""
		}
		return codes.Code(answer.GetErrorCode()).String()
	}
	return []signIn{
		{
			what: "session", action: "session_revoked_admin",
			of: func(theirs somebodysSignIns) string { return theirs.sid },
			listed: func(by *administrator, user string) []map[string]any {
				return rows(by.queries.SessionsForSubjectAdmin(ctx, client.SessionsForSubjectAdminArgs{Subject: user}))
			},
			end: func(by *administrator, id string) string {
				_, err := by.queries.RevokeUserSession(ctx, client.RevokeUserSessionArgs{SessionId: id})
				if err == nil {
					return ""
				}
				var refused *client.QueryError
				require.ErrorAs(t, err, &refused)
				return refused.Code
			},
			stands: func(theirs somebodysSignIns) bool { return n.ended(t, ctx, theirs.sid) == "" },
		},
		{
			what: "personal access token", action: "pat_revoked_admin",
			of: func(theirs somebodysSignIns) string { return theirs.token },
			listed: func(by *administrator, user string) []map[string]any {
				return rows(by.queries.PatIdentitiesForUser(ctx, client.PatIdentitiesForUserArgs{UserId: user}))
			},
			end: func(by *administrator, id string) string {
				return refusal(by.ask(t, ctx, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_RevokeUserToken{
					RevokeUserToken: &memqlv1.RevokeUserTokenRequest{IdentityId: id}}}))
			},
			stands: func(theirs somebodysSignIns) bool {
				row, err := n.tokens.LookupById(standingWriter(), theirs.token)
				require.NoError(t, err)
				return row.Active
			},
		},
		{
			what: "badge", action: "badge_revoked",
			of: func(theirs somebodysSignIns) string { return theirs.badge },
			listed: func(by *administrator, user string) []map[string]any {
				return rows(by.queries.BadgeIdentitiesForUser(ctx, client.BadgeIdentitiesForUserArgs{UserId: user}))
			},
			end: func(by *administrator, id string) string {
				reply, err := by.conn.Dispatcher().SendAndWait(ctx, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_RevokeBadge{
					RevokeBadge: &memqlv1.RevokeBadgeMsg{IdentityId: id}}})
				require.NoError(t, err)
				answer := reply.GetRevokeBadgeResult()
				require.NotNil(t, answer, "%v", reply)
				require.Equal(t, answer.GetSuccess(), answer.GetErrorCode() == "", "%v", answer)
				if answer.GetErrorCode() == "permission_denied" {
					return codes.PermissionDenied.String()
				}
				return answer.GetErrorCode()
			},
			stands: func(theirs somebodysSignIns) bool {
				row, err := n.badges.LookupById(standingWriter(), theirs.badge)
				require.NoError(t, err)
				return row.Active
			},
		},
		{
			what: "enrolment link", action: "enrolment_link_revoked",
			of: func(theirs somebodysSignIns) string { return theirs.link },
			listed: func(by *administrator, _ string) []map[string]any {
				return rows(by.queries.PendingEnrolmentLinks(ctx, client.PendingEnrolmentLinksArgs{}))
			},
			end: func(by *administrator, id string) string {
				return refusal(by.ask(t, ctx, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_RevokeEnrolmentLink{
					RevokeEnrolmentLink: &memqlv1.RevokeEnrolmentLinkRequest{EnrolmentTokenId: id}}}))
			},
			stands: func(theirs somebodysSignIns) bool {
				row, err := n.links.LookupByHash(standingWriter(), "the hash of "+theirs.link)
				require.NoError(t, err)
				return row.State(time.Now()) == enrolment.StateValid
			},
		},
	}
}

// administrator is somebody who may end other people's sign-ins, on a stream of
// their own.
type administrator struct {
	role    string
	user    string
	conn    *client.Connection
	queries *client.QueryClient
}

func (n *signInEndings) administrator(t *testing.T, ctx context.Context, role string) *administrator {
	t.Helper()
	user := n.api.person(t, role)
	conn, err := client.Connect(ctx, client.ConnectConfig{
		Endpoint: n.api.app.grpcServer.Address(),
		Token:    n.api.signIn(t, n.cluster, user).first,
		Logger:   n.api.app.Logger,
	})
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	return &administrator{role: role, user: user, conn: conn, queries: client.NewQueryClient(conn.Dispatcher())}
}

func (a *administrator) ask(t *testing.T, ctx context.Context, msg *memqlv1.IdentityAdminMsg) *memqlv1.IdentityAdminResult {
	t.Helper()
	reply, err := a.conn.Dispatcher().SendAndWait(ctx, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: msg}})
	require.NoError(t, err)
	require.NotNil(t, reply.GetIdentityAdminResult(), "%v", reply)
	return reply.GetIdentityAdminResult()
}

func (a *administrator) suspend(t *testing.T, ctx context.Context, user string) {
	t.Helper()
	answer := a.ask(t, ctx, &memqlv1.IdentityAdminMsg{Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{
		SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: user, Suspended: true, Reason: "left"}}})
	require.True(t, answer.GetOk(), answer.GetErrorMessage())
}

// somebodysSignIns is one person's session, token, badge and link, by their ids.
type somebodysSignIns struct{ user, email, sid, token, badge, link string }

// somebody is a person of that role who has signed in, and has one of each. Who is
// to be an owner signs in as a writer first, because the cluster has its owner.
func (n *signInEndings) somebody(t *testing.T, ctx context.Context, role string) somebodysSignIns {
	t.Helper()
	if role == "owner" {
		role = "writer"
	}
	return n.signInsOf(t, ctx, n.api.person(t, role))
}

// signInsOf is one of each for a person who is there.
func (n *signInEndings) signInsOf(t *testing.T, ctx context.Context, user string) somebodysSignIns {
	t.Helper()
	row, err := n.api.store.LookupUserById(ctx, user)
	require.NoError(t, err)
	_, hash, err := pat.Mint()
	require.NoError(t, err)
	token, err := pat.NewId()
	require.NoError(t, err)
	require.NoError(t, n.tokens.Create(standingWriter(), token, user, "a laptop", hash))
	number, err := badge.NewId()
	require.NoError(t, err)
	require.NoError(t, n.badges.Create(standingWriter(), number, user, "a badge", badge.HashBadgeId(number), user))
	link, err := enrolment.NewId()
	require.NoError(t, err)
	require.NoError(t, n.links.Create(standingWriter(), link, user, "the hash of "+link, user, time.Now().Add(time.Hour), ""))
	return somebodysSignIns{user: user, email: row.PrimaryEmail, sid: n.api.signIn(t, n.cluster, user).sid, token: token, badge: number, link: link}
}

// ended is how a session ended, "" while it stands.
func (n *signInEndings) ended(t *testing.T, ctx context.Context, sid string) string {
	t.Helper()
	found, revoked, reason, err := n.api.store.SessionRevocation(ctx, sid)
	require.NoError(t, err)
	require.True(t, found, sid)
	require.Equal(t, revoked, reason != "", sid)
	return reason
}

// versions is how often a session has been written.
func (n *signInEndings) versions(t *testing.T, ctx context.Context, sid string) int64 {
	t.Helper()
	count, err := n.api.db.NewSelect().Table("MemoryNodes").Where("id = ?", "v1:identity:authSession:"+sid).Count(ctx)
	require.NoError(t, err)
	return count
}

// auditEvent is what an audit event says of one ending: who asked, whose it is
// and what came of it.
type auditEvent struct {
	Action, Outcome, FailureReason, TargetId, TargetEmail, ActorRole string
	// Of its detail.
	Role, EndedReason string
	AlreadyEnded      bool
}

// recorded is every audit event about one thing that somebody signs in with. An
// event has its id as it was asked for, in the long or the short form.
func (n *signInEndings) recorded(t *testing.T, ctx context.Context, id string) []auditEvent {
	t.Helper()
	var rows []json.RawMessage
	require.NoError(t, n.api.db.NewSelect().Table("MemoryNodes").Column("payload").Where("concept = 'v1:identity:auditEvent'").
		Where(`regexp_replace(coalesce(payload->'detail'->>'sessionId', payload->'detail'->>'identityId', payload->'detail'->>'enrolmentTokenId'), '^.*:', '') = ?`, id).
		Scan(ctx, &rows))
	var out []auditEvent
	for _, row := range rows {
		var stored struct {
			Action, Outcome, FailureReason, TargetId, TargetEmail, ActorRole string
			Detail                                                           struct {
				TargetRole, RevokedReason string
				AlreadyEnded              bool
			}
		}
		require.NoError(t, json.Unmarshal(row, &stored))
		out = append(out, auditEvent{Action: stored.Action, Outcome: stored.Outcome, FailureReason: stored.FailureReason, TargetId: stored.TargetId,
			TargetEmail: stored.TargetEmail, ActorRole: stored.ActorRole, Role: stored.Detail.TargetRole, EndedReason: stored.Detail.RevokedReason,
			AlreadyEnded: stored.Detail.AlreadyEnded})
	}
	return out
}

// startAPINode is an API node on a database of its own, built by the builder
// its program calls, with a connection to its stream. It takes the tokens of
// the cluster's key. What a test changes about it is changed before it starts.
func startAPINode(t *testing.T, ctx context.Context, purpose string, changes ...func(*App)) (*standingCluster, *replica, *lockedBuffer) {
	t.Helper()
	cluster := apiNodeEnv(t, purpose)
	app, log := startNodeLogging(t, ctx, "API", func(logger *slog.Logger, version string, overrides Overrides) *App {
		built := buildAPINode(logger, version, overrides)
		for _, change := range changes {
			change(built)
		}
		return built
	})
	require.NoError(t, app.engine.ReloadCapabilityCatalog(ctx))
	return cluster, connectedTo(t, app), log
}

// apiNodeEnv gives the API node that is started next an empty database, and the
// cluster whose tokens it takes.
func apiNodeEnv(t *testing.T, purpose string) *standingCluster {
	t.Helper()
	cluster := newStandingCluster(t)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":               "memql",
		"MEMQL_DATABASE_DSN":               dbtest.EmptyDatabase(t, purpose),
		"MEMQL_DEPLOY_PROVIDER":            "docker-local",
		"MEMQL_IDENTITY_ENABLED":           "true",
		"MEMQL_IDENTITY_VERIFIER_BASE_URL": cluster.feedURL,
		"MEMQL_IDENTITY_VERIFIER_AUDIENCE": "memql",
	} {
		t.Setenv(name, value)
	}
	nodeEnv(t, "bff", loopbackAddress(t))
	return cluster
}

// connectedTo is a started API node with a connection to its stream.
func connectedTo(t *testing.T, app *App) *replica {
	t.Helper()
	conn, err := grpc.NewClient(app.grpcServer.Address(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return &replica{conn: conn, standingNode: &standingNode{app: app, db: app.BunDB(),
		store: &identity.Store{Engine: app.engine, Logger: app.Logger, DirectDB: func() *sql.DB { return app.BunDB().DB }, GateDB: app.gateDBGetter()}}}
}
