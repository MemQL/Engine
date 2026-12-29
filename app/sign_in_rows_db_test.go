package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/refresh"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
)

// SIGN-IN SESSIONS AND CODES ARE THE SERVER'S OWN.
//
// One API node, built by the builder its program calls, is asked the two ways
// a client can ask it: over its stream, and by POST /memql/query. Five people
// ask, one for each role, each with the token of their own sign-in. They ask
// about one person more, who is signed in, uses an assistant and holds a code.
//
// For every role, the owner's included:
//
//   - nothing a client sends writes a session or a code;
//   - nothing a client reads, follows or subscribes to brings another person's
//     session, or any code;
//   - a person's lists hold their own sessions, and the administrators' list
//     those of the person it is asked about, and no more of them than it shows;
//   - a person ends their own sessions, and an administrator those of somebody
//     they outrank.
func TestSignInSessionsAndCodesAreTheServersOwn(t *testing.T) {
	bothWays(t, signInSessionsAndCodesAreTheServersOwn)
}

func signInSessionsAndCodesAreTheServersOwn(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	n := newSignInRowsNode(t, ctx)

	t.Run("a client writes none", func(t *testing.T) {
		before := n.stored(t, ctx)
		for _, who := range n.people {
			for _, way := range n.ways {
				for _, w := range n.writes(who.role + "-" + way.name) {
					got := way.ask(t, ctx, who.signedIn, w.query)
					if got.refusal == "" {
						t.Errorf("%s, %s: %s was not refused", who.role, way.name, w.what)
						continue
					}
					// A reader's write is refused before the engine sees it, and where places decide
					// everybody's but the owner's, because it is no action of an app.
					before := who.role == "reader" || auth.PlacesDecide() && who.role != "owner"
					if why := n.log.linesWith(got.refusal); w.refusedAs != "" && !before &&
						!slices.ContainsFunc(why, func(line string) bool { return strings.Contains(line, w.refusedAs) }) {
						t.Errorf("%s, %s: %s was refused, but not as %q: %v", who.role, way.name, w.what, w.refusedAs, why)
					}
				}
			}
			if after := n.stored(t, ctx); after != before {
				t.Errorf("%s: a session or a code changed", who.role)
				before = after
			}
		}
	})

	t.Run("a client reads nobody else's", func(t *testing.T) {
		for _, who := range n.people {
			for _, way := range n.ways {
				for _, r := range n.reads() {
					got := way.ask(t, ctx, who.signedIn, r.query)
					for _, held := range append(r.nor, n.unshown...) {
						if strings.Contains(got.sent, held) {
							t.Errorf("%s, %s: %s\nanswered with %q", who.role, way.name, r.query, held)
						}
					}
					if r.refused && got.refusal == "" {
						t.Errorf("%s, %s: %s\nwas not refused", who.role, way.name, r.query)
					}
					if r.counted && got.refusal == "" && (len(got.rows) != 1 || got.rows[0]["count"] != float64(0)) {
						t.Errorf("%s, %s: %s\ncounted %v", who.role, way.name, r.query, got.rows)
					}
				}
			}
		}
	})

	t.Run("the lists answer", func(t *testing.T) {
		for _, who := range n.people {
			for _, way := range n.ways {
				for _, list := range []string{`query authSessionsForSelf()`, `query authSessionsForSelfIncludingRevoked()`} {
					got := way.ask(t, ctx, who.signedIn, list)
					require.Empty(t, got.refusal, "%s, %s: %s", who.role, way.name, list)
					require.Len(t, got.rows, 1, "%s, %s: %s", who.role, way.name, list)
					require.Equal(t, who.sid, got.rows[0]["id"], "%s, %s: %s", who.role, way.name, list)
					require.Equal(t, "device of "+who.sid, got.rows[0]["clientLabel"])
				}
				list := fmt.Sprintf(`query sessionsForSubjectAdmin(subject: %s)`, langparser.QuoteString(n.other.user))
				got := way.ask(t, ctx, who.signedIn, list)
				if who.role == "reader" || who.role == "writer" {
					require.NotEmpty(t, got.refusal, "%s, %s: the administrators' list answered", who.role, way.name)
					continue
				}
				require.Empty(t, got.refusal, "%s, %s: the administrators' list", who.role, way.name)
				require.Len(t, got.rows, 2, "%s, %s: their browser's session and their assistant's", who.role, way.name)
				connection := got.rows[0]
				require.Equal(t, n.connection, connection["id"])
				require.Equal(t, "helper", connection["assistant"])
				require.Equal(t, "https://assistant.example/client.json", connection["clientId"])
				require.Equal(t, memqlengine.BareShortId(n.other.user), connection["userId"])
				require.Equal(t, n.other.sid, got.rows[1]["id"])
				for _, unshown := range n.unshown {
					require.NotContains(t, got.sent, unshown)
				}
			}
		}
	})

	t.Run("a subscription", func(t *testing.T) {
		system := identity.ContextWithSystemActor(ctx)
		expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
		// How many events of a session and of a code the node has withheld.
		withheld := func() [2]float64 {
			return [2]float64{metrics.SubscriptionRowsDeniedValue("v1:identity:authSession"), metrics.SubscriptionRowsDeniedValue("v1:identity:authCode")}
		}
		for _, who := range n.people {
			stream, _, err := n.api.dial(t, who.first)
			require.NoError(t, err)
			for _, sub := range []*memqlv1.SubscribeMsg{
				{SubscriptionId: "sessions", Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS, Concept: "v1:identity:authSession"},
				{SubscriptionId: "codes", Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS, Concept: "v1:identity:authCode"},
				{SubscriptionId: "everything", Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS},
				// With what the node says of itself, which takes an admin or the owner.
				{SubscriptionId: "all", Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL},
			} {
				require.NoError(t, stream.Send(&memqlv1.MemqlClientMessage{MessageId: sub.SubscriptionId,
					Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: sub}}))
			}
			_, err = whoAmI(stream) // answered in order, so the subscriptions stand
			require.NoError(t, err)

			// Each subscription is handed an event by itself, and the node counts
			// every one it withholds: from the subscription to the row's kind,
			// from the one to every kind and from the one to all. A change is
			// two events, the new version and the update, and a new row is one.
			toldAll := who.role == "admin" || who.role == "owner"
			subscriptions := 2.0
			if toldAll {
				subscriptions = 3
			}
			all := withheld()
			all[0], all[1] = all[0]+2*subscriptions, all[1]+subscriptions

			// Somebody else's session, a code in this person's own name, and
			// then their own session, which is the one they are told about.
			require.NoError(t, n.api.store.RotateAuthSession(system, n.other.sid, n.refreshHash, n.refreshHash, expires))
			require.NoError(t, n.api.store.CreateAuthCode(system, "of-the-"+who.role, identity.HashSessionToken("code-"+who.role),
				"https://app.example.test", "https://app.example.test/callback", "", "", "", who.user, "their-passkey", "", expires))
			require.NoError(t, n.api.store.RotateAuthSession(system, who.sid, identity.HashSessionToken("again-"+who.sid), "", expires))

			// The rows each subscription told of, whatever the event was.
			told := map[string]bool{}
			hear := func(message *memqlv1.MemqlServerMessage) {
				raw, err := protojson.Marshal(message.GetEvent())
				require.NoError(t, err)
				for _, row := range []string{n.other.sid, "of-the-" + who.role, who.sid} {
					if strings.Contains(string(raw), row) {
						told[message.GetEvent().GetSubscriptionId()+" "+row] = true
					}
				}
			}
			// The events are delivered side by side, in any order and at any
			// time. So this listens until every one is accounted for: their own
			// session's told, and each of the other two rows' withheld. One of
			// those that is told instead ends the listening too.
			for limit, done := time.Now().Add(patient), false; !done; {
				require.NoError(t, stream.Send(&memqlv1.MemqlClientMessage{MessageId: "next", Payload: &memqlv1.MemqlClientMessage_MyAccess{
					MyAccess: &memqlv1.MyAccessMsg{RequestId: "next"}}}))
				for answered := false; !answered; {
					message, err := stream.Recv()
					require.NoError(t, err)
					hear(message)
					answered = message.GetMyAccessResult() != nil
				}
				done = withheld() == all && told["sessions "+who.sid] && told["everything "+who.sid] && told["all "+who.sid] == toldAll
				for about := range told {
					if !strings.HasSuffix(about, " "+who.sid) {
						t.Errorf("%s was told about %s", who.role, about)
						done = true
					}
				}
				require.True(t, done || time.Now().Before(limit), "%s was told %v, and %v events were withheld, not %v", who.role, told, withheld(), all)
			}

			// The stream ends with its subscriptions, so the next person's
			// events are counted by themselves.
			require.NoError(t, stream.CloseSend())
			for err == nil {
				_, err = stream.Recv()
			}
			require.ErrorIs(t, err, io.EOF)
		}
	})

	// A refresh finds its session by the token presented, and an exchange its
	// code. Both find what the server wrote, and nothing a client sent.
	t.Run("a refresh and an exchange find the server's rows", func(t *testing.T) {
		system := identity.ContextWithSystemActor(ctx)
		rotator := &refresh.Rotator{
			Cfg:   identity.Config{Enabled: true, BaseURL: n.cluster.feedURL, JWTAudience: "memql", RefreshTokenTTL: time.Hour},
			Store: n.api.store, Issuer: n.cluster.issuer, Logger: slog.New(slog.DiscardHandler),
			Audit: &identity.SlogAuditLogger{Activity: &identity.ActivitySink{Engine: n.api.app.engine, Logger: n.api.app.Logger}}}
		for _, who := range n.people {
			for _, way := range n.ways {
				for i, sent := range n.sessionsSent(t, who.role+"-"+way.name) {
					for _, query := range sent.queries {
						way.ask(t, ctx, who.signedIn, query)
					}
					got, err := rotator.Rotate(system, refresh.RotateInput{PresentedRefreshToken: sent.token})
					if err == nil {
						claims, verr := n.cluster.issuer.VerifyAccessToken(got.AccessToken, nowUTC())
						require.NoError(t, verr)
						t.Errorf("%s, %s: the session a client sent (%d) was refreshed into a token of role %q", who.role, way.name, i, claims.Role)
						continue
					}
					require.ErrorIs(t, err, refresh.ErrSessionNotFound)
				}
				for i, sent := range n.codesSent(who.role + "-" + way.name) {
					way.ask(t, ctx, who.signedIn, sent.query)
					row, err := n.api.store.LookupAuthCodeByCodeHash(system, sent.hash)
					require.NoError(t, err)
					if row != nil {
						t.Errorf("%s, %s: the code a client sent (%d) was found", who.role, way.name, i)
					}
				}
			}
		}

		// A session of the server's goes through all a refresh can do: with the
		// token of the moment, with the one just retired, in its grace window,
		// and with one retired before that, which ends the session.
		theirs := n.api.signIn(t, n.cluster, n.other.user)
		first := refresh.RotateInput{PresentedRefreshToken: "refresh-" + theirs.sid}
		for _, which := range []string{"the token of the moment", "the token just retired"} {
			got, err := rotator.Rotate(system, first)
			require.NoError(t, err, which)
			claims, err := n.cluster.issuer.VerifyAccessToken(got.AccessToken, nowUTC())
			require.NoError(t, err, which)
			require.True(t, sameTail(claims.Subject, n.other.user), which)
		}
		_, err := rotator.Rotate(system, first)
		require.ErrorIs(t, err, refresh.ErrTokenMismatch)
		require.Equal(t, "reuse_detected", n.ended(t, ctx, theirs.sid))

		row, err := n.api.store.LookupAuthCodeByCodeHash(system, n.codeHash)
		require.NoError(t, err)
		require.NotNil(t, row, "a code the server wrote")
	})

	// The last part, because each person signs out of everything at its end.
	t.Run("the endings", func(t *testing.T) {
		ended := func(sid string) string { return n.ended(t, ctx, sid) }
		end := func(who signedIn, way wayToAsk, sid string) answer {
			return way.ask(t, ctx, who, `builtin revokeUserSession(sessionId: `+langparser.QuoteString(sid)+`)`)
		}
		for _, who := range n.people {
			// Another person's: an administrator, and of somebody they outrank.
			for i, way := range n.ways {
				theirs := n.api.signIn(t, n.cluster, n.api.person(t, "reader"))
				// By its id in either spelling, and answered with the bare one.
				got := end(who.signedIn, way, []string{"", "v1:identity:authSession:"}[i]+theirs.sid)
				if who.role == "reader" || who.role == "writer" {
					require.Equal(t, "PermissionDenied capability_not_held", got.code, "%s, %s: a reader's session", who.role, way.name)
					require.Empty(t, ended(theirs.sid), "%s, %s: a reader's session", who.role, way.name)
					continue
				}
				require.Empty(t, got.refusal, "%s, %s: a reader's session", who.role, way.name)
				require.Equal(t, "admin", ended(theirs.sid), "%s, %s: a reader's session", who.role, way.name)
				require.Len(t, got.rows, 1, "%s, %s: a reader's session", who.role, way.name)
				reply, _ := got.rows[0]["revokeUserSession"].(map[string]any)
				said, _ := reply["payload"].(map[string]any)
				require.Equal(t, theirs.sid, said["sessionId"], "%s, %s: a reader's session", who.role, way.name)
				if who.role == "admin" {
					owner := n.people[len(n.people)-1]
					require.Equal(t, "PermissionDenied target_outranks_caller", end(who.signedIn, way, owner.sid).code, "an admin, %s: the owner's session", way.name)
					require.Empty(t, ended(owner.sid), "an admin, %s: the owner's session", way.name)
				}
			}

			// Their own, whatever their role: another, and then every one.
			second, third := n.api.signIn(t, n.cluster, who.user), n.api.signIn(t, n.cluster, who.user)
			stream, _, err := n.api.dial(t, who.first)
			require.NoError(t, err)
			one := func(sid string) *memqlv1.RevokeSessionResult {
				require.NoError(t, stream.Send(&memqlv1.MemqlClientMessage{MessageId: "one", Payload: &memqlv1.MemqlClientMessage_RevokeSession{
					RevokeSession: &memqlv1.RevokeSessionMsg{RequestId: "one", SessionId: sid}}}))
				for {
					message, err := stream.Recv()
					require.NoError(t, err)
					require.Nil(t, message.GetQueryError(), "%s: ending one session", who.role)
					if result := message.GetRevokeSessionResult(); result != nil {
						return result
					}
				}
			}
			require.Equal(t, "not_found", one(n.other.sid).GetErrorCode(), "%s: another person's session, over the sign-out", who.role)
			require.True(t, one(second.sid).GetSuccess(), "%s: another session of their own", who.role)
			require.Equal(t, []string{"", "user_action", "", ""},
				[]string{ended(n.other.sid), ended(second.sid), ended(third.sid), ended(who.sid)}, who.role)

			require.NoError(t, stream.Send(&memqlv1.MemqlClientMessage{MessageId: "all", Payload: &memqlv1.MemqlClientMessage_RevokeAllSessions{
				RevokeAllSessions: &memqlv1.RevokeAllSessionsMsg{RequestId: "all"}}}))
			var all *memqlv1.RevokeAllSessionsResult
			for all == nil {
				message, err := stream.Recv()
				require.NoError(t, err)
				require.Nil(t, message.GetQueryError(), "%s: signing out everywhere", who.role)
				all = message.GetRevokeAllSessionsResult()
			}
			require.EqualValues(t, 2, all.GetRevokedCount(), "%s: signing out everywhere", who.role)
			require.Equal(t, []string{"", "user_action", "all_sessions", "all_sessions"},
				[]string{ended(n.other.sid), ended(second.sid), ended(third.sid), ended(who.sid)}, who.role)
			_, _, err = n.api.dial(t, who.first)
			require.True(t, refusedAs(err, "session_revoked"), "%s: a stream on a session that has ended: %v", who.role, err)
		}
	})
}

// signInRowsNode is the node, the people who ask it, and the rows of the
// person they ask about.
type signInRowsNode struct {
	cluster *standingCluster
	api     *replica
	log     *lockedBuffer
	people  []asker
	ways    []wayToAsk

	other       signedIn // their browser's session
	refreshHash string   // the hash of its refresh token
	connection  string   // the session of their assistant
	code        string
	codeHash    string
	activity    string // the record of a refresh, which names their session
	// unshown is what only their rows hold and no list shows.
	unshown []string
}

type asker struct {
	signedIn
	role string
}

// answer is what came back from one query.
type answer struct {
	refusal string // the reference of the node's refusal, "" when it answered
	code    string // the refusal's gRPC code and the code of its own it carries
	sent    string // everything the client was sent, as JSON
	rows    []map[string]any
}

type wayToAsk struct {
	name string
	ask  func(t *testing.T, ctx context.Context, who signedIn, query string) answer
}

func newSignInRowsNode(t *testing.T, ctx context.Context) *signInRowsNode {
	t.Helper()
	cluster, api, log := startAPINode(t, ctx, "an API node that is asked about sign-in sessions")
	n := &signInRowsNode{cluster: cluster, log: log, api: api}
	roles := []string{"reader", "writer", "developer", "admin", "owner"}
	if auth.PlacesDecide() {
		roles = []string{"writer", "admin", "owner"} // a member, a manager and the owner
	}
	for _, role := range roles {
		n.people = append(n.people, asker{signedIn: n.api.signIn(t, cluster, n.api.person(t, role)), role: role})
	}
	n.ways = []wayToAsk{{"over the stream", n.askStream}, {"over HTTP", n.askHTTP}}

	// The person they ask about.
	system := identity.ContextWithSystemActor(ctx)
	soon := time.Now().Add(time.Hour).UTC()
	n.other = n.api.signIn(t, cluster, n.api.person(t, "admin"))
	n.refreshHash = identity.HashSessionToken("refreshed-" + n.other.sid)
	retired := identity.HashSessionToken("refresh-" + n.other.sid)
	require.NoError(t, n.api.store.RotateAuthSession(system, n.other.sid, n.refreshHash, retired, soon.Format(time.RFC3339Nano)))
	n.connection, n.code, n.codeHash = "their-assistant", "their-code", identity.HashSessionToken("their-code")
	const account, resource, back = "an-account-of-theirs", "https://api.example.test/mcp", "https://assistant.example/callback"
	firstOfConnection, refreshOfConnection := identity.HashSessionToken("their-assistant"), identity.HashSessionToken("their-assistant's refresh")
	_, err := n.api.store.CreateAssistantSession(system, 0, identity.NewAuthSession{
		SessionId: n.connection, Subject: n.other.user, UserId: n.other.user, IdentityId: "their-passkey",
		TokenHash: firstOfConnection, RefreshTokenHash: refreshOfConnection,
		ClientId: "https://assistant.example/client.json", ClientLabel: "Helper", Assistant: "helper", Account: account, Resource: resource,
		ExpiresAt: soon.Format(time.RFC3339Nano)})
	require.NoError(t, err)
	require.NoError(t, n.api.store.CreateAssistantAuthCode(system, identity.NewAssistantAuthCode{
		CodeId: n.code, CodeHash: n.codeHash, ClientId: "https://assistant.example/client.json", RedirectURI: back,
		State: "their-state", CodeChallenge: "their-challenge", CodeChallengeMethod: "S256",
		UserId: n.other.user, IdentityId: "their-passkey", Account: account, Resource: resource, ExpiresAt: soon}))
	n.unshown = []string{identity.HashSessionToken(n.other.first), n.refreshHash, retired, firstOfConnection, refreshOfConnection,
		account, resource, n.code, n.codeHash, back, "their-state", "their-challenge"}

	sink := &identity.ActivitySink{Engine: api.app.engine, Logger: api.app.Logger}
	require.NoError(t, sink.WriteAuditEvent(system, identity.AuditEvent{Stream: identity.StreamActivity, Action: "session_refreshed",
		TargetType: "session", TargetId: n.other.sid, ActorUserId: n.other.user, Outcome: identity.AuditOutcomeSuccess}))
	require.NoError(t, api.db.NewSelect().Table("MemoryNodes").Column("id").Where("concept = 'v1:identity:authActivity'").
		Where("payload->>'sessionId' = ?", "v1:identity:authSession:"+n.other.sid).Limit(1).Scan(ctx, &n.activity))
	return n
}

// ended is how a session ended, "" while it stands.
func (n *signInRowsNode) ended(t *testing.T, ctx context.Context, sid string) string {
	t.Helper()
	found, revoked, reason, err := n.api.store.SessionRevocation(ctx, sid)
	require.NoError(t, err)
	require.True(t, found, sid)
	require.Equal(t, revoked, reason != "", sid)
	return reason
}

// stored is every version of every session and code, as the database has them.
func (n *signInRowsNode) stored(t *testing.T, ctx context.Context) string {
	t.Helper()
	var rows []struct {
		ID        string          `bun:"id"`
		CreatedAt time.Time       `bun:"createdAt"`
		Payload   json.RawMessage `bun:"payload,type:jsonb"`
	}
	require.NoError(t, n.api.db.NewSelect().Table("MemoryNodes").Column("id", "createdAt", "payload").
		Where("concept IN ('v1:identity:authSession', 'v1:identity:authCode')").Order("id", "createdAt").Scan(ctx, &rows))
	require.NotEmpty(t, rows)
	out, err := json.Marshal(rows)
	require.NoError(t, err)
	return string(out)
}

type clientWrite struct {
	what, query, refusedAs string
}

const (
	serversMutation = "server-only and cannot be called by a client"
	serversConcept  = "@serverWritten requires internal origin"
)

// writes is every way a client can put a session or a code in writing. from
// names the asker, so that a row that is written is a new one.
//
// The rows are versions, so a change to one and the end of one are an insert
// under its id; the language has no other word a client can send for either.
func (n *signInRowsNode) writes(from string) []clientWrite {
	quote := langparser.QuoteString
	id, hash := strings.ReplaceAll("sent-"+from, " ", "-"), quote(identity.HashSessionToken("sent-"+from))
	expires := quote(time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano))
	owner := quote(n.other.user)
	session := fmt.Sprintf(`{"subject":%s,"userId":%s,"tokenHash":%s,"source":"bff_exchange","expiresAt":%s,"revokedReason":""}`, owner, owner, hash, expires)
	code := fmt.Sprintf(`{"codeHash":%s,"clientId":"https://app.example.test","redirectURI":"https://app.example.test/callback","userId":%s,"identityId":"sent","magicLinkRequestId":"sent","expiresAt":%s}`, hash, owner, expires)
	assistant := fmt.Sprintf(`clientId: "https://assistant.example/client.json", account: "a1", resource: "https://api.example.test/mcp", userId: %s, identityId: "sent", expiresAt: %s`, owner, expires)
	return []clientWrite{
		{"createAuthSession", fmt.Sprintf(`mutation createAuthSession(sessionId: %s, subject: %s, userId: %s, tokenHash: %s, source: "bff_exchange", expiresAt: %s)`, quote(id), owner, owner, hash, expires), serversMutation},
		{"createAssistantAuthSession", fmt.Sprintf(`mutation createAssistantAuthSession(sessionId: %s, subject: %s, tokenHash: %s, refreshTokenHash: %s, assistant: "helper", %s)`, quote(id), owner, hash, hash, assistant), serversMutation},
		{"rotateAuthSession", fmt.Sprintf(`mutation rotateAuthSession(sessionId: %s, newRefreshTokenHash: %s, previousRefreshTokenHash: "", newExpiresAt: %s)`, quote(n.other.sid), hash, expires), serversMutation},
		{"revokeAuthSession", fmt.Sprintf(`mutation revokeAuthSession(sessionId: %s, revokedReason: "admin")`, quote(n.other.sid)), serversMutation},
		{"createAuthCode", fmt.Sprintf(`mutation createAuthCode(codeId: %s, codeHash: %s, clientId: "https://app.example.test", redirectURI: "https://app.example.test/callback", userId: %s, identityId: "sent", magicLinkRequestId: "sent", expiresAt: %s)`, quote(id), hash, owner, expires), serversMutation},
		{"createAssistantAuthCode", fmt.Sprintf(`mutation createAssistantAuthCode(codeId: %s, codeHash: %s, redirectURI: "https://assistant.example/callback", codeChallenge: "c", codeChallengeMethod: "S256", %s)`, quote(id), hash, assistant), serversMutation},
		{"consumeAuthCode", fmt.Sprintf(`mutation consumeAuthCode(codeId: %s)`, quote(n.code)), serversMutation},

		{"a session inserted", fmt.Sprintf(`insert("v1:identity:authSession", id=%s, payload=%s)`, quote(id+"-raw"), session), serversConcept},
		{"a session changed", fmt.Sprintf(`insert("v1:identity:authSession", id=%s, payload=%s)`, quote(n.other.sid), session), serversConcept},
		{"a session ended", fmt.Sprintf(`insert("v1:identity:authSession", id=%s, payload={"revokedReason":"admin","revokedAt":%s})`, quote(n.other.sid), expires), serversConcept},
		{"a code inserted", fmt.Sprintf(`insert("v1:identity:authCode", id=%s, payload=%s)`, quote(id+"-raw"), code), serversConcept},
		{"a code changed", fmt.Sprintf(`insert("v1:identity:authCode", id=%s, payload=%s)`, quote(n.code), code), serversConcept},
		{"a code ended", fmt.Sprintf(`insert("v1:identity:authCode", id=%s, payload={"consumedAt":%s})`, quote(n.code), expires), serversConcept},

		{"update of a session", fmt.Sprintf(`update("v1:identity:authSession", id=%s, payload={"revokedReason":"admin"})`, quote(n.other.sid)), ""},
		{"delete of a session", fmt.Sprintf(`delete("v1:identity:authSession", id=%s)`, quote(n.other.sid)), ""},
		{"update of a code", fmt.Sprintf(`update("v1:identity:authCode", id=%s, payload={"consumedAt":""})`, quote(n.code)), ""},
		{"delete of a code", fmt.Sprintf(`delete("v1:identity:authCode", id=%s)`, quote(n.code)), ""},
	}
}

type clientRead struct {
	query   string
	nor     []string // what the answer may not hold, beside what no list shows
	counted bool     // the answer is a number, and that is none
	refused bool     // the query is the server's alone
}

// reads asks for the other person's rows by everything a client can write.
func (n *signInRowsNode) reads() []clientRead {
	quote := langparser.QuoteString
	session, connection := quote("v1:identity:authSession:"+n.other.sid), quote("v1:identity:authSession:"+n.connection)
	code, person, account := quote("v1:identity:authCode:"+n.code), quote(n.other.user), quote("an-account-of-theirs")
	theirs := []string{n.other.sid, n.connection}
	var out []clientRead
	for _, query := range []string{
		`concept==v1:identity:authSession`,
		`concept==v1:identity:authCode`,
		`concept==v1:identity:authSession && payload.userId==` + person,
		`concept==v1:identity:authCode && payload.userId==` + person,
		`id==` + session,
		`id==` + code,
		`ids(id==` + connection + `)`,
		`concept==v1:identity:user || id==` + connection,
		`withDepth(id==` + session + `, 3)`,
		`asOf(id==` + connection + `, "2099-01-01T00:00:00Z")`,
		`sort(paginate(concept==v1:identity:authSession, 50), "createdAt", "desc")`,
		`refine(paginate(concept==v1:identity:authSession, 50), row => row.account == ` + account + `)`,
		`builtin conceptRowsSearch(conceptId: "v1:identity:authSession", search: "helper")`,
		`builtin conceptRowsSearch(conceptId: "v1:identity:authCode", search: "assistant.example")`,
		// The administrators' list, asked what it does not show.
		`refine(paginate(query sessionsForSubjectAdmin(subject: ` + person + `), 50), row => row.account == ` + account + `)`,
	} {
		out = append(out, clientRead{query: query, nor: theirs})
	}
	// A relationship and a count tell nothing of a row the caller may not read.
	for _, query := range []string{
		`parentOf(concept==v1:identity:authSession && payload.account==` + account + `)`,
		`parentOf(concept==v1:identity:authCode && payload.account==` + account + `)`,
	} {
		out = append(out, clientRead{query: query, nor: append(slices.Clone(theirs), memqlengine.BareShortId(n.other.user))})
	}
	for _, query := range []string{
		`count(concept==v1:identity:authSession && payload.account==` + account + `)`,
		`count(concept==v1:identity:authCode)`,
	} {
		out = append(out, clientRead{query: query, counted: true})
	}
	// The record of a refresh names the session it was of.
	out = append(out, clientRead{query: `references(id==` + quote(n.activity) + `)`, nor: theirs})
	for _, query := range []string{
		`withDepth(id==` + quote(n.activity) + `, 3)`,
		// The administrators' list, with something of the caller's own around it.
		`withDepth(query sessionsForSubjectAdmin(subject: ` + person + `), 3)`,
		`asOf(query sessionsForSubjectAdmin(subject: ` + person + `), "2099-01-01T00:00:00Z")`,
	} {
		out = append(out, clientRead{query: query})
	}
	for _, query := range []string{
		`query authSessionByTokenHash(tokenHash: ` + quote(identity.HashSessionToken(n.other.first)) + `)`,
		`query authSessionByRefreshTokenHash(refreshTokenHash: ` + quote(n.refreshHash) + `)`,
		`query authSessionByPreviousRefreshTokenHash(previousRefreshTokenHash: ` + quote(identity.HashSessionToken("refresh-"+n.other.sid)) + `)`,
		`query authSessionByIdSystem(sessionId: ` + quote(n.other.sid) + `)`,
		`query liveAuthSessionsForClientSystem(clientId: "", subject: ` + person + `)`,
		`query assistantSessionsForUser(userId: ` + person + `)`,
		`query authCodeByCodeHash(codeHash: ` + quote(n.codeHash) + `)`,
		`query expiredConsumedAuthCodes(asOf: "2099-01-01T00:00:00Z")`,
	} {
		out = append(out, clientRead{query: query, nor: theirs, refused: true})
	}
	return out
}

type sentSession struct {
	token   string // the refresh token the session is sent with
	queries []string
}

// sessionsSent is a session of the owner as a client can send one: by the named
// mutations, and whole.
func (n *signInRowsNode) sessionsSent(t *testing.T, from string) []sentSession {
	t.Helper()
	quote := langparser.QuoteString
	expires := quote(time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano))
	owner := quote(n.people[len(n.people)-1].user)
	named, namedHash, err := refresh.NewRefreshToken()
	require.NoError(t, err)
	whole, wholeHash, err := refresh.NewRefreshToken()
	require.NoError(t, err)
	id := strings.ReplaceAll("refreshed-"+from, " ", "-")
	return []sentSession{
		{named, []string{
			fmt.Sprintf(`mutation createAuthSession(sessionId: %s, subject: %s, userId: %s, tokenHash: %s, source: "bff_exchange", expiresAt: %s)`, quote(id), owner, owner, quote(namedHash), expires),
			fmt.Sprintf(`mutation rotateAuthSession(sessionId: %s, newRefreshTokenHash: %s, previousRefreshTokenHash: "", newExpiresAt: %s)`, quote(id), quote(namedHash), expires),
		}},
		{whole, []string{
			fmt.Sprintf(`insert("v1:identity:authSession", id=%s, payload={"subject":%s,"userId":%s,"tokenHash":%s,"refreshTokenHash":%s,"source":"bff_exchange","expiresAt":%s,"revokedReason":""})`,
				quote(id+"-whole"), owner, owner, quote(wholeHash), quote(wholeHash), expires),
		}},
	}
}

type sentCode struct{ hash, query string }

// codesSent is a code of the owner, sent the same two ways.
func (n *signInRowsNode) codesSent(from string) []sentCode {
	quote := langparser.QuoteString
	expires := quote(time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano))
	owner := quote(n.people[len(n.people)-1].user)
	id := strings.ReplaceAll("exchanged-"+from, " ", "-")
	named, whole := identity.HashSessionToken("named-"+from), identity.HashSessionToken("whole-"+from)
	return []sentCode{
		{named, fmt.Sprintf(`mutation createAuthCode(codeId: %s, codeHash: %s, clientId: "https://app.example.test", redirectURI: "https://app.example.test/callback", userId: %s, identityId: "sent", magicLinkRequestId: "sent", expiresAt: %s)`,
			quote(id), quote(named), owner, expires)},
		{whole, fmt.Sprintf(`insert("v1:identity:authCode", id=%s, payload={"codeHash":%s,"clientId":"https://assistant.example/client.json","redirectURI":"https://assistant.example/callback","userId":%s,"identityId":"sent","magicLinkRequestId":"","account":"a1","resource":"https://api.example.test/mcp","expiresAt":%s})`,
			quote(id+"-whole"), quote(whole), owner, expires)},
	}
}

func (n *signInRowsNode) askStream(t *testing.T, _ context.Context, who signedIn, query string) answer {
	t.Helper()
	stream, _, err := n.api.dial(t, who.first)
	require.NoError(t, err)
	defer func() { _ = stream.CloseSend() }()
	require.NoError(t, stream.Send(&memqlv1.MemqlClientMessage{MessageId: "ask", Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{
		ExecuteQuery: &memqlv1.ExecuteQueryMsg{RequestId: "ask", Query: query, Variables: &structpb.Struct{}}}}))
	var got answer
	for {
		message, err := stream.Recv()
		require.NoError(t, err, query)
		if refused := message.GetQueryError(); refused != nil {
			about := refused.GetError().GetMetadata()
			got.refusal, got.code = about["errorId"], refused.GetError().GetCode()+" "+about["code"]
			require.NotEmpty(t, got.refusal, query)
			return got
		}
		chunk := message.GetQueryResult()
		if chunk == nil {
			continue
		}
		raw, err := protojson.Marshal(chunk.GetResult())
		require.NoError(t, err)
		got.sent += string(raw)
		for _, value := range chunk.GetResult().GetData() {
			if row := value.GetStructValue(); row != nil {
				got.rows = append(got.rows, row.AsMap())
			}
		}
		if chunk.GetDone() {
			return got
		}
	}
}

func (n *signInRowsNode) askHTTP(t *testing.T, ctx context.Context, who signedIn, query string) answer {
	t.Helper()
	body, err := json.Marshal(map[string]string{"query": query})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+n.api.app.httpServer.Address()+memqlgrpc.GatewayPath, strings.NewReader(string(body)))
	require.NoError(t, err)
	carryInHeader(req, who.first)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %s", query, raw)
	var reply struct {
		Result struct {
			Data []json.RawMessage `json:"data"`
		} `json:"result"`
		Errors []struct {
			Code     string            `json:"code"`
			Metadata map[string]string `json:"metadata"`
		} `json:"errors"`
	}
	require.NoError(t, json.Unmarshal(raw, &reply))
	got := answer{sent: string(raw)}
	for _, item := range reply.Result.Data {
		var row map[string]any
		if json.Unmarshal(item, &row) == nil {
			got.rows = append(got.rows, row)
		}
	}
	if len(reply.Errors) > 0 {
		about := reply.Errors[0].Metadata
		got.refusal, got.code = about["errorId"], reply.Errors[0].Code+" "+about["code"]
		require.NotEmpty(t, got.refusal, query)
	}
	return got
}
