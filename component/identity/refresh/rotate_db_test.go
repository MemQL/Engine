package refresh

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// rotate_db_test.go -- a refresh that meets another writer of its session: the
// person who ends it, and the other tabs of the same browser.
//
// POSTGRES-GATED, because what is under test is the order in which two writes
// reach the row. Two rotators over one database, each with its own pool and
// engine, are two sign-in nodes.

const (
	helperClient = "https://assistant.example/client.json"
	helperDoor   = "https://api.example.test/mcp"
	accountDoor  = "https://api.memql.acme.test/mcp" // the front door of the account a1
)

type twoNodes struct {
	t        *testing.T
	nodes    [2]*Rotator
	db       *bun.DB
	audit    *recordingAudit
	person   string
	accounts []identity.AccountChoice // the person's, now
}

// newTwoNodes returns nil when there is no database to run on.
func newTwoNodes(t *testing.T) *twoNodes {
	t.Helper()
	keys := t.TempDir()
	km, err := identity.NewKeyManager(keys, "")
	require.NoError(t, err)
	require.NoError(t, km.Load())
	cfg := identity.Config{Enabled: true, BaseURL: "https://identity.test", JWTAudience: "memql", KeyDir: keys,
		AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 36 * time.Hour, AssistantDoorURL: helperDoor,
		RegisteredClients: []identity.RegisteredClient{{ClientId: helperClient, Name: "Helper", Assistant: "helper",
			RedirectURIs: []string{"https://assistant.example/callback"}}}}
	issuer, err := identity.NewJWTIssuer(km, cfg)
	require.NoError(t, err)

	n := &twoNodes{t: t, audit: &recordingAudit{}, person: "v1:identity:user:" + id.NewShortId(),
		accounts: []identity.AccountChoice{{ID: "a1", Name: "Acme"}}}
	for i := range n.nodes {
		store, db := replica(t)
		if store == nil {
			return nil
		}
		n.db = db
		n.nodes[i] = &Rotator{Cfg: cfg, Store: store, Issuer: issuer,
			Audit: keptAudit{n.audit, &identity.SlogAuditLogger{DB: &identity.EngineAuditSink{Engine: store.Engine}, Activity: &identity.ActivitySink{Engine: store.Engine}}},
			Accounts: func(context.Context, string) ([]identity.AccountChoice, error) {
				return n.accounts, nil
			},
			Doors: identity.NewDoorResolver(frontDoors{"memql.acme.test": "a1"})}
	}
	t.Cleanup(func() {
		_, _ = n.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE (concept='v1:identity:user' AND id=?)
			OR (concept='v1:identity:authSession' AND payload->>'userId'=?)
			OR (concept IN ('v1:identity:authActivity', 'v1:identity:auditEvent') AND payload->>'actorUserId'=?)`, n.person, n.person, n.person)
	})
	require.NoError(t, authtest.FromBefore(func() error {
		return n.nodes[0].Store.CreateUserOnFirstLogin(auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background())),
			n.person, "Ana", "ana-"+id.NewShortId()+"@example.test", "writer", false, identity.UserProfileSeed{})
	}))
	return n
}

// frontDoors is what the graph says of the accounts' live front doors: whose each
// reserved name is. nil is a graph that cannot be read.
type frontDoors map[string]string

func (d frontDoors) Execute(context.Context, string) (*memqlengine.ExecuteResult, error) {
	if d == nil {
		return nil, errors.New("statement timeout")
	}
	rows := []any{}
	for name, account := range d {
		rows = append(rows, map[string]any{"reservedName": name, "status": "live", "accountId": account})
	}
	return memqlengine.NewResultWithOutput(rows), nil
}

// served is the context in which a node answers these requests: what the middleware in
// front of them gives one that nobody has signed in on.
func served() (ctx context.Context) {
	identity.SystemActorMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { ctx = r.Context() })).
		ServeHTTP(nil, httptest.NewRequest(http.MethodPost, "/auth/refresh", nil))
	return ctx
}

func replica(t *testing.T) (*identity.Store, *bun.DB) {
	t.Helper()
	dsn := dbtest.DSN()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
	ping, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ping); err != nil {
		_ = db.Close()
		dbtest.Unreachable(t, "refreshing a session", dsn, err)
		return nil, nil
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err := memqlengine.LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	engine, err := memqlengine.New(db)
	require.NoError(t, err)
	engine.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	require.NoError(t, engine.Init(concept.DefaultRegistry()))
	return &identity.Store{Engine: engine, Logger: engine.Logger, DirectDB: func() *sql.DB { return db.DB }}, db
}

// keptAudit records every event, and writes it to the audit trail or to the
// activity log as a node does. A refresh token that comes back after its time is
// found on the latter.
type keptAudit struct {
	*recordingAudit
	stored identity.AuditLogger
}

func (a keptAudit) Log(ctx context.Context, ev identity.AuditEvent) {
	a.recordingAudit.Log(ctx, ev)
	a.stored.Log(ctx, ev)
}

// kinds is a session of each kind, by how it is made and refreshed.
var kinds = map[string]struct {
	assistant bool
	client    string
}{
	"a person's session":     {false, ""},
	"an assistant's session": {true, helperClient},
}

// session makes a session as the end of a sign-in or of an exchange leaves it,
// and returns its id and its first refresh token.
func (n *twoNodes) session(assistant bool) (session, token string) {
	n.t.Helper()
	if assistant {
		return n.connection(helperDoor)
	}
	return n.make(identity.NewAuthSession{Source: "oidc_cookie", ClientLabel: "A browser on Linux"})
}

// connection is an assistant's session at one address.
func (n *twoNodes) connection(resource string) (session, token string) {
	n.t.Helper()
	return n.make(identity.NewAuthSession{ClientId: helperClient, ClientLabel: "Helper", Assistant: "helper", Account: "a1", Resource: resource})
}

// make makes the session that in describes: an assistant's when it names one, and
// a sign-in of the person's when it does not.
func (n *twoNodes) make(in identity.NewAuthSession) (session, token string) {
	n.t.Helper()
	ctx, store := served(), n.nodes[0].Store
	session, err := identity.NewRandomId("")
	require.NoError(n.t, err)
	token, hash, err := NewRefreshToken()
	require.NoError(n.t, err)
	in.SessionId, in.Subject, in.UserId = session, n.person, n.person
	in.TokenHash, in.RefreshTokenHash = identity.HashSessionToken("first-"+session), hash
	in.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	if in.Assistant != "" {
		_, err = store.CreateAssistantSession(ctx, 1000, in)
	} else {
		err = store.CreateClientAuthSession(ctx, 0, in)
	}
	require.NoError(n.t, err)
	return session, token
}

func (n *twoNodes) read(session string) *identity.AuthSessionRow {
	n.t.Helper()
	row, err := n.nodes[1].Store.LookupAuthSessionById(served(), session)
	require.NoError(n.t, err)
	require.NotNil(n.t, row)
	return row
}

// end ends a session as a sign-out on one of the nodes does.
func (n *twoNodes) end(node int, session string) error {
	_, err := n.nodes[node].Store.RevokeAuthSession(served(), session, "user_action")
	return err
}

// interrupted lets something else happen at the last moment before a statement:
// after everything that was read for it. It does so a number of times.
type interrupted struct {
	identity.EngineExecutor
	before string
	times  int
	by     func()
}

func (e *interrupted) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if e.times > 0 && strings.HasPrefix(query, e.before) {
		e.times--
		e.by()
	}
	return e.EngineExecutor.Execute(ctx, query)
}

func atTheSameMoment(runs ...func()) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, run := range runs {
		wg.Go(func() {
			<-start
			run()
		})
	}
	close(start)
	wg.Wait()
}

// A refresh reads the session, decides, and writes it. An ending that arrives in
// between holds: the refresh gives nothing out and answers as for any session
// that has ended.
func TestARefreshDoesNotBringBackASessionThatEndedMeanwhile(t *testing.T) {
	for name, kind := range kinds {
		t.Run(name, func(t *testing.T) {
			n := newTwoNodes(t)
			if n == nil {
				return
			}
			session, token := n.session(kind.assistant)
			node := n.nodes[0]
			node.Store.Engine = &interrupted{node.Store.Engine, "mutation rotateAuthSession(", 1, func() { require.NoError(t, n.end(1, session)) }}

			res, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: kind.client})
			require.ErrorIs(t, err, ErrSessionRevoked)
			require.Nil(t, res)
			row := n.read(session)
			require.False(t, row.RevokedAt.IsZero(), "the refresh brought the session back")
			require.Equal(t, "user_action", row.RevokedReason)
			activity := n.audit.onStream(identity.StreamActivity)
			require.Len(t, activity, 1)
			require.Equal(t, []string{"session_refresh_blocked", "session_revoked"}, []string{activity[0].Action, activity[0].FailureReason})

			_, err = node.Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: kind.client})
			require.ErrorIs(t, err, ErrSessionRevoked)
		})
	}
}

// The other way round: the refresh writes while somebody ends the session. The
// ending is not lost, whatever the refresh gave out.
func TestEndingASessionHoldsThoughItWasRefreshedMeanwhile(t *testing.T) {
	for name, kind := range kinds {
		t.Run(name, func(t *testing.T) {
			n := newTwoNodes(t)
			if n == nil {
				return
			}
			session, token := n.session(kind.assistant)
			var next *RotateResult
			store := n.nodes[1].Store
			store.Engine = &interrupted{store.Engine, "mutation revokeAuthSession(", 1, func() {
				var err error
				next, err = n.nodes[0].Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: kind.client})
				require.NoError(t, err)
			}}
			require.NoError(t, n.end(1, session))

			row := n.read(session)
			require.False(t, row.RevokedAt.IsZero(), "the refresh undid the ending")
			require.Equal(t, HashRefreshToken(next.RefreshToken), row.RefreshTokenHash, "the ending undid the refresh")
			_, err := n.nodes[0].Rotate(served(), RotateInput{PresentedRefreshToken: next.RefreshToken, ClientId: kind.client})
			require.ErrorIs(t, err, ErrSessionRevoked)
		})
	}
}

// Both at once, on two nodes, many times over: the session is ended while the
// refresh writes. However the two writes fall, the session has ended.
func TestASessionEndedWhileARefreshWritesHasEnded(t *testing.T) {
	const tries = 40
	for name, kind := range kinds {
		t.Run(name, func(t *testing.T) {
			n := newTwoNodes(t)
			if n == nil {
				return
			}
			node, engine, cameBack := n.nodes[0], n.nodes[0].Store.Engine, 0
			for range tries {
				session, token := n.session(kind.assistant)
				ended := make(chan error, 1)
				node.Store.Engine = &interrupted{engine, "mutation rotateAuthSession(", 1, func() { go func() { ended <- n.end(1, session) }() }}
				_, refreshed := node.Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: kind.client})
				node.Store.Engine = engine
				require.NoError(t, <-ended)
				if refreshed != nil {
					require.ErrorIs(t, refreshed, ErrSessionRevoked)
				}
				if n.read(session).RevokedAt.IsZero() {
					cameBack++
				}
			}
			require.Zero(t, cameBack, "of %d sessions that were ended", tries)
		})
	}
}

// Two tabs of one browser hold the same refresh token. When both present it at
// the same moment, both get an answer, and the row is left as the later write
// says it: its own token, and the one that both presented, which still works for
// the length of the grace window.
func TestTwoTabsThatRefreshAtTheSameMomentAreBothServed(t *testing.T) {
	for name, kind := range kinds {
		t.Run(name, func(t *testing.T) {
			n := newTwoNodes(t)
			if n == nil {
				return
			}
			session, token := n.session(kind.assistant)
			ask := RotateInput{PresentedRefreshToken: token, ClientId: kind.client}
			var first *RotateResult
			node := n.nodes[0]
			node.Store.Engine = &interrupted{node.Store.Engine, "mutation rotateAuthSession(", 1, func() {
				var err error
				first, err = n.nodes[1].Rotate(served(), ask)
				require.NoError(t, err)
			}}
			second, err := node.Rotate(served(), ask)
			require.NoError(t, err)
			require.NotEqual(t, first.RefreshToken, second.RefreshToken)

			row := n.read(session)
			require.Equal(t, []string{HashRefreshToken(second.RefreshToken), HashRefreshToken(token)}, []string{row.RefreshTokenHash, row.PreviousRefreshTokenHash})
			_, err = node.Rotate(served(), ask)
			require.NoError(t, err, "the token both tabs presented is in its grace window")
		})
	}
}

// Many tabs, as when a browser opens again with all of them. Every one is
// served, the session stands, and the browser goes on with the token of the
// refresh that wrote last.
func TestManyTabsThatRefreshAtTheSameMomentAreAllServed(t *testing.T) {
	const tabs = 12
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, token := n.session(false)
	answers, errs := make([]*RotateResult, tabs), make([]error, tabs)
	runs := make([]func(), tabs)
	for i := range runs {
		runs[i] = func() {
			answers[i], errs[i] = n.nodes[i%2].Rotate(served(), RotateInput{PresentedRefreshToken: token})
		}
	}
	atTheSameMoment(runs...)

	row, current := n.read(session), ""
	for i := range tabs {
		require.NoError(t, errs[i])
		if HashRefreshToken(answers[i].RefreshToken) == row.RefreshTokenHash {
			current = answers[i].RefreshToken
		}
	}
	require.True(t, row.RevokedAt.IsZero())
	require.NotEmpty(t, current, "the row names a token that no tab got")
	_, err := n.nodes[0].Rotate(served(), RotateInput{PresentedRefreshToken: current})
	require.NoError(t, err)
	require.Empty(t, n.audit.onStream(identity.StreamAudit), "tabs that refresh together were taken for a stolen token")
}

// A row that never holds still is no reason to refuse anybody. The refresh gives
// up as it does when a statement fails, and the session is left as it is.
func TestARefreshThatNeverGetsToWriteIsAFailure(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, token := n.session(false)
	node := n.nodes[0]
	node.Store.Engine = &interrupted{node.Store.Engine, "mutation rotateAuthSession(", 1000, func() {
		require.NoError(t, n.nodes[1].Store.RotateAuthSession(served(), session, HashRefreshToken(token), "", time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)))
	}}
	res, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: token})
	require.Error(t, err)
	require.Nil(t, res)
	for _, refusal := range []error{ErrSessionNotFound, ErrSessionRevoked, ErrSessionExpired, ErrTokenMismatch, ErrPersonInactive, ErrClientMismatch, ErrNotABrowserSession, ErrLeftAccount} {
		require.NotErrorIs(t, err, refusal)
	}
	require.True(t, n.read(session).RevokedAt.IsZero())
}

// replayed is a session of which a refresh token is about to come back that two
// refreshes have left behind. next is the one that its client holds by now.
func (n *twoNodes) replayed(assistant bool, client string) (session, token, next string) {
	n.t.Helper()
	session, token = n.session(assistant)
	next = token
	for i := range 2 {
		res, err := n.nodes[i].Rotate(served(), RotateInput{PresentedRefreshToken: next, ClientId: client})
		require.NoError(n.t, err)
		next = res.RefreshToken
	}
	return session, token, next
}

// signals is what the audit trail holds of the replays of one session: whose it
// was, on which client, whether the session has ended, and a second "true" when it had
// ended already.
func (n *twoNodes) signals(session string) []string {
	n.t.Helper()
	var signals []string
	require.NoError(n.t, n.db.NewRaw(`SELECT concat_ws(' ', payload->>'actorUserId', payload->'detail'->>'clientLabel', payload->'detail'->>'sessionEnded', payload->'detail'->>'alreadyEnded') FROM "MemoryNodes"
		WHERE concept='v1:identity:auditEvent' AND payload->>'action'='refresh_token_reuse_detected' AND payload->>'targetId' IN (?, ?)`,
		session, "v1:identity:authSession:"+session).Scan(context.Background(), &signals))
	return signals
}

// A token that two refreshes have left behind is a copy in other hands. It ends
// the session, of either kind, and the trail says whose session that was.
func TestAReplayEndsTheSessionAndNamesItsClient(t *testing.T) {
	for name, kind := range kinds {
		t.Run(name, func(t *testing.T) {
			n := newTwoNodes(t)
			if n == nil {
				return
			}
			session, token, next := n.replayed(kind.assistant, kind.client)
			_, err := n.nodes[0].Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: kind.client})
			require.ErrorIs(t, err, ErrTokenMismatch)
			row := n.read(session)
			require.Equal(t, "reuse_detected", row.RevokedReason)
			require.NotEmpty(t, row.ClientLabel)
			require.Equal(t, []string{n.person + " " + row.ClientLabel + " true"}, n.signals(session))

			_, err = n.nodes[1].Rotate(served(), RotateInput{PresentedRefreshToken: next, ClientId: kind.client})
			require.ErrorIs(t, err, ErrSessionRevoked)
		})
	}
}

// When the session cannot be ended, whoever has the copy can go on with it. The
// trail has to say that, and not only that the replay was seen.
func TestAReplayWhoseSessionStillStandsSaysSo(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, token, next := n.replayed(false, "")
	node := *n.nodes[0]
	node.Store = &identity.Store{Engine: failing{node.Store.Engine, "revokeAuthSession"}, Logger: node.Store.Logger}
	_, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: token})
	require.ErrorIs(t, err, ErrTokenMismatch)
	require.Equal(t, []string{n.person + " A browser on Linux false"}, n.signals(session))
	_, err = n.nodes[1].Rotate(served(), RotateInput{PresentedRefreshToken: next})
	require.NoError(t, err)
}

// Whoever presents a copy may be the one who must not have it. It does not help
// them to hang up, not even before the node has looked whether it is one: the
// session ends, and the trail says so.
func TestAReplayEndsTheSessionThoughItsSenderHangsUp(t *testing.T) {
	for _, moment := range []string{"query authActivityByRetiredHash(", "mutation revokeAuthSession("} {
		t.Run(strings.TrimSuffix(moment, "("), func(t *testing.T) {
			n := newTwoNodes(t)
			if n == nil {
				return
			}
			session, token, _ := n.replayed(false, "")
			ctx, hangUp := context.WithCancel(served())
			defer hangUp()
			node := *n.nodes[0]
			node.Store = &identity.Store{Engine: &interrupted{node.Store.Engine, moment, 1, hangUp}, Logger: node.Store.Logger}
			var until time.Time
			node.SecurityNotice = func(ctx context.Context, _ SecurityNoticeInput) { until, _ = ctx.Deadline() }
			_, err := node.Rotate(ctx, RotateInput{PresentedRefreshToken: token})
			require.ErrorIs(t, err, ErrTokenMismatch)
			require.Error(t, ctx.Err())
			require.False(t, until.IsZero(), "nothing ends what a replay sets off")
			require.Less(t, time.Until(until), time.Minute)
			require.Equal(t, "reuse_detected", n.read(session).RevokedReason)
			require.Equal(t, []string{n.person + " A browser on Linux true"}, n.signals(session))
		})
	}
}

// timed notes how long a statement may take.
type timed struct {
	identity.EngineExecutor
	statement string
	limits    []time.Duration
}

func (e *timed) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(query, e.statement) {
		until, _ := ctx.Deadline()
		e.limits = append(e.limits, time.Until(until))
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// Anybody can send a token that no node gave out, as often as they like. The node
// looks whether it is a copy, also when they hang up, and that takes seconds at most.
func TestATokenThatNobodyGaveOutIsNotLookedForForLong(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	node := *n.nodes[0]
	look := &timed{EngineExecutor: node.Store.Engine, statement: "query authActivityByRetiredHash("}
	node.Store = &identity.Store{Engine: look, Logger: node.Store.Logger}
	_, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: "nobody gave this out"})
	require.ErrorIs(t, err, ErrSessionNotFound)
	require.Len(t, look.limits, 1)
	require.Positive(t, look.limits[0], "nothing ends the look")
	require.LessOrEqual(t, look.limits[0], 10*time.Second)
}

// Anybody can send a token that no node gave out, without signing in and as often as they
// like. So none of them leaves a row, and the node's own log has them. A refused refresh
// of somebody's session leaves one, and it is that person's.
//
// The log has one line about either, the attempt itself. A line that a write had failed
// reads like a fault of the node, and no sender can set one off.
func TestOnlyARefusedRefreshOfSomebodysSessionIsStored(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, theirs := n.session(false)
	require.NoError(t, n.end(1, session))
	var log strings.Builder
	node := *n.nodes[0]
	node.Audit = &identity.SlogAuditLogger{Logger: slog.New(slog.NewTextHandler(&log, nil)), Activity: &identity.ActivitySink{Engine: node.Store.Engine}}
	sender := "sender-" + id.NewShortId()
	for token, refused := range map[string]error{"nobody gave this out": ErrSessionNotFound, theirs: ErrSessionRevoked} {
		log.Reset()
		_, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: token, UserAgent: sender})
		require.ErrorIs(t, err, refused)
		require.Contains(t, log.String(), "user_agent="+sender)
		require.Equal(t, 1, strings.Count(log.String(), "\n"), log.String())
	}
	var whose []string
	require.NoError(t, n.db.NewRaw(`SELECT payload->>'actorUserId' FROM "MemoryNodes" WHERE payload->>'userAgent' = ?`, sender).Scan(context.Background(), &whose))
	require.Equal(t, []string{n.person}, whose)
}

// A copy may come back after its session has ended, as when the person signed out
// everywhere. It is on the trail all the same, because somebody holds it, and it says
// that the session had ended already.
func TestACopyThatComesBackAfterTheEndDidNotEndTheSession(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, token, _ := n.replayed(false, "")
	require.NoError(t, n.end(1, session))
	_, err := n.nodes[0].Rotate(served(), RotateInput{PresentedRefreshToken: token})
	require.ErrorIs(t, err, ErrTokenMismatch)
	require.Equal(t, "user_action", n.read(session).RevokedReason)
	require.Equal(t, []string{n.person + " A browser on Linux true true"}, n.signals(session))
}

// Many copies of one token may come back at the same moment, at different nodes. The
// session ends once, and nothing is written to it after that. Each copy is on the
// trail, because whoever sent it did hold the token. One of them says that it ended the
// session, and the others that it had ended already.
func TestManyCopiesOfATokenEndTheSessionOnce(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, token, _ := n.replayed(false, "")
	versions := func() (count int) {
		require.NoError(t, n.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id IN (?, ?)`,
			session, "v1:identity:authSession:"+session).Scan(context.Background(), &count))
		return count
	}
	const copies = 8
	before, errs, sent := versions(), make([]error, copies), make([]func(), copies)
	for i := range sent {
		sent[i] = func() {
			_, errs[i] = n.nodes[i%2].Rotate(served(), RotateInput{PresentedRefreshToken: token})
		}
	}
	atTheSameMoment(sent...)
	for _, err := range errs {
		require.ErrorIs(t, err, ErrTokenMismatch)
	}
	ended := n.read(session)
	require.Equal(t, "reuse_detected", ended.RevokedReason)
	require.Equal(t, before+1, versions())
	first := n.person + " A browser on Linux true"
	signals := append([]string{first}, slices.Repeat([]string{first + " true"}, copies-1)...)
	require.ElementsMatch(t, signals, n.signals(session))

	// One that comes later finds it as it ended.
	_, err := n.nodes[0].Rotate(served(), RotateInput{PresentedRefreshToken: token})
	require.ErrorIs(t, err, ErrTokenMismatch)
	require.Equal(t, ended, n.read(session))
	require.ElementsMatch(t, append(signals, first+" true"), n.signals(session))
}

// failing is a graph on which every statement that names a construct fails.
type failing struct {
	identity.EngineExecutor
	construct string
}

func (e failing) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(query, " "+e.construct+"(") {
		return nil, errors.New("statement timeout")
	}
	return e.EngineExecutor.Execute(ctx, query)
}
