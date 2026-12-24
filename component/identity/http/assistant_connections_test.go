package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/refresh"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// assistant_connections_test.go -- a person sees which assistants can act as
// them, and ends one. The routes are driven as the page at /connections drives
// them, on two nodes over one database: whose a session is, what kind it is and
// whether it has ended is what the rows say, and no stand-in.

// atConnections is a person at the connections page, whose two nodes go by the
// test's clock.
type atConnections struct {
	*connecting
	nodes []*Server
	db    *bun.DB
}

// newAtConnections returns nil when there is no database to run on.
func newAtConnections(t *testing.T) *atConnections {
	t.Helper()
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return nil
	}
	for _, node := range nodes {
		node.Now = func() time.Time { return c.clock }
	}
	c.node, c.ask = nodes[0], WebAuthnLoginBeginRequest{Purpose: "connections"}
	return &atConnections{connecting: c, nodes: nodes, db: db}
}

func someone() string { return "v1:identity:user:" + id.NewShortId() }

// connection writes a live connection of a person, as the exchange of a code
// does, with what change makes different. It returns the id of its session.
func (c *atConnections) connection(person string, change func(*identity.NewAuthSession)) string {
	c.t.Helper()
	c.forgetSessionsOf(person)
	session := identity.NewAuthSession{
		SessionId: id.NewShortId(), Subject: person, UserId: person, IdentityId: "v1:identity:identity:pk",
		TokenHash: identity.HashSessionToken("first"), RefreshTokenHash: identity.HashSessionToken("first refresh"),
		ClientId: helperClient.ClientId, ClientLabel: "Helper", Assistant: "helper", Account: "a1", Resource: instanceDoor,
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
	}
	if change != nil {
		change(&session)
	}
	_, err := c.nodes[0].Store.CreateAssistantSession(identity.ContextWithSystemActor(context.Background()), 0, session)
	require.NoError(c.t, err)
	return session.SessionId
}

// signedIn writes the session of a sign-in of a person's own.
func (c *atConnections) signedIn(person string) string {
	c.t.Helper()
	c.forgetSessionsOf(person)
	session := id.NewShortId()
	require.NoError(c.t, c.nodes[0].Store.CreateAuthSession(identity.ContextWithSystemActor(context.Background()), session, person,
		identity.HashSessionToken("first"), "bff_exchange", person, "", "A browser", time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)))
	return session
}

func (c *atConnections) forgetSessionsOf(person string) {
	c.t.Cleanup(func() {
		_, _ = c.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND payload->>'userId'=?`, person)
	})
}

// row is a session as it is now, read on the other node than the one asked.
func (c *atConnections) row(session string) *identity.AuthSessionRow {
	c.t.Helper()
	row, err := c.nodes[1].Store.LookupAuthSessionById(identity.ContextWithSystemActor(context.Background()), session)
	require.NoError(c.t, err)
	require.NotNil(c.t, row, session)
	return row
}

func (c *atConnections) stands(session string) {
	c.t.Helper()
	require.True(c.t, c.row(session).RevokedAt.IsZero(), "%s was ended: %s", session, c.row(session).RevokedReason)
}

// view is what the person is shown of a connection with the assistant in the
// account Acme, at the instance's own door.
func (c *atConnections) view(session string) ConnectionView {
	c.t.Helper()
	row := c.row(session)
	return ConnectionView{ID: session, Assistant: "Helper", Account: "Acme", Door: "api.example.test",
		Since: row.FirstAuthAt.UTC().Format(time.RFC3339), LastUsed: row.LastRefreshedAt.UTC().Format(time.RFC3339)}
}

// shown requires an answer with the person's connections, and returns it. The
// list is there when they have none as well: it is how the page knows that.
func (c *atConnections) shown(rec *httptest.ResponseRecorder, connections ...ConnectionView) WebAuthnLoginFinishResponse {
	c.t.Helper()
	require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
	setsNoCookie(c.t, "a list of connections", rec)
	require.Equal(c.t, "no-store", rec.Header().Get("Cache-Control"))
	var answer WebAuthnLoginFinishResponse
	require.NoError(c.t, json.Unmarshal(rec.Body.Bytes(), &answer))
	require.Equal(c.t, WebAuthnLoginFinishResponse{Success: true, Ticket: answer.Ticket,
		Connections: append([]ConnectionView{}, connections...)}, answer)
	return answer
}

func (c *connecting) end(ticket, session string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/connections/end", map[string]string{"ticket": ticket, "sessionId": session})
}

// notShown requires a refusal on the way to the list or to an ending.
func (c *connecting) notShown(rec *httptest.ResponseRecorder, status int, code, reason string) identity.AuditEvent {
	c.t.Helper()
	return c.refusedAs("assistant_connections_refused", rec, status, code, reason)
}

// events is how many events of an action there are.
func (c *connecting) events(action string) (n int) {
	for _, event := range c.audit.snapshot() {
		if event.Action == action {
			n++
		}
	}
	return n
}

func TestATouchListsOnlyThePersonsAssistantConnections(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	system, soon := identity.ContextWithSystemActor(context.Background()), time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	older := c.connection(c.person, nil)
	c.signedIn(c.person)
	newer := c.connection(c.person, nil)
	c.connection(someone(), nil)
	ended := c.connection(c.person, nil)
	endsElsewhere(t, c.nodes[0], ended, "admin")
	// The latest connected comes first, whichever was used last. This one was
	// connected the day before, and is used now.
	_, err := c.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{firstAuthenticatedAt}', to_jsonb(?::text))
		WHERE concept='v1:identity:authSession' AND id=?`, time.Now().Add(-24*time.Hour).UTC().Format(time.RFC3339Nano), "v1:identity:authSession:"+older)
	require.NoError(t, err)
	require.NoError(t, c.nodes[0].Store.RotateAuthSession(system, older, identity.HashSessionToken("r2"), identity.HashSessionToken("r1"), soon))
	sessions := func() (n int) {
		require.NoError(t, c.db.NewRaw(`SELECT count(DISTINCT id) FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND payload->>'userId'=?`, c.person).
			Scan(context.Background(), &n))
		return n
	}
	before := sessions()

	begun := c.begin()
	c.node = c.nodes[1]
	rec := c.touch(begun)
	unused, used := c.view(newer), c.view(older)
	require.Equal(t, unused.Since, unused.LastUsed, "connecting it is its first use")
	require.Less(t, used.Since, used.LastUsed)
	answer := c.shown(rec, unused, used)
	require.NotEmpty(t, answer.Ticket)
	// The names the page's script reads.
	require.JSONEq(t, `{"success": true, "ticket": "`+answer.Ticket+`", "connections": [
		{"id": "`+newer+`", "assistant": "Helper", "account": "Acme", "door": "api.example.test", "since": "`+unused.Since+`", "lastUsed": "`+unused.LastUsed+`"},
		{"id": "`+older+`", "assistant": "Helper", "account": "Acme", "door": "api.example.test", "since": "`+used.Since+`", "lastUsed": "`+used.LastUsed+`"}]}`,
		rec.Body.String())

	// It is no sign-in: nothing was made that could sign anybody in.
	require.Zero(t, codesOf(t, c.db, c.person))
	require.Equal(t, before, sessions())
	require.Zero(t, c.events("passkey_login_succeeded"))
}

func TestAPersonWithNoConnectionIsShownNone(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	c.signedIn(c.person)
	require.NotEmpty(t, c.shown(c.connect()).Ticket, "the page takes an answer without a ticket for a failure")
}

// A ticket ends as many connections as the person likes, on any node, until it
// expires.
func TestEndingAConnection(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	second := c.connection(c.person, nil)
	first := c.connection(c.person, nil)
	ticket := c.shown(c.connect(), c.view(first), c.view(second)).Ticket

	c.node = c.nodes[1]
	left := c.shown(c.end(ticket, first), c.view(second))
	require.Empty(t, left.Ticket, "the page has its ticket")
	require.Equal(t, "user_action", c.row(first).RevokedReason)
	require.False(t, c.row(first).RevokedAt.IsZero())
	c.stands(second)

	events := c.audit.snapshot()
	ended := events[len(events)-1]
	require.Equal(t, "assistant_connection_ended", ended.Action)
	require.Equal(t, identity.AuditOutcomeSuccess, ended.Outcome)
	require.Equal(t, c.person, ended.ActorUserId)
	require.NotEmpty(t, ended.ActorIdentity)
	require.Equal(t, first, memqlengine.BareShortId(ended.TargetId))
	require.Equal(t, map[string]any{
		"clientId": helperClient.ClientId, "assistant": "helper", "account": "a1", "resource": instanceDoor,
	}, ended.Detail)

	c.node, c.clock = c.nodes[0], c.clock.Add(5*time.Minute-time.Second)
	c.shown(c.end(ticket, second))
	require.Equal(t, "user_action", c.row(second).RevokedReason)
}

// ENDED IS ENDED, and the assistant is not asked. It still holds both of its
// tokens: the access token no longer stands, and the refresh token gets it no
// other one, for the reason that the session has ended.
func TestAnEndedConnectionWorksNoMore(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection, other := c.connection(c.person, nil), c.nodes[1]
	require.NoError(t, other.Store.RotateAuthSession(identity.ContextWithSystemActor(context.Background()), connection,
		refresh.HashRefreshToken("held"), "", time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)))
	stands := func() error {
		return verifier.SessionStanding{Source: other.Store}.Check(context.Background(), verifier.SessionCredential{UserId: c.person, SessionId: connection})
	}
	require.NoError(t, stands())
	c.shown(c.end(c.ticket(c.connect()), connection))
	require.ErrorIs(t, stands(), verifier.ErrSessionRevoked)

	c.node = other
	c.node.Rotator = &refresh.Rotator{Cfg: other.Cfg, Store: other.Store, Issuer: other.Issuer, Audit: c.audit}
	rec := c.post("/oauth/token", map[string]string{"grant_type": "refresh_token", "refresh_token": "held", "client_id": helperClient.ClientId})
	answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_grant", "")
	setsNoCookie(t, "a refresh of what was ended", rec)
	events := c.audit.snapshot()
	refused := events[len(events)-1]
	require.Equal(t, "session_refresh_blocked", refused.Action)
	require.Equal(t, "session_revoked", refused.FailureReason)
	require.Equal(t, connection, memqlengine.BareShortId(refused.TargetId))
}

// Two pages may show the same connection. The second to end it is told what is
// left, and writes nothing: why and when it ended stays as it was.
func TestAConnectionThatHasEndedStaysAsItEnded(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection, other := c.connection(c.person, nil), c.connection(c.person, nil)
	ticket := c.ticket(c.connect())
	endsElsewhere(t, c.nodes[0], connection, "admin")
	at := c.row(connection).RevokedAt

	c.shown(c.end(ticket, connection), c.view(other))
	require.Equal(t, "admin", c.row(connection).RevokedReason)
	require.Equal(t, at, c.row(connection).RevokedAt)
	require.Zero(t, c.events("assistant_connection_ended"))
}

// Both may also end it at one moment, each on another node. Each is told what is
// left, and it ended once: the row and the trail say the same.
func TestAConnectionEndedOnTwoPagesAtOnceEndsOnce(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection, other := c.connection(c.person, nil), c.connection(c.person, nil)
	ticket := c.ticket(c.connect())
	var ended *identity.AuthSessionRow
	c.node.Store.Engine = &interrupted{c.node.Store.Engine, "mutation revokeAuthSession(", func() {
		c.node = c.nodes[1]
		c.shown(c.end(ticket, connection), c.view(other))
		ended = c.row(connection)
	}}
	c.shown(c.end(ticket, connection), c.view(other))
	require.NotNil(t, ended)
	require.Equal(t, 1, c.events("assistant_connection_ended"))
	require.Equal(t, ended, c.row(connection))
}

// The browser picks among the connections of the ticket's person, and says
// nothing about whose they are. Somebody else's gets the answer that one nobody
// has gets.
func TestAPersonCannotEndAnothersConnection(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	own, theirs := c.connection(c.person, nil), c.connection(someone(), nil)
	ticket := c.ticket(c.connect())
	for _, spelling := range []string{theirs, "v1:identity:authSession:" + theirs} {
		event := c.notShown(c.end(ticket, spelling), http.StatusNotFound, "unknown_connection", "session_of_another")
		require.Equal(t, c.person, event.ActorUserId)
		require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
	}
	for _, nobodys := range []string{id.NewShortId(), "", `x" || true`} {
		c.notShown(c.end(ticket, nobodys), http.StatusNotFound, "unknown_connection", "session_unknown")
	}
	c.stands(theirs)
	c.stands(own)
	require.Zero(t, c.events("assistant_connection_ended"))
}

func TestABrowserSessionIsNotEndedHere(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	browser := c.signedIn(c.person)
	c.notShown(c.end(c.ticket(c.connect()), browser), http.StatusNotFound, "unknown_connection", "session_of_no_assistant")
	c.stands(browser)
}

func TestEndingNeedsALiveConnectionsTicket(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection := c.connection(c.person, nil)
	c.notShown(c.end("", connection), http.StatusBadRequest, "invalid_ticket", "ticket_unknown")
	c.notShown(c.end("made-up", connection), http.StatusBadRequest, "invalid_ticket", "ticket_unknown")

	// One that finishes an approval, made on the same host by the same person.
	begin := c.ask
	c.ask = WebAuthnLoginBeginRequest{ClientId: helperClient.ClientId, RedirectURI: helperClient.RedirectURIs[0],
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256", Resource: instanceDoor}
	c.notShown(c.end(c.ticket(c.connect()), connection), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_page")
	c.ask = begin

	ticket := c.ticket(c.connect())
	c.clock = c.clock.Add(5*time.Minute + time.Second)
	event := c.notShown(c.end(ticket, connection), http.StatusBadRequest, "invalid_ticket", "ticket_expired")
	require.Equal(t, c.person, event.ActorUserId)
	c.stands(connection)
}

// The other way round: the ticket of this page approves no assistant.
func TestAConnectionsTicketApprovesNothing(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	c.refused(c.approve(c.ticket(c.connect()), "a1"), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_page")
	require.Zero(t, codesOf(t, c.db, c.person))
}

// Each sign-in host has the page, and a ticket works on the host it was made
// on. All of the person's connections are shown on each.
func TestATicketWorksOnTheHostItWasMadeOn(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection := c.connection(c.person, func(s *identity.NewAuthSession) { s.Account, s.Resource = "a2", accountDoor })
	atTheDoor := c.view(connection)
	atTheDoor.Account, atTheDoor.Door = "Bolt", "api.memql.acme.test"
	issuers := c.shown(c.connect(), atTheDoor).Ticket
	c.standAt(accountPage, "memql.acme.test")
	doors := c.shown(c.connect(), atTheDoor).Ticket

	c.notShown(c.end(issuers, connection), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_host")
	c.standAt(instancePage, "identity.example.test")
	c.notShown(c.end(doors, connection), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_host")
	// Which host that was is not for the browser to say either.
	_, secret, _ := strings.Cut(doors, "#")
	c.notShown(c.end(instancePage+"#"+secret, connection), http.StatusBadRequest, "invalid_ticket", "ticket_unknown")
	c.stands(connection)
	c.shown(c.end(issuers, connection))
}

// A front door's page may be answered by a node that cannot read which front doors
// are live. It cannot tell whose host that is, and so not that the ticket is another
// host's. It fails, the connection goes on, and the ticket ends it at the next try.
func TestATicketIsNotRefusedByAListThatCannotBeRead(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection := c.connection(c.person, nil)
	c.standAt(accountPage, "memql.acme.test")
	ticket := c.shown(c.connect(), c.view(connection)).Ticket

	doors := c.node.Doors
	c.node.Doors = unreadableDoors()
	event := c.notShown(c.end(ticket, connection), http.StatusInternalServerError, "lookup_failed", "lookup_failed")
	require.Equal(t, identity.AuditOutcomeFailure, event.Outcome)
	require.Equal(t, c.person, event.ActorUserId)
	c.stands(connection)

	c.node.Doors = doors
	c.shown(c.end(ticket, connection))
}

// The passkey has to be touched on the sign-in node's own page of the host that
// was asked: the shell may prompt for the same passkey, and says nothing of
// connections.
func TestATouchForConnectionsCountsOnTheirPage(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	c.connection(c.person, nil)
	for touched, at := range map[string]struct{ page, rpID string }{
		instanceShell: {instancePage, "identity.example.test"},
		accountShell:  {accountPage, "memql.acme.test"},
	} {
		c.standAt(at.page, at.rpID)
		c.passkey.origin = touched
		event := c.notShown(c.connect(), http.StatusForbidden, "assistant_elsewhere", "assistant_elsewhere")
		require.Equal(t, c.person, event.ActorUserId)
		require.Equal(t, touched, event.Detail["page"])
	}
	// What was begun on one host is finished on no other.
	c.standAt(instancePage, "identity.example.test")
	begun := c.begin()
	c.standAt(accountPage, "memql.acme.test")
	answered(t, c.touch(begun), http.StatusBadRequest, codedShape, "challenge_not_found", "")
	require.Zero(t, c.tickets())
}

// tickets is how many tickets the person was given.
func (c *atConnections) tickets() (n int) {
	c.t.Helper()
	require.NoError(c.t, c.db.NewRaw(`SELECT count(DISTINCT id) FROM "MemoryNodes" WHERE concept='v1:identity:connectTicket' AND payload->>'userId'=?`, c.person).
		Scan(context.Background(), &n))
	return n
}

// Somebody who was switched off is shown nothing and ends nothing, with a ticket
// from before as well.
func TestAPersonWhoWasSwitchedOffGetsNothing(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection := c.connection(c.person, nil)
	ticket := c.ticket(c.connect())
	_, err := c.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || '{"active": false}' WHERE concept='v1:identity:user' AND id=?`, c.person)
	require.NoError(t, err)

	for name, rec := range map[string]*httptest.ResponseRecorder{"the list": c.connect(), "an ending": c.end(ticket, connection)} {
		event := c.notShown(rec, http.StatusForbidden, "person_inactive", "person_inactive")
		require.Equal(t, c.person, event.ActorUserId, name)
	}
	require.Equal(t, 1, c.tickets())
	c.stands(connection)
}

// What the names say is for people to go by, so two accounts whose names look the
// same are told apart by their ids, and an account whose name is not known, as
// one that the person has left, goes by its id. An assistant is called what the
// person approved it as, whatever the settings call it by now, and its label when
// that is not known or shows nothing.
func TestAConnectionIsNamedSoThatItCanBeToldApart(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	c.accounts = []identity.AccountChoice{acme, {ID: "a7", Name: " Ac\u200bme\u202e"}, bolt, {ID: "a8"}}
	in := func(account string) (string, ConnectionView) {
		session := c.connection(c.person, func(s *identity.NewAuthSession) { s.Account = account })
		return session, c.view(session)
	}
	_, one := in("a1")
	_, other := in("a7")
	_, only := in("a2")
	_, unnamed := in("a8")
	_, left := in("a9")
	one.AccountID, other.Account, other.AccountID = "a1", "Ac\u200bme", "a7"
	only.Account, unnamed.Account, left.Account = "Bolt", "a8", "a9"
	c.shown(c.connect(), left, unnamed, only, other, one)

	c.accounts = []identity.AccountChoice{acme, bolt}
	one.AccountID, other.AccountID, other.Account = "", "", "a7"
	renamed := helperClient
	renamed.Name = "Another name"
	another := identity.RegisteredClient{ClientId: "https://other.example/client.json", RedirectURIs: []string{"https://other.example/callback"}, Assistant: "other"}
	for _, now := range []identity.RegisteredClient{renamed, another} {
		c.node.Cfg.RegisteredClients = []identity.RegisteredClient{boardClient, now}
		c.shown(c.connect(), left, unnamed, only, other, one)
	}

	called := func(name string) ConnectionView {
		return c.view(c.connection(c.person, func(s *identity.NewAuthSession) {
			s.ClientId, s.ClientLabel, s.Assistant = another.ClientId, name, another.Assistant
		}))
	}
	nameless, blank, turned := called(""), called("\u3164"), called(" Other\u202e")
	nameless.Assistant, blank.Assistant, turned.Assistant = "other", "other", "Other"
	c.shown(c.connect(), turned, blank, nameless, left, unnamed, only, other, one)
}

// THE WAY BACK DOES NOT HANG ON A NAME. When the person's accounts cannot be
// read, the connections are shown and ended all the same, and the node's log
// says what was missing.
func TestConnectionsAreShownWhenTheAccountsCannotBeRead(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection := c.connection(c.person, nil)
	view := c.view(connection)
	view.Account = "a1"
	for name, accounts := range map[string]identity.AccountsFunc{
		"no list is wired": nil,
		"the list fails": func(context.Context, string) ([]identity.AccountChoice, error) {
			return nil, errors.New("sentinel: unreadable")
		},
	} {
		c.node.Accounts = accounts
		c.log.buf.Reset()
		c.shown(c.connect(), view)
		if accounts != nil {
			require.Contains(t, c.log.buf.String(), "sentinel: unreadable", name)
		}
	}
	c.shown(c.end(c.ticket(c.connect()), connection))
}

// unreliable is an engine that fails each statement that names what it is told to.
type unreliable struct {
	identity.EngineExecutor
	statement string
}

func (e *unreliable) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if e.statement != "" && strings.Contains(query, e.statement) {
		return nil, errors.New("the statement failed")
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// A read or a write that fails is the node's failure. It is never an empty list,
// which would tell the person that nobody can act as them.
func TestAFailureShowsNoListAndEndsNothing(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	engine := &unreliable{EngineExecutor: c.node.Store.Engine}
	c.node.Store.Engine = engine
	connection := c.connection(c.person, nil)
	ticket := c.ticket(c.connect())
	for _, tc := range []struct{ step, statement, code string }{
		{"finish", "query userByIdSystem", "lookup_failed"},
		{"finish", "query assistantSessionsForUser", "lookup_failed"},
		{"finish", "mutation createConnectTicket", "persist_failed"},
		{"end", "query connectTicketByHash", "lookup_failed"},
		{"end", "query userByIdSystem", "lookup_failed"},
		{"end", "query authSessionByIdSystem", "lookup_failed"},
		{"end", "mutation revokeAuthSession", "persist_failed"},
	} {
		ask := func() *httptest.ResponseRecorder { return c.end(ticket, connection) }
		if tc.step == "finish" {
			begun := c.begin()
			ask = func() *httptest.ResponseRecorder { return c.touch(begun) }
		}
		engine.statement = tc.statement
		rec := ask()
		engine.statement = ""
		event := c.notShown(rec, http.StatusInternalServerError, tc.code, tc.code)
		require.Equal(t, identity.AuditOutcomeFailure, event.Outcome, "%s: %s", tc.step, tc.statement)
		require.Equal(t, 1, c.tickets(), "%s: %s: a ticket that the page was not given", tc.step, tc.statement)
		c.stands(connection)
	}

	// Ended, and then the list cannot be read. The person is told of a failure,
	// asks again, and gets what they asked for.
	engine.statement = "query assistantSessionsForUser"
	c.notShown(c.end(ticket, connection), http.StatusInternalServerError, "lookup_failed", "lookup_failed")
	engine.statement = ""
	c.shown(c.end(ticket, connection))
	require.Equal(t, "user_action", c.row(connection).RevokedReason)
	require.Equal(t, 1, c.events("assistant_connection_ended"))
}

// The one purpose there is, asked for alone: it is no sign-in, so it names no
// client, and it is there only where the instance accepts an assistant.
func TestATouchIsBegunForConnectionsAlone(t *testing.T) {
	c := newConnecting(t, acme)
	alone := WebAuthnLoginBeginRequest{Purpose: "connections"}
	c.ask = alone
	require.NotEmpty(t, c.begin().ChallengeId)
	events := c.audit.snapshot()
	require.Equal(t, "passkey_login_challenge_issued", events[len(events)-1].Action)
	require.Equal(t, "connections", events[len(events)-1].Detail["purpose"])

	for name, ask := range map[string]WebAuthnLoginBeginRequest{
		"a client":                {Purpose: "connections", ClientId: helperClient.ClientId},
		"a callback":              {Purpose: "connections", RedirectURI: helperClient.RedirectURIs[0]},
		"a client that is nobody": {Purpose: "connections", ClientId: "nobody"},
		"a sign-in for no client": {Purpose: "connections", FirstParty: true},
	} {
		t.Run(name, func(t *testing.T) {
			answered(t, c.post("/auth/webauthn/login/begin", ask), http.StatusBadRequest, codedShape, "ambiguous_ceremony", "")
			events := c.audit.snapshot()
			require.Equal(t, "passkey_login_challenge_denied", events[len(events)-1].Action)
			require.Equal(t, "ambiguous_ceremony", events[len(events)-1].FailureReason)
		})
	}

	c.node.Cfg.AssistantDoorURL = ""
	answered(t, c.post("/auth/webauthn/login/begin", alone), http.StatusBadRequest, codedShape, "unknown_purpose", "")
	require.Equal(t, http.StatusNotFound, c.end("t", "s").Code)
}

func TestShowingConnectionsRecordsTheUseOfThePasskey(t *testing.T) {
	c := newConnecting(t, acme)
	c.ask = WebAuthnLoginBeginRequest{Purpose: "connections"}
	require.Equal(t, http.StatusOK, c.connect().Code)
	require.Len(t, c.rows.stored("recordPasskeyAssertion"), 1)
}

// Ending is held to what the passkey's own requests are held to: TLS, the limit
// on sign-ins from one address, and an instance that has its owner.
func TestEndingIsGuardedAsTheSignInIs(t *testing.T) {
	t.Setenv(envPasskeyLoginPerHour, "3")
	c := newConnecting(t, acme)
	c.page = "http://identity.example.test"
	answered(t, c.end("t", "s"), http.StatusForbidden, codedShape, "insecure_transport", "")
	c.page = instancePage
	c.node.FirstOwner = &FirstOwner{Origin: instanceShell}
	require.Equal(t, http.StatusForbidden, c.end("t", "s").Code, "an instance without its owner")
	c.node.FirstOwner = nil

	malformed := httptest.NewRequest(http.MethodPost, instancePage+"/connections/end", strings.NewReader("{not json"))
	answered(t, c.send(malformed), http.StatusBadRequest, codedShape, "bad_request", "invalid character")
	c.connect()
	limited := c.end("t", "s")
	answered(t, limited, http.StatusTooManyRequests, codedShape, "rate_limited", "")
	require.NotEmpty(t, limited.Header().Get("Retry-After"))
}

// The ticket ends connections, so it is in the answer and nowhere else: no line
// of the log, no event and no row holds it.
func TestAConnectionsTicketIsKeptByThePageAlone(t *testing.T) {
	c := newAtConnections(t)
	if c == nil {
		return
	}
	connection := c.connection(c.person, nil)
	ticket := c.ticket(c.connect())
	c.end(ticket, "s")
	c.end(ticket, connection)
	c.end("made-up-ticket", connection)
	events, err := json.Marshal(c.audit.snapshot())
	require.NoError(t, err)
	var rows string
	require.NoError(t, c.db.NewRaw(`SELECT coalesce(string_agg(payload::text, ' '), '') FROM "MemoryNodes" WHERE payload::text LIKE '%' || ? || '%'`, c.person).
		Scan(context.Background(), &rows))
	require.Contains(t, rows, `"connections"`)
	for _, told := range []string{c.log.buf.String(), string(events), rows} {
		require.NotContains(t, told, ticket)
		require.NotContains(t, told, "made-up-ticket")
	}
}
