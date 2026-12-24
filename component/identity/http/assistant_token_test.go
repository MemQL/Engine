package http

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/refresh"
	"github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// assistant_token_test.go -- an assistant's code becomes a session of the
// assistant's own, and every refresh of it stays one.
//
// The person connects the assistant with their passkey, as in
// assistant_connect_test.go. After that nobody is there but the assistant: it
// posts its code, and later its refresh token, to POST /oauth/token. Two nodes
// share one database, because the database is what says that a code works once
// and that a session has ended.

// Lifetimes that are nobody's default, so that falling back to one shows.
const (
	accessLifetime  = 10 * time.Minute
	refreshLifetime = 36 * time.Hour
)

// exchanging is a person who connects an assistant, and two nodes that give out
// sessions and refresh them.
type exchanging struct {
	*connecting
	nodes []*Server
	db    *bun.DB
}

// newExchanging returns nil when there is no database to run on.
func newExchanging(t *testing.T) *exchanging {
	t.Helper()
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return nil
	}
	c.accounts = []identity.AccountChoice{acme}
	for _, node := range nodes {
		node.Cfg.AccessTokenTTL, node.Cfg.RefreshTokenTTL = accessLifetime, refreshLifetime
		node.Now = c.node.Now
		node.Audit = keptAudit{c.audit, &identity.SlogAuditLogger{
			DB: &identity.EngineAuditSink{Engine: node.Store.Engine}, Activity: &identity.ActivitySink{Engine: node.Store.Engine}}}
		node.Rotator = &refresh.Rotator{Cfg: node.Cfg, Store: node.Store, Issuer: node.Issuer, Audit: node.Audit, Logger: node.Logger,
			Accounts: node.Accounts, Doors: node.Doors}
	}
	c.node = nodes[0]
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE (concept='v1:identity:authSession' AND payload->>'userId'=?)
			OR (concept IN ('v1:identity:authActivity', 'v1:identity:auditEvent') AND payload->>'actorUserId'=?)`, c.person, c.person)
	})
	return &exchanging{connecting: c, nodes: nodes, db: db}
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

// at is the same person's assistant at one of the two nodes.
func (e *exchanging) at(node int) *exchanging {
	there := *e.connecting
	there.node = e.nodes[node]
	return &exchanging{connecting: &there, nodes: e.nodes, db: e.db}
}

// settings changes what every node is configured with.
func (e *exchanging) settings(change func(*identity.Config)) {
	for _, node := range e.nodes {
		change(&node.Cfg)
		change(&node.Rotator.Cfg)
	}
}

// asNode is the context of a node's own reads and writes.
func asNode() context.Context {
	return auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
}

// endsElsewhere ends a session by none of the requests that are under test.
func endsElsewhere(t *testing.T, node *Server, session, reason string) {
	t.Helper()
	_, err := node.Store.RevokeAuthSession(asNode(), session, reason)
	require.NoError(t, err)
}

// code connects the assistant and returns the code its callback gets.
func (e *exchanging) code() string {
	e.t.Helper()
	rec := e.connect()
	require.Equal(e.t, http.StatusOK, rec.Code, rec.Body.String())
	callback, err := url.Parse(decodeLoginFinish(e.t, rec).RedirectTo)
	require.NoError(e.t, err)
	require.NotEmpty(e.t, callback.Query().Get("code"))
	return callback.Query().Get("code")
}

// exchangeForm is what the assistant posts with a code.
func exchangeForm(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {passkeyLoginVerifier},
		"client_id": {helperClient.ClientId}, "redirect_uri": {helperClient.RedirectURIs[0]},
	}
}

// exchange posts a code as the assistant does, except for the fields that a
// test gives.
func (e *exchanging) exchange(code string, except ...url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	form := exchangeForm(code)
	for _, fields := range except {
		maps.Copy(form, fields)
	}
	return postMountedToken(e.t, e.node, form)
}

// renew posts a refresh token the same way.
func (e *exchanging) renew(token string, except ...url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {helperClient.ClientId}}
	for _, fields := range except {
		maps.Copy(form, fields)
	}
	return postMountedToken(e.t, e.node, form)
}

// browse sends what a browser sends to a route of its own.
func (e *exchanging) browse(path string, change func(*http.Request)) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.browses(path, change)(context.Background())
}

// browses makes such a request ready.
func (e *exchanging) browses(path string, change func(*http.Request)) sending {
	return func(ctx context.Context) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, instancePage+path, nil)
		change(r)
		return e.send(r)
	}
}

func cookie(name, value string) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: name, Value: value}) }
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

// signIn is the answer to an ordinary client's code of the same person's.
func (e *exchanging) signIn() *httptest.ResponseRecorder {
	e.t.Helper()
	return e.exchange(e.signInCode(boardClient), url.Values{"client_id": {boardClient.ClientId}, "redirect_uri": boardClient.RedirectURIs})
}

// signInBrowser signs the person in to the pages of the sign-in node, and returns
// the refresh token that their browser keeps.
func (e *exchanging) signInBrowser() string {
	e.t.Helper()
	rec, err := e.startInBrowser(context.Background())
	require.NoError(e.t, err)
	return cookiesOf(rec)[refreshCookieName]
}

// startInBrowser is what every way to sign in to those pages ends with.
func (e *exchanging) startInBrowser(ctx context.Context) (*httptest.ResponseRecorder, error) {
	rec := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(identity.ContextWithSystemActor(ctx), http.MethodPost, instancePage+"/", nil)
	return rec, e.node.startBrowserSession(rec, r, browserSessionSubject{
		UserId: e.person,
		lookup: func(ctx context.Context) (*identity.UserRow, error) {
			return e.node.Store.LookupUserById(ctx, e.person)
		},
	}, "sign_in")
}

// signInCode is a code as every sign-in but a connection writes it: it names no
// account and no resource.
func (e *exchanging) signInCode(client identity.RegisteredClient) string {
	e.t.Helper()
	code := "code-" + id.NewShortId() + id.NewShortId()
	require.NoError(e.t, e.node.Store.CreateAuthCode(asNode(), id.NewShortId(), hashCode(code), client.ClientId, client.RedirectURIs[0], "s1",
		passkeyLoginChallenge, "S256", e.person, "", "", time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)))
	return code
}

// given requires tokens for an assistant: the four fields and no other, in an
// answer that no cache keeps and that leaves no cookie.
func (e *exchanging) given(rec *httptest.ResponseRecorder) tokenResponse {
	e.t.Helper()
	require.Equal(e.t, http.StatusOK, rec.Code, rec.Body.String())
	require.Empty(e.t, rec.Header().Values("Set-Cookie"))
	require.Equal(e.t, "no-store", rec.Header().Get("Cache-Control"))
	var fields map[string]any
	require.NoError(e.t, json.Unmarshal(rec.Body.Bytes(), &fields))
	out := tokenResponse{}
	require.NoError(e.t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotEmpty(e.t, out.AccessToken)
	require.NotEmpty(e.t, out.RefreshToken)
	require.Equal(e.t, map[string]any{
		"access_token": out.AccessToken, "token_type": "Bearer",
		"expires_in": accessLifetime.Seconds(), "refresh_token": out.RefreshToken,
	}, fields)
	return out
}

// givenToThePerson requires the person's own token instead, with their cookie,
// and returns the refresh token.
func (e *exchanging) givenToThePerson(rec *httptest.ResponseRecorder) string {
	e.t.Helper()
	require.Equal(e.t, http.StatusOK, rec.Code, rec.Body.String())
	var out tokenResponse
	require.NoError(e.t, json.Unmarshal(rec.Body.Bytes(), &out))
	claims := e.says(out.AccessToken)
	require.Equal(e.t, []string{"", "", "", ""}, []string{claims.Class, claims.Door, claims.Assistant, claims.Account})
	require.Equal(e.t, out.RefreshToken, cookiesOf(rec)[refreshCookieName])
	return out.RefreshToken
}

// denied requires a refusal of the token endpoint: its shape, no cache, no
// cookie, and one line on the log.
func (e *exchanging) denied(rec *httptest.ResponseRecorder, code string) {
	e.t.Helper()
	loggedOnce(e.t, e.log, answered(e.t, rec, http.StatusBadRequest, jsonErrorShape, code, ""), code)
	require.Equal(e.t, "no-store", rec.Header().Get("Cache-Control"))
	setsNoCookie(e.t, code, rec)
}

// noExchange requires a refused exchange, and the event that names the
// assistant and says why.
func (e *exchanging) noExchange(rec *httptest.ResponseRecorder, code, reason string) identity.AuditEvent {
	e.t.Helper()
	e.denied(rec, code)
	event := e.lastEvent()
	require.Contains(e.t, []string{"auth_code_redemption_blocked", "auth_code_replay"}, event.Action)
	require.Equal(e.t, identity.AuditOutcomeBlocked, event.Outcome)
	require.Equal(e.t, reason, event.FailureReason)
	require.Equal(e.t, helperClient.ClientId, event.Detail["clientId"])
	return event
}

// noRefresh does the same for a refused refresh of the person's one session.
func (e *exchanging) noRefresh(rec *httptest.ResponseRecorder, reason string) {
	e.t.Helper()
	e.denied(rec, "invalid_grant")
	e.refreshBlocked(reason)
}

// noBrowserRefresh does it for the browser's own route, which leaves alone what
// the browser holds.
func (e *exchanging) noBrowserRefresh(rec *httptest.ResponseRecorder, reason string) {
	e.t.Helper()
	answered(e.t, rec, http.StatusUnauthorized, jsonErrorShape, "invalid_grant", "")
	setsNoCookie(e.t, reason, rec)
	e.refreshBlocked(reason)
}

func (e *exchanging) refreshBlocked(reason string) {
	e.t.Helper()
	event, row := e.lastEvent(), e.held()[0]
	require.Equal(e.t, "session_refresh_blocked", event.Action)
	require.Equal(e.t, identity.StreamActivity, event.Stream)
	require.Equal(e.t, identity.AuditOutcomeBlocked, event.Outcome)
	require.Equal(e.t, reason, event.FailureReason)
	require.Equal(e.t, []string{row.ID, row.UserId, row.ClientLabel}, []string{event.TargetId, event.ActorUserId, event.ClientLabel})
}

func (e *exchanging) lastEvent() identity.AuditEvent {
	e.t.Helper()
	events := e.audit.snapshot()
	require.NotEmpty(e.t, events)
	return events[len(events)-1]
}

// events is every event of one action so far.
func (e *exchanging) events(action string) []identity.AuditEvent {
	return slices.DeleteFunc(e.audit.snapshot(), func(ev identity.AuditEvent) bool { return ev.Action != action })
}

// held is every session of the person's, of either kind, ended or not, the first
// one first, as the other node reads them.
func (e *exchanging) held() []*identity.AuthSessionRow {
	e.t.Helper()
	var ids []string
	require.NoError(e.t, e.db.NewRaw(`SELECT id FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND payload->>'userId'=?
		GROUP BY id ORDER BY min("createdAt")`, e.person).Scan(context.Background(), &ids))
	rows := make([]*identity.AuthSessionRow, 0, len(ids))
	for _, session := range ids {
		row, err := e.nodes[1].Store.LookupAuthSessionById(asNode(), session)
		require.NoError(e.t, err)
		require.NotNil(e.t, row)
		rows = append(rows, row)
	}
	return rows
}

// says is what an access token says, by the node's own signing key.
func (e *exchanging) says(token string) *identity.AccessTokenClaims {
	e.t.Helper()
	claims, err := e.node.Issuer.VerifyAccessToken(token, time.Now().UTC())
	require.NoError(e.t, err)
	return claims
}

// changePerson writes the person's row as the administration does.
func (e *exchanging) changePerson(payload string) {
	e.t.Helper()
	_, err := e.nodes[1].Store.Engine.Execute(asNode(), fmt.Sprintf(`mutation updateUser(userId: %s, payload: %s)`, parser.QuoteString(e.person), payload))
	require.NoError(e.t, err)
}

// afterGrace lets the time pass in which the refresh token before the last one
// still works.
func (e *exchanging) afterGrace() {
	e.t.Helper()
	_, err := e.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{previousRotatedAt}', to_jsonb(?::text))
		WHERE concept='v1:identity:authSession' AND payload->>'userId'=?`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano), e.person)
	require.NoError(e.t, err)
}

// interrupted lets something else happen at the last moment before a statement,
// once: after everything that was read for it.
type interrupted struct {
	identity.EngineExecutor
	before string
	by     func()
}

func (e *interrupted) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if by := e.by; by != nil && strings.HasPrefix(query, e.before) {
		e.by = nil
		by()
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// failing is a graph on which every statement that names a construct fails.
type failing struct {
	identity.EngineExecutor
	construct string
}

func (e failing) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(query, " "+e.construct+"(") {
		return nil, errors.New("the statement failed")
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// The session says everything a door goes by: whom the assistant works for, in
// which account, and at which address. Its token says the same.
func TestAnAssistantCodeYieldsAnAssistantSession(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	e.changePerson(`{role: "admin"}`) // and with it the counter that every token of theirs carries
	given := e.given(e.exchange(e.code()))

	sessions := e.held()
	require.Len(t, sessions, 1)
	row, session := sessions[0], memqlengine.BareShortId(sessions[0].ID)
	require.Equal(t, []string{"assistant", helperClient.ClientId, "Helper", "helper", "a1", "https://api.example.test/mcp", e.person, e.person},
		[]string{row.Source, row.ClientId, row.ClientLabel, row.Assistant, row.Account, row.Resource, row.UserId, row.Subject})
	require.Equal(t, []string{hashCode(given.AccessToken), refresh.HashRefreshToken(given.RefreshToken)}, []string{row.TokenHash, row.RefreshTokenHash})
	require.True(t, row.ExpiresAt.Equal(e.clock.Add(refreshLifetime)), "expires at %v", row.ExpiresAt)
	require.NotEmpty(t, row.IdentityId)
	require.False(t, row.FirstAuthAt.IsZero())
	require.False(t, row.LastRefreshedAt.IsZero())
	require.True(t, row.RevokedAt.IsZero())

	person, err := e.node.Store.LookupUserById(asNode(), e.person)
	require.NoError(t, err)
	require.NotZero(t, person.RevocationEpoch)
	claims := e.says(given.AccessToken)
	require.Equal(t, &identity.AccessTokenClaims{
		Class: "assistant", Door: "https://api.example.test/mcp", Assistant: "helper", Account: "a1", AccountName: "Acme",
		Name: "Ana", Role: "admin", Email: person.PrimaryEmail, RevocationEpoch: person.RevocationEpoch, SessionId: session,
		RegisteredClaims: claims.RegisteredClaims,
	}, claims)
	require.Equal(t, e.person, claims.Subject)
	require.Equal(t, accessLifetime, claims.ExpiresAt.Sub(claims.IssuedAt.Time))

	created := e.events("session_created")
	require.Len(t, created, 1)
	require.Equal(t, identity.AuditOutcomeSuccess, created[0].Outcome)
	require.Equal(t, []string{session, e.person, row.IdentityId}, []string{created[0].TargetId, created[0].ActorUserId, created[0].ActorIdentity})
	require.Equal(t, map[string]any{
		"clientId": helperClient.ClientId, "assistant": "helper", "source": "assistant",
		"account": "a1", "resource": "https://api.example.test/mcp", "refreshTokenIssued": true,
	}, created[0].Detail)
}

// The token is for the one address that the person approved. A request may name
// it, and nothing else.
func TestTheTokenRequestMayNameOnlyTheCodesResource(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	code := e.code()
	for name, named := range map[string][]string{
		"another address":              {"https://api.other.test/mcp"},
		"its address, spelled freely":  {instanceDoor + "/"},
		"its address and another":      {instanceDoor, "https://api.other.test/mcp"},
		"its address, named two times": {instanceDoor, instanceDoor},
	} {
		t.Run(name, func(t *testing.T) {
			e.noExchange(e.exchange(code, url.Values{"resource": named}), "invalid_target", "other_resource")
		})
	}
	r := e.request("/oauth/token", map[string]string{
		"grant_type": "authorization_code", "code": code, "code_verifier": passkeyLoginVerifier, "client_id": helperClient.ClientId,
		"redirect_uri": helperClient.RedirectURIs[0], "resource": "https://api.other.test/mcp",
	})
	e.noExchange(e.send(r), "invalid_target", "other_resource")
	require.Empty(t, e.held())

	e.given(e.exchange(code, url.Values{"resource": {instanceDoor}}))
	e.given(e.exchange(e.code(), url.Values{"resource": {""}}))
	require.Len(t, e.held(), 2)
}

func TestAnAssistantCodeNeedsItsVerifierClientAndCallback(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	helper := helperClient
	helper.RedirectURIs = []string{helperClient.RedirectURIs[0], "https://assistant.example/second"}
	e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{boardClient, helper} })
	code := e.code()
	for name, tc := range map[string]struct {
		except url.Values
		reason string
	}{
		"no verifier":      {url.Values{"code_verifier": nil}, "pkce_failed"},
		"another verifier": {url.Values{"code_verifier": {strings.Repeat("v", 43)}}, "pkce_failed"},
		"another client":   {url.Values{"client_id": {boardClient.ClientId}, "redirect_uri": boardClient.RedirectURIs}, "client_mismatch"},
		"another callback": {url.Values{"redirect_uri": helper.RedirectURIs[1:]}, "callback_mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			event := e.noExchange(e.exchange(code, tc.except), "invalid_grant", tc.reason)
			require.Equal(t, "helper", event.Detail["assistant"])
			require.Equal(t, e.person, event.ActorUserId)
			require.Empty(t, e.held())
		})
	}
	e.given(e.exchange(code))
}

// The other way round: an assistant that got hold of a code of another client.
func TestAnAssistantGetsNothingForAnotherClientsCode(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	e.denied(e.exchange(e.signInCode(boardClient)), "invalid_grant")
	require.Empty(t, e.held())
	event := e.lastEvent()
	require.Equal(t, "client_mismatch", event.FailureReason)
	require.Equal(t, map[string]any{"clientId": boardClient.ClientId, "assistant": "", "presentedBy": helperClient.ClientId}, event.Detail)
}

// What the assistant asks with has to be known here at all. The answers are the
// ones every client gets, and the trail names the assistant.
func TestAnUnknownCodeOrCallbackOfAnAssistantIsOnTheTrail(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	event := e.noExchange(e.exchange("made-up"), "invalid_grant", "code_not_found")
	require.Equal(t, "helper", event.Detail["assistant"])
	event = e.noExchange(e.exchange(e.code(), url.Values{"redirect_uri": {"https://assistant.example/else"}}), "invalid_client", "callback_not_listed")
	require.Equal(t, "helper", event.Detail["assistant"])

	approved, moved := e.code(), helperClient
	moved.RedirectURIs = []string{"https://assistant.example/moved"}
	e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{moved} })
	e.noExchange(e.exchange(approved), "invalid_client", "callback_not_listed")
	require.Empty(t, e.held())
}

func TestAnAssistantCodeWorksOnce(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	code := e.code()
	e.given(e.exchange(code))
	event := e.noExchange(e.at(1).exchange(code), "invalid_grant", "code_replay")
	require.Equal(t, "auth_code_replay", event.Action)
	require.Len(t, e.held(), 1)

	raced, engine := e.code(), e.node.Store.Engine
	e.node.Store.Engine = &interrupted{engine, "mutation consumeAuthCode(", func() { e.given(e.at(1).exchange(raced)) }}
	event = e.noExchange(e.exchange(raced), "invalid_grant", "code_replay")
	require.Equal(t, "auth_code_replay", event.Action)
	e.node.Store.Engine = engine
	require.Len(t, e.held(), 2)

	late := e.code()
	e.clock = e.clock.Add(time.Minute)
	e.noExchange(e.exchange(late), "invalid_grant", "code_expired")
	require.Len(t, e.held(), 2)
}

// One code in many hands at the same moment is one session, however the requests
// are spread. That holds for a person's sign-in as well.
func TestACodeExchangedAtOnceMakesOneSession(t *testing.T) {
	const racers = 8
	for name, tc := range map[string]struct {
		code   func(*exchanging) string
		except url.Values
	}{
		"an assistant's": {(*exchanging).code, nil},
		"a sign-in's": {func(e *exchanging) string { return e.signInCode(boardClient) },
			url.Values{"client_id": {boardClient.ClientId}, "redirect_uri": boardClient.RedirectURIs}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			code := tc.code(e)
			answers := make([]*httptest.ResponseRecorder, racers)
			atTheSameMoment(racers, func(i int) { answers[i] = e.at(i%2).exchange(code, tc.except) })

			won := 0
			for _, rec := range answers {
				if rec.Code == http.StatusOK {
					won++
					continue
				}
				answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_grant", "")
			}
			require.Equal(t, 1, won)
			require.Len(t, e.held(), 1)
			require.Len(t, e.events("auth_code_replay"), racers-1)
		})
	}
}

// atTheSameMoment runs fn n times, all released together, and returns when every
// run has.
func atTheSameMoment(n int, fn func(i int)) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			fn(i)
		})
	}
	close(start)
	wg.Wait()
}

// Only the approval writes a code with an account and a resource. One without
// them, or with half, says that nobody approved a connection, and it does not
// fall back to a sign-in: not in the hands of another client either, and not when
// the settings have stopped calling its client an assistant.
func TestACodeMadeAnotherWayIsNoConnection(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	made := e.signInCode(helperClient)
	e.noExchange(e.exchange(made, url.Values{"client_id": {boardClient.ClientId}, "redirect_uri": boardClient.RedirectURIs}), "invalid_grant", "client_mismatch")
	e.noExchange(e.exchange(made), "invalid_grant", "no_approval")

	ordinary := helperClient
	ordinary.Assistant = ""
	for _, field := range []string{"account", "resource"} {
		code := e.code()
		_, err := e.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || jsonb_build_object(?::text, '')
			WHERE concept='v1:identity:authCode' AND payload->>'codeHash'=?`, field, hashCode(code))
		require.NoError(t, err)
		e.noExchange(e.exchange(code), "invalid_grant", "no_approval")
		e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{ordinary} })
		e.noExchange(e.exchange(code), "invalid_grant", "invalid_client")
		e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{helperClient} })
	}
	require.Empty(t, e.held())
}

// The mint of the person's own sessions makes nothing for an assistant, whatever
// asks it to.
func TestThePersonsMintMakesNothingForAnAssistant(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(identity.ContextWithSystemActor(context.Background()), http.MethodPost, instancePage+"/oauth/token", nil)
	out, err := e.node.issueSessionForUser(rec, r, sessionMintInput{UserId: e.person, ClientId: helperClient.ClientId, Source: "device_code"})
	require.ErrorContains(t, err, "assistant")
	require.Empty(t, out)
	setsNoCookie(t, "the person's mint", rec)
	require.Empty(t, e.held())
}

// Everything the person approved is asked again when the code comes: up to a
// minute lies between, and another node may answer.
func TestACodeIsRefusedWhenItsApprovalHoldsNoMore(t *testing.T) {
	ordinary := helperClient
	ordinary.Assistant = ""
	for name, tc := range map[string]struct {
		resource string // the door the person approved; the instance's own when empty
		change   func(*exchanging)
		reason   string
	}{
		"the client is no assistant any more": {"", func(e *exchanging) {
			e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{ordinary} })
		}, "invalid_client"},
		"the instance has another door": {"", func(e *exchanging) {
			e.settings(func(cfg *identity.Config) { cfg.AssistantDoorURL = "https://api.elsewhere.example.test/mcp" })
		}, "invalid_target"},
		"the instance has no door": {"", func(e *exchanging) {
			e.settings(func(cfg *identity.Config) { cfg.AssistantDoorURL = "" })
		}, "invalid_target"},
		"the person left the account":           {"", func(e *exchanging) { e.accounts = []identity.AccountChoice{bolt} }, "not_in_account"},
		"the person is in no account":           {"", func(e *exchanging) { e.accounts = nil }, "no_account"},
		"the person is not active":              {"", func(e *exchanging) { e.changePerson(`{active: false}`) }, "person_inactive"},
		"the person left the front door's":      {accountDoor, func(e *exchanging) { e.accounts = []identity.AccountChoice{acme} }, "not_in_account"},
		"the front door is another account's":   {accountDoor, func(e *exchanging) { e.frontDoorOf("a1") }, "invalid_target"},
		"the front door is not live any longer": {accountDoor, func(e *exchanging) { e.frontDoorOf("") }, "invalid_target"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			if tc.resource != "" {
				e.throughTheFrontDoor()
			}
			code := e.code()
			tc.change(e)
			e.noExchange(e.exchange(code), "invalid_grant", tc.reason)
			require.Empty(t, e.held())
		})
	}
}

// throughTheFrontDoor has the person connect through the front door of one of
// their two accounts.
func (e *exchanging) throughTheFrontDoor() {
	e.accounts = []identity.AccountChoice{acme, bolt}
	e.ask.Resource = accountDoor
	e.standAt(accountPage, "memql.acme.test")
}

// frontDoorOf makes the live front door another account's, or nobody's.
func (e *exchanging) frontDoorOf(account string) {
	for _, node := range e.nodes {
		node.Doors = identity.NewDoorResolver(movedFrontDoor(account))
		node.Rotator.Doors = node.Doors
	}
}

type movedFrontDoor string

func (account movedFrontDoor) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if account == "" {
		return memqlengine.NewResultWithOutput([]any{}), nil
	}
	return memqlengine.NewResultWithOutput([]any{
		map[string]any{"reservedName": "memql.acme.test", "status": "live", "accountId": "v1:accounts:account:" + string(account)},
	}), nil
}

// A connection made through an account's front door is in that account, and its
// tokens are for that address.
func TestACodeOfAFrontDoorIsForItsAccount(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	e.throughTheFrontDoor()
	first := e.given(e.exchange(e.code()))
	for _, token := range []string{first.AccessToken, e.given(e.renew(first.RefreshToken)).AccessToken} {
		claims := e.says(token)
		require.Equal(t, []string{accountDoor, "a2", "Bolt"}, []string{claims.Door, claims.Account, claims.AccountName})
	}
}

// A node that cannot read or write says so with a 500. An assistant that read
// invalid_grant would throw its connection away. What had not been used up by
// then works afterwards.
func TestAFailureOfTheNodeRefusesNoAssistant(t *testing.T) {
	broken := func(e *exchanging, construct string, do func() *httptest.ResponseRecorder) {
		engine, accounts, doors := e.node.Store.Engine, e.node.Accounts, e.node.Doors
		defer func() {
			e.node.Store.Engine = engine
			e.node.Doors, e.node.Rotator.Doors = doors, doors
			e.node.Accounts, e.node.Rotator.Accounts = accounts, accounts
		}()
		switch construct {
		case "accounts":
			unreadable := func(context.Context, string) ([]identity.AccountChoice, error) {
				return nil, errors.New("the statement failed")
			}
			e.node.Accounts, e.node.Rotator.Accounts = unreadable, unreadable
		case "accountFrontDoorsOpen":
			// On a node that has just started, so that it has no older list.
			unreadable := identity.NewDoorResolver(failing{nil, construct})
			e.node.Doors, e.node.Rotator.Doors = unreadable, unreadable
		default:
			e.node.Store.Engine = failing{engine, construct}
		}
		rec := do()
		line := loggedOnce(e.t, e.log, answered(e.t, rec, http.StatusInternalServerError, jsonErrorShape, "internal_error", "the statement failed"), "the statement failed")
		require.Equal(e.t, "ERROR", line["level"], construct)
		require.Equal(e.t, "no-store", rec.Header().Get("Cache-Control"), construct)
		setsNoCookie(e.t, construct, rec)
	}

	t.Run("the exchange", func(t *testing.T) {
		e := newExchanging(t)
		if e == nil {
			return
		}
		code := e.code()
		for _, construct := range []string{"authCodeByCodeHash", "userByIdSystem", "accounts", "consumeAuthCode"} {
			broken(e, construct, func() *httptest.ResponseRecorder { return e.exchange(code) })
		}
		require.Empty(t, e.held())
		e.given(e.exchange(code))
		for _, construct := range []string{"assistantSessionsForUser", "createAssistantAuthSession"} {
			code := e.code()
			broken(e, construct, func() *httptest.ResponseRecorder { return e.exchange(code) })
		}
	})
	t.Run("through a front door", func(t *testing.T) {
		e := newExchanging(t)
		if e == nil {
			return
		}
		e.throughTheFrontDoor()
		code := e.code()
		broken(e, "accountFrontDoorsOpen", func() *httptest.ResponseRecorder { return e.exchange(code) })
		require.Empty(t, e.held())
		token := e.given(e.exchange(code)).RefreshToken
		before := e.held()
		broken(e, "accountFrontDoorsOpen", func() *httptest.ResponseRecorder { return e.renew(token) })
		require.Equal(t, before, e.held())
		e.given(e.renew(token))
	})
	t.Run("the refresh", func(t *testing.T) {
		e := newExchanging(t)
		if e == nil {
			return
		}
		token := e.given(e.exchange(e.code())).RefreshToken
		before := e.held()
		for _, construct := range []string{"authSessionByRefreshTokenHash", "userByIdSystem", "accounts", "rotateAuthSession"} {
			broken(e, construct, func() *httptest.ResponseRecorder { return e.renew(token) })
		}
		require.Equal(t, before, e.held())
		e.given(e.renew(token))
	})
}

// A session may be ended before its tokens have left the node. The exchange has
// nothing more to write by then, so it stays ended, and its tokens get nothing.
func TestAConnectionEndedWhileItIsMadeGivesNothing(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	e.node.SignInNotifier = &sentNotices{meanwhile: func() {
		endsElsewhere(t, e.nodes[1], e.held()[0].ID, "all_sessions")
	}}
	given := e.given(e.exchange(e.code()))
	e.noRefresh(e.renew(given.RefreshToken), "session_revoked")
	require.Len(t, e.held(), 1)
	require.Equal(t, "all_sessions", e.held()[0].RevokedReason)
}

// The refresh token gets the assistant the same again and never more: a new
// token of its own kind, for the same person, account, address and session.
func TestRefreshKeepsTheKind(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	first := e.given(e.exchange(e.code()))
	made, before := e.held()[0], e.says(first.AccessToken)
	last := first
	for turn := range 3 {
		next := e.given(e.at(turn % 2).renew(last.RefreshToken))
		require.NotEqual(t, last.RefreshToken, next.RefreshToken)
		require.NotEqual(t, last.AccessToken, next.AccessToken)
		claims := e.says(next.AccessToken)
		require.Equal(t, accessLifetime, claims.ExpiresAt.Sub(claims.IssuedAt.Time))
		require.Equal(t, before.Subject, claims.Subject)
		claims.RegisteredClaims = before.RegisteredClaims
		require.Equal(t, before, claims)
		last = next
	}

	sessions := e.held()
	require.Len(t, sessions, 1)
	now := sessions[0]
	require.Equal(t, []string{"assistant", made.ID, made.ClientId, made.ClientLabel, made.Assistant, made.Account, made.Resource},
		[]string{now.Source, now.ID, now.ClientId, now.ClientLabel, now.Assistant, now.Account, now.Resource})
	require.True(t, now.FirstAuthAt.Equal(made.FirstAuthAt))
	require.True(t, now.LastRefreshedAt.After(made.LastRefreshedAt), "a refresh is a use of the connection")
	require.Equal(t, refresh.HashRefreshToken(last.RefreshToken), now.RefreshTokenHash)
	require.Len(t, e.events("session_refreshed"), 3)
}

// The token's name and role are the person's row at that moment, as in a token
// of the person's own.
func TestARefreshReadsThePersonAgain(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	first := e.given(e.exchange(e.code()))
	e.changePerson(`{role: "admin", displayName: "Ana Maria"}`)
	e.accounts = []identity.AccountChoice{bolt, {ID: "a1", Name: "Acme Works"}}
	second := e.given(e.renew(first.RefreshToken))
	claims := e.says(second.AccessToken)
	require.Equal(t, []string{"admin", "Ana Maria", "a1", "Acme Works"}, []string{claims.Role, claims.Name, claims.Account, claims.AccountName})
	require.Greater(t, claims.RevocationEpoch, e.says(first.AccessToken).RevocationEpoch)

	before := e.held()
	e.changePerson(`{active: false}`)
	e.noRefresh(e.renew(second.RefreshToken), "person_inactive")
	require.Equal(t, before, e.held())
}

func TestRefreshNeedsTheSameClient(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	token := e.given(e.exchange(e.code())).RefreshToken
	before := e.held()
	e.noRefresh(e.renew(token, url.Values{"client_id": {boardClient.ClientId}}), "client_mismatch")
	require.Equal(t, before, e.held())
	e.given(e.renew(token))
}

// A request that does not name its client is not complete, for a refresh as for an
// exchange. A client may send one to find out how this server wants its id: in a
// header first, which is not read here, and in the body once that was refused. It
// says nothing about the connection. So the person does not read of it, the session
// stays as it was, and what the client holds still works.
func TestARequestThatNamesNoClientIsNotComplete(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	token := e.given(e.exchange(e.code())).RefreshToken
	code := e.code()
	exchange := exchangeForm(code)
	exchange.Del("client_id")
	before, recorded := e.held(), e.audit.snapshot()
	for name, form := range map[string]url.Values{
		"an exchange": exchange,
		"a refresh":   {"grant_type": {"refresh_token"}, "refresh_token": {token}},
	} {
		for place, add := range map[string]func(*http.Request){
			"nowhere":     func(*http.Request) {},
			"in a header": func(r *http.Request) { r.SetBasicAuth(url.QueryEscape(helperClient.ClientId), "") },
		} {
			for node := range e.nodes {
				t.Run(fmt.Sprintf("%s, the client %s, node %d", name, place, node), func(t *testing.T) {
					r := httptest.NewRequest(http.MethodPost, instancePage+"/oauth/token", strings.NewReader(form.Encode()))
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					add(r)
					rec := e.at(node).send(r)
					e.denied(rec, "invalid_request")
					line := loggedOnce(t, e.log, answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_request", ""), "client_id")
					require.Contains(t, line["message"], "required")
				})
			}
		}
	}
	require.Equal(t, before, e.held())
	require.Equal(t, recorded, e.audit.snapshot(), "one of the two logs has an entry")
	e.given(e.at(1).renew(token))
	e.given(e.exchange(code))
}

// The browser's route gives a page the person's own token. It has none for an
// assistant, however the refresh token gets there, and it leaves alone what the
// browser holds.
func TestTheBrowsersRefreshRefusesAnAssistantsToken(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	first := e.given(e.exchange(e.code())).RefreshToken
	token := e.given(e.renew(first)).RefreshToken
	before := e.held()
	for _, presented := range []string{token, first} { // the second is in its grace window
		e.noBrowserRefresh(e.browse("/auth/refresh", cookie(refreshCookieName, presented)), "not_a_browser_session")
		e.noBrowserRefresh(e.browse("/auth/refresh", bearer(presented)), "not_a_browser_session")
	}
	require.Empty(t, e.events("grace_window_accept"), "the trail says that a refused token was accepted")
	require.Equal(t, before, e.held())
	e.given(e.renew(token))

	// Nor does an ended connection concern the browser.
	endsElsewhere(t, e.node, before[0].ID, "user_action")
	rec := e.browse("/auth/refresh", cookie(refreshCookieName, token))
	answered(t, rec, http.StatusUnauthorized, jsonErrorShape, "invalid_grant", "")
	setsNoCookie(t, "of an ended connection", rec)
}

// A refresh token that was replaced works a little longer, for an answer that
// got lost. After that whoever presents it has a copy, and the connection ends.
//
// Whoever has a copy may name any client, or none.
func TestAReplayedRefreshTokenEndsTheConnection(t *testing.T) {
	for name, client := range map[string][]string{
		"for the assistant": {helperClient.ClientId}, "for another client": {boardClient.ClientId}, "for no client": nil,
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			first := e.given(e.exchange(e.code()))
			e.given(e.renew(first.RefreshToken))
			second := e.given(e.renew(first.RefreshToken))
			require.Equal(t, "assistant", e.says(second.AccessToken).Class)

			third := e.given(e.renew(second.RefreshToken))
			e.afterGrace()
			e.denied(e.renew(second.RefreshToken, url.Values{"client_id": client}), "invalid_grant")
			row := e.held()[0]
			require.False(t, row.RevokedAt.IsZero())
			require.Equal(t, "reuse_detected", row.RevokedReason)
			require.Len(t, e.events("refresh_token_reuse_detected"), 1)
			e.noRefresh(e.renew(third.RefreshToken), "session_revoked")
		})
	}
}

func TestRefreshRefusedOnceThePersonLeftTheAccount(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	token := e.given(e.exchange(e.code())).RefreshToken
	before := e.held()
	for _, accounts := range [][]identity.AccountChoice{{bolt}, nil} {
		e.accounts = accounts
		e.noRefresh(e.renew(token), "left_account")
	}
	require.Equal(t, before, e.held())
	e.accounts = []identity.AccountChoice{bolt, acme}
	e.given(e.renew(token))
}

// The settings are what makes a client an assistant. Taking that away ends what
// its connections can get.
func TestRefreshRefusedOnceTheClientIsNoAssistant(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	token := e.given(e.exchange(e.code())).RefreshToken
	before := e.held()
	ordinary := helperClient
	ordinary.Assistant = ""
	e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{ordinary} })
	e.noRefresh(e.renew(token), "not_an_assistant")
	require.Equal(t, before, e.held())
}

// An address belongs to a company, and whoever has it later would be sent this
// person's tokens. So a refresh asks for the door as the exchange does, and says
// no in the same words. The session is not ended by that.
func TestRefreshRefusedOnceTheDoorIsGone(t *testing.T) {
	for name, tc := range map[string]struct {
		frontDoor bool // the person connected through it, and not through the instance's own
		change    func(*exchanging)
	}{
		"the instance has another door": {false, func(e *exchanging) {
			e.settings(func(cfg *identity.Config) { cfg.AssistantDoorURL = "https://api.elsewhere.example.test/mcp" })
		}},
		"the instance has no door": {false, func(e *exchanging) {
			e.settings(func(cfg *identity.Config) { cfg.AssistantDoorURL = "" })
		}},
		"the front door is another account's":   {true, func(e *exchanging) { e.frontDoorOf("a1") }},
		"the front door is not live any longer": {true, func(e *exchanging) { e.frontDoorOf("") }},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			if tc.frontDoor {
				e.throughTheFrontDoor()
			}
			token := e.given(e.exchange(e.code())).RefreshToken
			before := e.held()
			tc.change(e)
			e.noRefresh(e.renew(token), "invalid_target")
			require.Equal(t, before, e.held())
		})
	}
}

// A person's own session refreshes as it did, on both routes, with the person's
// token and cookie. What is new: a client that says who it is has to be the one
// that the session was given to.
func TestAPersonsRefreshIsUnchanged(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	calendar := identity.RegisteredClient{ClientId: "calendar", RedirectURIs: []string{"https://calendar.example.test/callback"}}
	e.settings(func(cfg *identity.Config) {
		cfg.RegisteredClients = append([]identity.RegisteredClient{calendar}, cfg.RegisteredClients...)
	})

	token := e.signInBrowser()
	token = e.givenToThePerson(e.browse("/auth/refresh", cookie(refreshCookieName, token)))
	token = e.givenToThePerson(e.renew(token, url.Values{"client_id": nil}))
	e.givenToThePerson(e.renew(token, url.Values{"client_id": {boardClient.ClientId}})) // the session names no client

	token = e.givenToThePerson(e.signIn())
	token = e.givenToThePerson(e.renew(token, url.Values{"client_id": {boardClient.ClientId}}))
	token = e.givenToThePerson(e.renew(token, url.Values{"client_id": nil}))
	token = e.givenToThePerson(e.browse("/auth/refresh", cookie(refreshCookieName, token)))
	e.denied(e.renew(token, url.Values{"client_id": {calendar.ClientId}}), "invalid_grant")
	require.Equal(t, "client_mismatch", e.lastEvent().FailureReason)
	e.givenToThePerson(e.renew(token, url.Values{"client_id": {boardClient.ClientId}}))
}

// From the moment the settings call a client an assistant, no session of the
// person's own is refreshed for it: not one that it got before, as an ordinary
// client, and not one that it got hold of. No session is ended by that.
func TestAnAssistantRefreshesNoSessionOfThePersonsOwn(t *testing.T) {
	const reason = "persons_own_session"
	ordinary := helperClient
	ordinary.Assistant = ""
	knownAs := func(e *exchanging, helper identity.RegisteredClient) {
		e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{boardClient, helper} })
	}

	t.Run("one that it got as an ordinary client", func(t *testing.T) {
		e := newExchanging(t)
		if e == nil {
			return
		}
		knownAs(e, ordinary)
		token := e.givenToThePerson(e.exchange(e.signInCode(ordinary)))
		before := e.held()

		knownAs(e, helperClient)
		e.noRefresh(e.renew(token), reason)
		e.noRefresh(e.renew(token, url.Values{"client_id": nil}), reason)
		e.noBrowserRefresh(e.browse("/auth/refresh", cookie(refreshCookieName, token)), reason)
		e.noBrowserRefresh(e.browse("/auth/refresh", bearer(token)), reason)
		e.noBrowserRefresh(e.post("/auth/refresh", map[string]string{"refresh_token": token, "client_id": helperClient.ClientId}), reason)
		require.Equal(t, before, e.held())

		knownAs(e, ordinary)
		token = e.givenToThePerson(e.renew(token))
		e.givenToThePerson(e.browse("/auth/refresh", cookie(refreshCookieName, token)))
	})
	for name, signIn := range map[string]func(*exchanging) string{
		"one that a browser has": (*exchanging).signInBrowser,
		"one of another client":  func(e *exchanging) string { return e.givenToThePerson(e.signIn()) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			token := signIn(e)
			before := e.held()
			e.noRefresh(e.renew(token), reason)
			require.Equal(t, before, e.held())
			e.givenToThePerson(e.browse("/auth/refresh", cookie(refreshCookieName, token)))
		})
	}
}

// A person keeps five connections of one assistant, or as many as its settings
// say. The next one ends the oldest, and the trail says so.
func TestTheSixthConnectionIsAudited(t *testing.T) {
	for name, tc := range map[string]struct{ settings, kept int }{
		"without a limit of its own": {0, 5},
		"with a limit of its own":    {2, 2},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			helper := helperClient
			helper.MaxActiveSessions = tc.settings
			e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{helper} })
			for range tc.kept {
				e.given(e.exchange(e.code()))
			}
			require.Empty(t, e.events("assistant_connection_replaced"))
			e.given(e.exchange(e.code()))

			sessions := e.held()
			require.Len(t, sessions, tc.kept+1)
			require.Equal(t, "replaced", sessions[0].RevokedReason)
			for _, session := range sessions[1:] {
				require.True(t, session.RevokedAt.IsZero())
			}
			replaced := e.events("assistant_connection_replaced")
			require.Len(t, replaced, 1)
			require.Equal(t, identity.AuditOutcomeSuccess, replaced[0].Outcome)
			require.Equal(t, []string{"session", memqlengine.BareShortId(sessions[0].ID), e.person},
				[]string{replaced[0].TargetType, replaced[0].TargetId, replaced[0].ActorUserId})
			require.Equal(t, map[string]any{
				"clientId": helperClient.ClientId, "assistant": "helper", "replacedBy": memqlengine.BareShortId(sessions[tc.kept].ID),
			}, replaced[0].Detail)
		})
	}
}

// A connection that was ended to make room is on the trail also when the new one
// then could not be written.
func TestAConnectionEndedForNothingIsAudited(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	helper := helperClient
	helper.MaxActiveSessions = 1
	e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{helper} })
	e.given(e.exchange(e.code()))
	code := e.code()
	e.node.Store.Engine = failing{e.node.Store.Engine, "createAssistantAuthSession"}
	answered(t, e.exchange(code), http.StatusInternalServerError, jsonErrorShape, "internal_error", "")

	sessions := e.held()
	require.Len(t, sessions, 1)
	require.Equal(t, "replaced", sessions[0].RevokedReason)
	replaced := e.events("assistant_connection_replaced")
	require.Len(t, replaced, 1)
	require.Equal(t, memqlengine.BareShortId(sessions[0].ID), replaced[0].TargetId)
	require.Equal(t, map[string]any{"clientId": helperClient.ClientId, "assistant": "helper"}, replaced[0].Detail)
}

// A sign-out ends what the person is signed in with, and a connection is not that. So
// one of its tokens gets the answer that anybody gets, wherever it is put. The
// connection goes on, and no event says that the person ended it.
func TestASignOutLeavesAConnectionAlone(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	e.givenToThePerson(e.signIn())
	first := e.given(e.exchange(e.code()))
	given := e.given(e.renew(first.RefreshToken))
	before, events := e.held(), e.audit.snapshot()
	require.Len(t, before, 2)

	anybody := e.browse("/auth/logout", func(*http.Request) {})
	require.Equal(t, http.StatusNoContent, anybody.Code)
	requireLogoutCookies(t, anybody)
	inTheBody := func(r *http.Request) {
		body := `{"refresh_token":"` + given.RefreshToken + `"}`
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	}
	for name, carry := range map[string]func(*http.Request){
		"its refresh token, as the browser's":           cookie(refreshCookieName, given.RefreshToken),
		"its refresh token, in the header":              bearer(given.RefreshToken),
		"its refresh token, in the body":                inTheBody,
		"the refresh token before that":                 cookie(refreshCookieName, first.RefreshToken),
		"its first access token, as the browser's":      cookie(adminCookieName, first.AccessToken),
		"the access token it has now, as the browser's": cookie(adminCookieName, given.AccessToken),
	} {
		rec := e.browse("/auth/logout", carry)
		require.Equal(t, anybody.Code, rec.Code, "%s: %s", name, rec.Body)
		require.Equal(t, anybody.Header(), rec.Header(), name)
		require.Empty(t, rec.Body.String(), name)
		require.Equal(t, before, e.held(), name)
		require.Equal(t, events, e.audit.snapshot(), name)
	}

	// What the person is signed in with ends all the same, though such a token comes
	// along in the other cookie.
	for _, assistants := range []struct{ cookie, token string }{{refreshCookieName, given.RefreshToken}, {adminCookieName, first.AccessToken}} {
		page, err := e.startInBrowser(context.Background())
		require.NoError(t, err)
		rec := e.browse("/auth/logout", func(r *http.Request) {
			for name, value := range cookiesOf(page) {
				if name == assistants.cookie {
					value = assistants.token
				}
				cookie(name, value)(r)
			}
		})
		require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
		sessions := e.held()
		browsers := sessions[len(sessions)-1]
		require.Equal(t, "user_action", browsers.RevokedReason, "with an assistant's token in %s", assistants.cookie)
		require.Equal(t, browsers.ID, e.lastEvent().TargetId)
		require.Equal(t, before, sessions[:2])
	}
	require.Len(t, e.events("session_revoked"), 2)
	e.given(e.renew(given.RefreshToken))
}

// sentNotices is a mailbox for the notice that a session was made. As a real one
// it takes none once its time is over, and it says when that would have been.
type sentNotices struct {
	sent      []identity.SignInNotice
	until     time.Time
	meanwhile func() // what else happens while the notice is sent
}

func (n *sentNotices) SendNewSignIn(ctx context.Context, notice identity.SignInNotice) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if n.meanwhile != nil {
		n.meanwhile()
	}
	n.sent = append(n.sent, notice)
	n.until, _ = ctx.Deadline()
	return nil
}

// The person is told that a session was made, as after any sign-in, and the
// notice names the assistant. A refresh tells them nothing.
func TestThePersonIsToldOfANewConnection(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	mailbox := &sentNotices{}
	e.node.SignInNotifier = mailbox
	e.given(e.renew(e.given(e.exchange(e.code())).RefreshToken))

	require.Len(t, mailbox.sent, 1)
	notice := mailbox.sent[0]
	require.Equal(t, []string{"assistant", "Helper", e.person, memqlengine.BareShortId(e.held()[0].ID)},
		[]string{notice.Source, notice.ClientLabel, notice.UserId, notice.SessionId})
	require.NotEmpty(t, notice.Email)
	require.Len(t, e.events("sign_in_notification_sent"), 1)
}

// No code, verifier or token is on the log or in an event, whatever became of
// it.
func TestNothingAnAssistantHoldsIsLogged(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	code := e.code()
	e.denied(e.exchange(code, url.Values{"code_verifier": {"another-verifier"}}), "invalid_grant")
	e.denied(e.exchange(code, url.Values{"resource": {"https://api.other.test/mcp"}}), "invalid_target")
	first := e.given(e.exchange(code))
	e.denied(e.exchange(code), "invalid_grant")
	second := e.given(e.renew(first.RefreshToken))
	e.denied(e.renew(second.RefreshToken, url.Values{"client_id": {boardClient.ClientId}}), "invalid_grant")
	e.denied(e.renew(second.RefreshToken, url.Values{"client_id": nil}), "invalid_request")
	e.browse("/auth/refresh", cookie(refreshCookieName, second.RefreshToken))
	e.browse("/auth/logout", cookie(adminCookieName, first.AccessToken))
	endsElsewhere(t, e.node, e.held()[0].ID, "user_action")
	e.denied(e.renew(second.RefreshToken), "invalid_grant")

	events, err := json.Marshal(e.audit.snapshot())
	require.NoError(t, err)
	written := e.log.buf.String() + string(events)
	for _, secret := range []string{
		code, passkeyLoginVerifier, "another-verifier",
		first.AccessToken, first.RefreshToken, second.AccessToken, second.RefreshToken,
	} {
		require.NotContains(t, written, secret)
	}
}
