package http

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// assistant_token_failure_test.go -- what stands after an exchange that broke
// off, because the node could not go on or because the client hung up: the code,
// the connections that count towards the assistant's limit, and the audit trail.
//
// The limit is one and the person has a connection already, so that the exchange
// has one to end.
//
// A person's own sign-in is held to the same, in the second half of the file: with a
// client's code, on a device and in the browser. No session of theirs is ended to
// make room for it.

// atTheLimit is a person with one connection, which is all that the assistant may
// have, and with the code for another.
func atTheLimit(t *testing.T) (e *exchanging, stands, code string) {
	t.Helper()
	e = newExchanging(t)
	if e == nil {
		return nil, "", ""
	}
	helper := helperClient
	helper.MaxActiveSessions = 1
	e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{helper} })
	e.given(e.exchange(e.code()))
	require.Len(t, e.counted(), 1)
	return e, e.counted()[0], e.code()
}

// counted is every connection that counts towards the limit, as the other node
// counts them.
func (e *exchanging) counted() []string {
	e.t.Helper()
	live, err := e.nodes[1].Store.ListAssistantSessions(asNode(), e.person)
	require.NoError(e.t, err)
	sessions := make([]string, len(live))
	for i, session := range live {
		sessions[i] = memqlengine.BareShortId(session.ID)
	}
	return sessions
}

// trail is the audit trail of the person as it is stored: what happened, to
// which session or code, and which session took its place.
func (e *exchanging) trail() []string {
	e.t.Helper()
	var events []string
	require.NoError(e.t, e.db.NewRaw(`SELECT concat_ws(' ', payload->>'action', payload->>'targetId', 'for ' || (payload->'detail'->>'replacedBy'))
		FROM "MemoryNodes" WHERE concept='v1:identity:auditEvent' AND payload->>'actorUserId'=? ORDER BY "createdAt"`, e.person).
		Scan(context.Background(), &events))
	return events
}

// cannot has every statement of a node fail that names a construct.
func cannot(construct string) func(*Server) {
	return func(node *Server) { node.Store.Engine = failing{node.Store.Engine, construct} }
}

// cannotSign leaves a node without a key, so that it makes no access token.
func cannotSign(t *testing.T) func(*Server) {
	return func(node *Server) {
		keys, err := identity.NewKeyManager(t.TempDir(), "") // which holds no key before it is loaded
		require.NoError(t, err)
		node.Issuer, err = identity.NewJWTIssuer(keys, node.Cfg)
		require.NoError(t, err)
	}
}

// A step of the exchange fails on one node, and the person goes on with the other.
// The connection that stood is there unless it had made room by then, and the
// trail says so. No session is left that counts and that nobody holds.
func TestWhatStandsWhenAnExchangeFails(t *testing.T) {
	for name, tc := range map[string]struct {
		breaks    func(*Server)
		codeWorks bool // the code was not used up
		madeRoom  bool // the connection that stood has ended
	}{
		"no token can be made":              {cannotSign(t), true, false},
		"the code cannot be used up":        {cannot("consumeAuthCode"), true, false},
		"no lock keeps the limit":           {func(node *Server) { node.Store.DirectDB = nil }, false, false},
		"the connections cannot be counted": {cannot("assistantSessionsForUser"), false, false},
		"the oldest cannot be read":         {cannot("authSessionByIdSystem"), false, false},
		"the oldest cannot be ended":        {cannot("revokeAuthSession"), false, false},
		"the session cannot be written":     {cannot("createAssistantAuthSession"), false, true},
	} {
		t.Run(name, func(t *testing.T) {
			e, stands, code := atTheLimit(t)
			if e == nil {
				return
			}
			before := len(e.trail())
			tc.breaks(e.node)
			answered(t, e.exchange(code), http.StatusInternalServerError, jsonErrorShape, "internal_error", "")

			count, trail := []string{stands}, []string{}
			if tc.madeRoom {
				count, trail = []string{}, []string{"assistant_connection_replaced " + stands}
			}
			require.Equal(t, count, e.counted())
			require.Equal(t, trail, e.trail()[before:])

			e = e.at(1)
			if tc.codeWorks {
				e.given(e.exchange(code))
			} else {
				e.noExchange(e.exchange(code), "invalid_grant", "code_replay")
				e.given(e.exchange(e.code()))
			}
			require.Len(t, e.counted(), 1)
			require.NotContains(t, e.counted(), stands)
		})
	}
}

// sending is a request that is ready to go.
type sending func(context.Context) *httptest.ResponseRecorder

// posts makes a request to the token endpoint ready.
func (e *exchanging) posts(form url.Values) sending {
	return func(ctx context.Context) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, instancePage+"/oauth/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return e.send(r)
	}
}

// hangsUp sends a request whose client is gone at a moment: "before" or "after" a
// statement. It returns the answer, which a client that closed no more than its own
// sending side still reads.
func (e *exchanging) hangsUp(send sending, moment string) *httptest.ResponseRecorder {
	e.t.Helper()
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	engine := e.node.Store.Engine
	defer func() { e.node.Store.Engine = engine }()
	statement, after := strings.CutPrefix(moment, "after ")
	if after {
		e.node.Store.Engine = followed{engine, statement, hangUp}
	} else {
		e.node.Store.Engine = &interrupted{engine, strings.TrimPrefix(moment, "before "), hangUp}
	}
	rec := send(ctx)
	require.Error(e.t, ctx.Err(), "the request never came to the moment %s", moment)
	return rec
}

// followed lets something else happen at the first moment after a statement.
type followed struct {
	identity.EngineExecutor
	statement string
	by        func()
}

func (e followed) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(query, e.statement) {
		defer e.by()
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// ONCE THE CODE IS BEING USED UP THE EXCHANGE GOES TO ITS END, whether or not
// anybody still waits for the answer. The session is whole, it has made room, the
// person is told, and each of these is on the trail.
func TestAnExchangeIsFinishedThoughTheClientHangsUp(t *testing.T) {
	for _, moment := range []string{
		"before mutation consumeAuthCode(", "before query assistantSessionsForUser(", "before query authSessionByIdSystem(",
		"before mutation revokeAuthSession(", "before mutation createAssistantAuthSession(", "after mutation createAssistantAuthSession(",
	} {
		t.Run(strings.TrimSuffix(moment, "("), func(t *testing.T) {
			e, stands, code := atTheLimit(t)
			if e == nil {
				return
			}
			mailbox := &sentNotices{}
			e.node.SignInNotifier = mailbox
			trail := len(e.trail())
			e.hangsUp(e.posts(exchangeForm(code)), moment)

			live := e.counted()
			require.Len(t, live, 1)
			require.NotEqual(t, stands, live[0])
			sessions := e.held()
			require.Equal(t, live[0], memqlengine.BareShortId(sessions[len(sessions)-1].ID))
			require.NotEmpty(t, sessions[len(sessions)-1].RefreshTokenHash)
			require.Equal(t, []string{
				"assistant_connection_replaced " + stands + " for " + live[0], "session_created " + live[0], "sign_in_notification_sent " + live[0],
			}, e.trail()[trail:])
			require.Len(t, mailbox.sent, 1)
			require.False(t, mailbox.until.IsZero(), "nothing ends an exchange that nobody waits for")
			require.Less(t, time.Until(mailbox.until), time.Minute)
			e.noExchange(e.exchange(code), "invalid_grant", "code_replay")
		})
	}
}

// Until then the end of the request is the end of it, and the code still works.
func TestAClientThatHangsUpBeforeItsCodeIsUsedKeepsIt(t *testing.T) {
	e, stands, code := atTheLimit(t)
	if e == nil {
		return
	}
	trail := len(e.trail())
	e.hangsUp(e.posts(exchangeForm(code)), "before query userByIdSystem(")
	require.Equal(t, []string{stands}, e.counted())
	require.Empty(t, e.trail()[trail:])
	e.given(e.exchange(code))
}

// Of two requests with one code the later one is a replay. That is on the trail
// also when it did not wait to hear so.
func TestAReplayIsOnTheTrailThoughTheClientHangsUp(t *testing.T) {
	e, _, code := atTheLimit(t)
	if e == nil {
		return
	}
	engine := e.node.Store.Engine
	e.node.Store.Engine = &interrupted{engine, "mutation consumeAuthCode(", func() { e.given(e.at(1).exchange(code)) }}
	e.hangsUp(e.posts(exchangeForm(code)), "before mutation consumeAuthCode(")
	require.Contains(t, e.trail()[len(e.trail())-1], "auth_code_replay ")
	require.Len(t, e.counted(), 1)
}

// asTheBoard is what an ordinary client sends with a code in place of what the
// assistant does.
var asTheBoard = url.Values{"client_id": {boardClient.ClientId}, "redirect_uri": boardClient.RedirectURIs}

// theBoardAllows is how many live sessions a person may have with that client.
// Zero is any number.
func (e *exchanging) theBoardAllows(sessions int) {
	board := boardClient
	board.MaxActiveSessions = sessions
	e.settings(func(cfg *identity.Config) { cfg.RegisteredClients = []identity.RegisteredClient{board} })
}

// A step of a person's own sign-in fails. That leaves no session, so the one that
// the client allows them is still free.
func TestWhatStandsWhenASignInFails(t *testing.T) {
	for name, tc := range map[string]struct {
		breaks    func(*Server)
		codeWorks bool // the code was not used up
	}{
		"the code cannot be used up":     {cannot("consumeAuthCode"), true},
		"no token can be made":           {cannotSign(t), false},
		"no lock keeps the limit":        {func(node *Server) { node.Store.DirectDB = nil }, false},
		"the sessions cannot be counted": {cannot("liveAuthSessionsForClientSystem"), false},
		"the session cannot be written":  {cannot("createAuthSession"), false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			e.theBoardAllows(1)
			code, before := e.signInCode(boardClient), len(e.trail())
			tc.breaks(e.node)
			answered(t, e.exchange(code, asTheBoard), http.StatusInternalServerError, jsonErrorShape, "internal_error", "")
			require.Empty(t, e.held())
			require.Empty(t, e.trail()[before:])

			e = e.at(1)
			if tc.codeWorks {
				e.givenToThePerson(e.exchange(code, asTheBoard))
			} else {
				answered(t, e.exchange(code, asTheBoard), http.StatusBadRequest, jsonErrorShape, "invalid_grant", "")
				e.givenToThePerson(e.signIn())
			}
			require.Len(t, e.held(), 1)
		})
	}
}

// graphOf is the graph as a node's store reads it at the moment.
type graphOf struct{ node *Server }

func (g graphOf) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	return g.node.Store.Engine.Execute(ctx, query)
}

// deviceCode is what a device holds that the person has let in.
func (e *exchanging) deviceCode() string {
	e.t.Helper()
	e.node.DeviceCodes = &devicecode.Store{Engine: graphOf{e.node}}
	code := "device-" + id.NewShortId() + id.NewShortId()
	row, err := devicecode.NewId()
	require.NoError(e.t, err)
	require.NoError(e.t, e.node.DeviceCodes.Create(asNode(), devicecode.CreateInput{
		Id: row, ClientId: boardClient.ClientId, DeviceCodeHash: devicecode.HashDeviceCode(code),
		UserCodeHash: devicecode.HashDeviceCode("user-" + code), ExpiresAt: time.Now().Add(time.Minute),
	}))
	require.NoError(e.t, e.node.DeviceCodes.Approve(auth.ContextWithUserActor(context.Background(), e.person), row))
	return code
}

// touches makes a sign-in ready that the person's passkey answers, on a page of the
// sign-in node.
func (e *exchanging) touches() sending {
	e.t.Helper()
	return e.touchesFor(WebAuthnLoginBeginRequest{ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0],
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"})
}

// touchesFor makes the passkey's answer ready to whatever a page asks it for.
func (e *exchanging) touchesFor(ask WebAuthnLoginBeginRequest) sending {
	e.t.Helper()
	e.ask = ask
	begun := e.begin()
	return func(ctx context.Context) *httptest.ResponseRecorder {
		return e.send(e.touching(begun).WithContext(ctx))
	}
}

// asks makes any other request of a page ready.
func (e *exchanging) asks(path string, body any) sending {
	return func(ctx context.Context) *httptest.ResponseRecorder {
		return e.send(e.request(path, body).WithContext(ctx))
	}
}

// way is a way for a person to sign in.
type way struct {
	ready func(*exchanging) sending
	trail []string // what follows the notice
	once  bool     // what the person signs in with works once
}

var (
	withACode = way{func(e *exchanging) sending {
		form := exchangeForm(e.signInCode(boardClient))
		maps.Copy(form, asTheBoard)
		return e.posts(form)
	}, []string{"session_created"}, true}
	onADevice = way{func(e *exchanging) sending {
		return e.posts(url.Values{"grant_type": {DeviceGrantType}, "device_code": {e.deviceCode()}, "client_id": {boardClient.ClientId}})
	}, []string{"session_created", "device_grant_redeemed"}, true}
	inTheBrowser = way{func(e *exchanging) sending {
		return func(ctx context.Context) *httptest.ResponseRecorder {
			rec, _ := e.startInBrowser(ctx) // what it failed at shows in what is left
			return rec
		}
	}, []string{"sign_in"}, false}
	withAPasskey = way{(*exchanging).touches, []string{"passkey_session_started", "passkey_login_succeeded"}, true}
)

// Before a sign-in uses anything up or writes a session, the end of the request is
// the end of it. So no session is left that nobody holds, and what the person signs
// in with still works.
func TestASignInIsNotBegunOnceTheClientHasHungUp(t *testing.T) {
	for name, tc := range map[string]struct {
		way
		moment string
		trail  []string
		again  int // sessions once the same is sent again
	}{
		"on a device":    {onADevice, "before mutation touchDeviceCodePoll(", []string{}, 1},
		"in the browser": {inTheBrowser, "before query userByIdSystem(", []string{}, 1},
		// The code of the client is there by then, and the passkey was used for it.
		"with a passkey": {withAPasskey, "after mutation createAuthCode(", []string{"passkey_login_succeeded"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			mailbox := &sentNotices{}
			e.node.SignInNotifier = mailbox
			e.theBoardAllows(0)
			send, before := tc.ready(e), len(e.trail())
			e.hangsUp(send, tc.moment)
			require.Empty(t, e.held())
			require.Empty(t, mailbox.sent)
			trail := []string{}
			for _, event := range e.trail()[before:] {
				trail = append(trail, strings.Fields(event)[0])
			}
			require.Equal(t, tc.trail, trail)

			send(context.Background())
			require.Len(t, e.held(), tc.again)
		})
	}
}

// Once it is begun, a person's own sign-in goes to its end as well, whichever way they
// sign in. So a session that is there is on the trail, and the person was told of it.
func TestASignInIsFinishedThoughTheClientHangsUp(t *testing.T) {
	for name, tc := range map[string]struct {
		way
		moment string
		allows int
	}{
		"with a code, before that is used up":               {withACode, "before mutation consumeAuthCode(", 0},
		"with a code, before there is a session":            {withACode, "before mutation createAuthSession(", 0},
		"with a code, once there is a session":              {withACode, "after mutation createAuthSession(", 0},
		"with a code, before the sessions are counted":      {withACode, "before query liveAuthSessionsForClientSystem(", 1},
		"with a code, once there is a session in the limit": {withACode, "after mutation createAuthSession(", 1},
		"on a device, before its code is used up":           {onADevice, "before mutation redeemDeviceCode(", 0},
		"on a device, once there is a session":              {onADevice, "after mutation createAuthSession(", 0},
		"in the browser, before there is a session":         {inTheBrowser, "before mutation createAuthSession(", 0},
		"in the browser, once there is a session":           {inTheBrowser, "after mutation createAuthSession(", 0},
		"with a passkey, before there is a session":         {withAPasskey, "before mutation createAuthSession(", 0},
		"with a passkey, once there is a session":           {withAPasskey, "after mutation createAuthSession(", 0},
		"with a passkey, before its use is recorded":        {withAPasskey, "before mutation recordPasskeyAssertion(", 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			mailbox := &sentNotices{}
			e.node.SignInNotifier = mailbox
			e.theBoardAllows(tc.allows)
			send, before := tc.ready(e), len(e.trail())
			e.hangsUp(send, tc.moment)

			sessions := e.held()
			require.Len(t, sessions, 1)
			require.NotEmpty(t, sessions[0].RefreshTokenHash)
			trail := e.trail()[before:]
			require.Len(t, trail, 1+len(tc.trail), "%q", trail)
			require.Equal(t, "sign_in_notification_sent "+memqlengine.BareShortId(sessions[0].ID), trail[0])
			for i, action := range tc.trail {
				require.Equal(t, action, strings.Fields(trail[1+i])[0])
			}
			require.Len(t, mailbox.sent, 1)
			require.False(t, mailbox.until.IsZero(), "nothing ends a sign-in that nobody waits for")
			require.Less(t, time.Until(mailbox.until), time.Minute)
			if tc.once {
				require.Equal(t, http.StatusBadRequest, send(context.Background()).Code)
				require.Len(t, e.held(), 1)
			}
		})
	}
}

// A passkey counts its uses, and a count that goes back gives a copy of it away. So
// the use of it is recorded, whether or not anybody still waits for the answer, and
// whatever the person touched it for.
func TestTheUseOfAPasskeyIsRecordedThoughTheClientHangsUp(t *testing.T) {
	approves := func(accounts ...identity.AccountChoice) func(*exchanging) sending {
		return func(e *exchanging) sending {
			e.accounts = accounts
			return e.touchesFor(e.ask)
		}
	}
	looksAtConnections := func(e *exchanging) sending { return e.touchesFor(WebAuthnLoginBeginRequest{Purpose: "connections"}) }
	for name, tc := range map[string]struct {
		touches func(*exchanging) sending
		moment  string
	}{
		"for a sign-in, once there is a code":          {(*exchanging).touches, "after mutation createAuthCode("},
		"for a sign-in, once there is a session":       {(*exchanging).touches, "after mutation createAuthSession("},
		"for a sign-in, before its use is recorded":    {(*exchanging).touches, "before mutation recordPasskeyAssertion("},
		"for an approval, once there is a code":        {approves(acme), "after mutation createAssistantAuthCode("},
		"for an approval, before an account is picked": {approves(acme, bolt), "after mutation createConnectTicket("},
		"for the page of connections":                  {looksAtConnections, "after mutation createConnectTicket("},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			e.passkey.signCount = 5
			e.hangsUp(tc.touches(e), tc.moment)
			used, err := (&webauthn.Store{Engine: e.nodes[1].Store.Engine}).LookupByCredentialId(asNode(), e.passkey.credentialIdB64())
			require.NoError(t, err)
			require.EqualValues(t, 5, used.SignCount)
			require.False(t, used.LastUsedAt.IsZero())
		})
	}
}

// What a client is refused at its limit is on the trail also when it did not wait
// to hear so.
func TestARefusalAtTheLimitIsOnTheTrailThoughTheClientHangsUp(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	e.theBoardAllows(1)
	e.givenToThePerson(e.signIn())
	form, trail := exchangeForm(e.signInCode(boardClient)), len(e.trail())
	maps.Copy(form, asTheBoard)
	e.hangsUp(e.posts(form), "before query liveAuthSessionsForClientSystem(")
	require.Equal(t, []string{"session_limit_reached " + e.person}, e.trail()[trail:])
	require.Len(t, e.held(), 1)
}
