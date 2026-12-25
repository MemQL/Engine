package http

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// master_key_test.go -- an owner replaces the instance's master key: what the
// requests of the page at /master-key answer, to whom, and what the trail says of it.
//
// The routes are driven as the page drives them, and the passkey really signs. What
// replaces the key is a stand-in. The real one is on a started node, in
// app/master_key_page_db_test.go.

// keyService stands in for the node's part in replacing the master key.
type keyService struct {
	state     string                // what Status says
	start     MasterKeyStart        // what Start answers
	err       error                 // what either of them fails with
	starting  func(context.Context) // what happens while Start is at work
	asked     int                   // how often Status was asked, and
	startedBy []string              // who asked for each start
}

func (k *keyService) Status(context.Context) (any, error) {
	k.asked++
	if k.err != nil {
		return nil, k.err
	}
	return map[string]string{"state": k.state}, nil
}

func (k *keyService) Start(ctx context.Context, by string) (MasterKeyStart, error) {
	k.startedBy = append(k.startedBy, by)
	if k.starting != nil {
		k.starting(ctx)
	}
	if err := errors.Join(k.err, ctx.Err()); err != nil {
		return MasterKeyStart{}, err
	}
	if k.start.From != "" {
		k.state = "running"
	}
	return k.start, nil
}

// atMasterKey is an owner at the page of an instance that can begin.
type atMasterKey struct {
	*connecting
	keys *keyService
}

// newAtMasterKey has no assistant in its settings: the page is there without one.
func newAtMasterKey(t *testing.T) *atMasterKey {
	t.Helper()
	c := newConnecting(t)
	c.rows.user["role"] = "owner"
	c.node.Cfg.AssistantDoorURL = ""
	c.ask = WebAuthnLoginBeginRequest{Purpose: "master-key"}
	keys := &keyService{state: "ready", start: MasterKeyStart{From: "0123456789ab", To: "ba9876543210"}}
	c.node.MasterKey = keys
	return &atMasterKey{connecting: c, keys: keys}
}

func (c *atMasterKey) state(ticket string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/master-key/state", map[string]string{"ticket": ticket})
}

func (c *atMasterKey) start(ticket string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/master-key/start", map[string]string{"ticket": ticket})
}

// stands requires an answer that says where it stands, and returns the ticket that
// came along.
func (c *atMasterKey) stands(rec *httptest.ResponseRecorder, state string) (ticket string) {
	c.t.Helper()
	return c.answers(rec, map[string]any{"success": true, "masterKey": map[string]any{"state": state}})
}

// beginsNothing requires the answer to a start that has begun nothing: where it
// stands, that nothing has begun, and the nodes it would wait for, if there are any.
func (c *atMasterKey) beginsNothing(rec *httptest.ResponseRecorder, state string, waitsFor ...any) {
	c.t.Helper()
	var nodes any
	if len(waitsFor) > 0 {
		nodes = waitsFor
	}
	c.answers(rec, map[string]any{
		"success": true, "masterKey": map[string]any{"state": state}, "nothingBegan": map[string]any{"waitsFor": nodes},
	})
}

// answers requires this answer and no other word, but for a ticket, which it returns.
func (c *atMasterKey) answers(rec *httptest.ResponseRecorder, want map[string]any) (ticket string) {
	c.t.Helper()
	require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
	setsNoCookie(c.t, "", rec)
	require.Equal(c.t, "no-store", rec.Header().Get("Cache-Control"))
	var answer map[string]any
	require.NoError(c.t, json.Unmarshal(rec.Body.Bytes(), &answer))
	if ticket, _ = answer["ticket"].(string); ticket != "" {
		want["ticket"] = ticket
	}
	require.Equal(c.t, want, answer)
	return ticket
}

// notTold requires a refusal, and the event that says why.
func (c *atMasterKey) notTold(rec *httptest.ResponseRecorder, status int, code, reason string) identity.AuditEvent {
	c.t.Helper()
	require.Equal(c.t, "no-store", rec.Header().Get("Cache-Control"))
	return c.refusedAs("master_key_replacement_refused", rec, status, code, reason)
}

// theirPasskey is the row of the person's passkey.
func (c *connecting) theirPasskey() string {
	id, _ := c.rows.byCredentialId[c.passkey.credentialIdB64()]["id"].(string)
	return id
}

// role gives the person another role, or none.
func (c *atMasterKey) role(role string) { c.rows.user["role"] = role }

func TestAnOwnersTouchShowsWhereTheMasterKeyStands(t *testing.T) {
	c := newAtMasterKey(t)
	ticket := c.stands(c.connect(), "ready")
	require.NotEmpty(t, ticket)
	require.Empty(t, c.keys.startedBy, "looking started it")

	// It is no sign-in, and a use of the passkey like any other.
	require.Zero(t, c.codes())
	require.Zero(t, c.sessions())
	require.Zero(t, c.events("passkey_login_succeeded"))
	require.Len(t, c.rows.stored("recordPasskeyAssertion"), 1)

	kept := c.rows.stored("createConnectTicket")
	require.Len(t, kept, 1)
	require.Equal(t, map[string]any{
		"ticketId": kept[0]["ticketId"], "ticketHash": identity.HashSessionToken(ticket), "purpose": "master-key",
		"userId": passkeyTestUserId, "identityId": c.theirPasskey(), "expiresAt": c.clock.Add(time.Hour).Format(time.RFC3339Nano),
		// It is for no client, as one for a person's connections is.
		"clientId": "", "redirectURI": "", "state": "", "codeChallenge": "", "codeChallengeMethod": "", "resource": "",
	}, kept[0])

	// The page has its ticket, so what it asks for after that comes without one.
	c.keys.state = "held"
	require.Empty(t, c.stands(c.state(ticket), "held"))
}

func TestAnOwnerStartsTheReplacement(t *testing.T) {
	c := newAtMasterKey(t)
	ticket := c.stands(c.connect(), "ready")
	require.Empty(t, c.stands(c.start(ticket), "running"))
	require.Equal(t, []string{passkeyTestUserId}, c.keys.startedBy)

	events := c.audit.snapshot()
	started := events[len(events)-1]
	require.Equal(t, identity.AuditEvent{
		Category: identity.AuditCategoryConfiguration, Action: "master_key_replacement_started", Outcome: identity.AuditOutcomeSuccess,
		ActorUserId: passkeyTestUserId, ActorIdentity: c.theirPasskey(),
		Detail:   map[string]any{"from": "0123456789ab", "to": "ba9876543210"},
		SourceIP: started.SourceIP, UserAgent: started.UserAgent, // where the request came from, as on every event
	}, started)

	// Whoever has the page open in a second window has nothing left to begin.
	c.keys.start = MasterKeyStart{}
	c.beginsNothing(c.start(ticket), "running")
	require.Equal(t, 1, c.events("master_key_replacement_started"))
}

// THAT NOTHING HAS BEGUN IS SAID, and because of which nodes. Where it stands does not
// always say so: when a backup comes back after the end it is "done", which reads as if
// the old key could go. It is no failure, and nothing that the trail would tell of.
func TestAStartThatBeginsNothingSaysSo(t *testing.T) {
	two := map[string]any{"id": "two", "seals": "ba9876543210"}
	for _, state := range []string{"done", "not_ready"} {
		c := newAtMasterKey(t)
		ticket := c.stands(c.connect(), "ready")
		c.keys.state, c.keys.start = state, MasterKeyStart{WaitsFor: []any{two}}
		c.beginsNothing(c.start(ticket), state, two)
		require.Len(t, c.keys.startedBy, 1)
		require.Zero(t, c.events("master_key_replacement_started"))
		require.Zero(t, c.events("master_key_replacement_refused"))

		// It is of that press alone.
		c.stands(c.state(ticket), state)
	}
}

// The node that is asked may hold one key itself. It can begin nothing then, and that
// is no fault of the node's.
func TestAStartOnANodeWithOneKeyIsRefused(t *testing.T) {
	c := newAtMasterKey(t)
	ticket := c.stands(c.connect(), "ready")
	c.keys.err = fmt.Errorf("the service: %w", ErrNoSecondKey)
	event := c.notTold(c.start(ticket), http.StatusConflict, "no_second_key", "no_second_key")
	require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
	require.Equal(t, passkeyTestUserId, event.ActorUserId)
	require.Zero(t, c.events("master_key_replacement_started"))
}

var reference = regexp.MustCompile(`ERR-[0-9a-f]{32}`)

// whole is everything an answer says, but for its reference, which no two have in
// common.
func whole(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	header, err := json.Marshal(rec.Header())
	require.NoError(t, err)
	return reference.ReplaceAllString(fmt.Sprintf("%d %s %s", rec.Code, header, rec.Body), "ERR")
}

// THE PAGE IS NO WAY TO LEARN WHO IS AN OWNER. Whoever is none, and an owner who
// touched their passkey somewhere else, is told what somebody is told whose passkey
// nobody registered here: to the letter, and with nothing around it that is not there
// for them too. Why it was is on the trail.
func TestWhoeverIsNoOwnerIsToldWhatAStrangerIsTold(t *testing.T) {
	touched := func(t *testing.T, change func(*atMasterKey)) (*atMasterKey, *httptest.ResponseRecorder) {
		c := newAtMasterKey(t)
		begun := c.begin()
		change(c)
		return c, c.touch(begun)
	}
	role := func(role string) func(*atMasterKey) { return func(c *atMasterKey) { c.role(role) } }
	c, rec := touched(t, func(c *atMasterKey) { c.rows.byCredentialId = nil })
	answered(t, rec, http.StatusUnauthorized, codedShape, "assertion_rejected", "")
	require.Equal(t, 1, c.events("passkey_login_denied"))
	stranger := whole(t, rec)

	for name, tc := range map[string]struct {
		change func(*atMasterKey)
		reason string
	}{
		"an admin":                       {role("admin"), "not_an_owner"},
		"a developer":                    {role("developer"), "not_an_owner"},
		"a writer":                       {role("writer"), "not_an_owner"},
		"a reader":                       {role("reader"), "not_an_owner"},
		"a person without a role":        {role(""), "not_an_owner"},
		"a role that is nearly the same": {role("owners"), "not_an_owner"},
		"an owner who was switched off":  {func(c *atMasterKey) { c.rows.noPerson = true }, "person_inactive"},
		"an owner whose row says so":     {func(c *atMasterKey) { c.rows.user["active"] = false }, "person_inactive"},
		"an owner in the shell":          {func(c *atMasterKey) { c.passkey.origin = instanceShell }, "assistant_elsewhere"},
	} {
		t.Run(name, func(t *testing.T) {
			c, rec := touched(t, tc.change)
			event := c.notTold(rec, http.StatusUnauthorized, "assertion_rejected", tc.reason)
			require.Equal(t, stranger, whole(t, rec))
			require.Equal(t, identity.AuditCategoryConfiguration, event.Category)
			require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
			require.Equal(t, passkeyTestUserId, event.ActorUserId)
			require.Equal(t, c.theirPasskey(), event.ActorIdentity)
			require.Equal(t, "user", event.TargetType)
			require.Equal(t, passkeyTestUserId, event.TargetId)
			// An answer that took as long as this one takes for an owner would tell too.
			require.Zero(t, c.keys.asked, "it was looked up where it stands")
			require.Empty(t, c.rows.stored("createConnectTicket"))
		})
	}
}

// Who the ticket's person is, is asked again with every request.
func TestAnOwnerWhoIsNoneAnyMoreReadsAndStartsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*atMasterKey)
		reason string
	}{
		"made an admin": {func(c *atMasterKey) { c.role("admin") }, "not_an_owner"},
		"switched off":  {func(c *atMasterKey) { c.rows.noPerson = true }, "person_inactive"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newAtMasterKey(t)
			ticket := c.stands(c.connect(), "ready")
			c.keys.asked = 0
			tc.change(c)
			for _, send := range []func(string) *httptest.ResponseRecorder{c.state, c.start} {
				event := c.notTold(send(ticket), http.StatusUnauthorized, "assertion_rejected", tc.reason)
				require.Equal(t, passkeyTestUserId, event.ActorUserId)
				require.Equal(t, c.theirPasskey(), event.ActorIdentity)
			}
			require.Zero(t, c.keys.asked)
			require.Empty(t, c.keys.startedBy)
		})
	}
}

// freshReads notes of each read that names a statement whether it goes to what is
// stored, and not to what the node remembers.
type freshReads struct {
	identity.EngineExecutor
	statement string
	fresh     []bool
}

func (e *freshReads) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(query, e.statement) {
		e.fresh = append(e.fresh, memqlengine.FreshReadFromContext(ctx))
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// An owner may have been switched off a moment ago, on another node. This one has not
// always heard of it yet, so it asks what is stored, with every request.
func TestWhoIsAnOwnerIsNotTakenFromMemory(t *testing.T) {
	c := newAtMasterKey(t)
	reads := &freshReads{EngineExecutor: c.node.Store.Engine, statement: "query userByIdSystem"}
	c.node.Store.Engine = reads
	ticket := ""
	for what, send := range map[string]func() *httptest.ResponseRecorder{
		"the touch": c.connect,
		"asking":    func() *httptest.ResponseRecorder { return c.state(ticket) },
		"starting":  func() *httptest.ResponseRecorder { return c.start(ticket) },
	} {
		c.keys.state = "ready"
		ticket = c.stands(c.connect(), "ready")
		reads.fresh = nil
		require.Equal(t, http.StatusOK, send().Code, what)
		require.NotEmpty(t, reads.fresh, what)
		require.True(t, reads.fresh[len(reads.fresh)-1], "%s goes by what the node remembers of the person", what)
	}
}

// Somebody can watch the work end, and an open page is no button that starts it an
// hour after the touch.
func TestATicketStartsForFiveMinutesAndAsksForAnHour(t *testing.T) {
	c := newAtMasterKey(t)
	ticket, touch := c.stands(c.connect(), "ready"), c.clock
	after := func(time time.Duration) { c.clock = touch.Add(time) }

	after(5*time.Minute - time.Second)
	c.stands(c.start(ticket), "running")
	after(5 * time.Minute)
	event := c.notTold(c.start(ticket), http.StatusBadRequest, "invalid_ticket", "ticket_expired")
	require.Equal(t, passkeyTestUserId, event.ActorUserId)
	require.Len(t, c.keys.startedBy, 1)
	c.stands(c.state(ticket), "running")
	after(time.Hour - time.Second)
	c.stands(c.state(ticket), "running")
	after(time.Hour)
	c.notTold(c.state(ticket), http.StatusBadRequest, "invalid_ticket", "ticket_expired")
	c.notTold(c.start(ticket), http.StatusBadRequest, "invalid_ticket", "ticket_expired")
	require.Len(t, c.keys.startedBy, 1)
}

// Each of the node's own pages has tickets of its own, and one page's are of no use
// on another.
func TestATicketWorksOnItsOwnPageAlone(t *testing.T) {
	c := newAtMasterKey(t)
	c.node.Cfg.AssistantDoorURL, c.accounts = instanceDoor, []identity.AccountChoice{acme, bolt}
	own := c.stands(c.connect(), "ready")
	c.notShown(c.end(own, "s1"), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_page")
	c.refused(c.approve(own, "a1"), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_page")

	c.keys.asked = 0
	for _, ask := range []WebAuthnLoginBeginRequest{
		{Purpose: "connections"},
		{ClientId: helperClient.ClientId, RedirectURI: helperClient.RedirectURIs[0], CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256", Resource: instanceDoor},
	} {
		c.ask = ask
		theirs := c.ticket(c.connect())
		for _, send := range []func(string) *httptest.ResponseRecorder{c.state, c.start} {
			c.notTold(send(theirs), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_page")
		}
	}
	for _, nobodys := range []string{"", "made-up"} {
		for _, send := range []func(string) *httptest.ResponseRecorder{c.state, c.start} {
			c.notTold(send(nobodys), http.StatusBadRequest, "invalid_ticket", "ticket_unknown")
		}
	}
	require.Zero(t, c.keys.asked)
	require.Empty(t, c.keys.startedBy)
}

// The instance's key is no account's business. On the host of a front door, and on
// any other, no touch begins for it, and its requests are none that anybody serves.
func TestTheMasterKeyIsReplacedOnTheInstancesOwnHostAlone(t *testing.T) {
	c := newAtMasterKey(t)
	ticket := c.stands(c.connect(), "ready")
	c.keys.asked = 0
	for _, page := range []string{accountPage, accountShell, "https://else.example.test"} {
		c.page = page
		answered(t, c.post("/auth/webauthn/login/begin", c.ask), http.StatusBadRequest, codedShape, "unknown_purpose", "")
		for _, send := range []func(string) *httptest.ResponseRecorder{c.state, c.start} {
			rec := send(ticket)
			require.Equal(t, http.StatusNotFound, rec.Code, page)
			require.Equal(t, "404 page not found\n", rec.Body.String(), page)
		}
	}
	require.Zero(t, c.keys.asked)
	require.Empty(t, c.keys.startedBy)

	// A touch that was begun there all the same, by a node that goes by another rule.
	c.standAt(accountPage, "memql.acme.test")
	ceremony, err := c.node.webauthnCeremonyFor(c.request("/auth/webauthn/login/begin", nil))
	require.NoError(t, err)
	challenge, err := ceremony.BeginLogin(webauthn.OAuthContext{Purpose: "master-key"})
	require.NoError(t, err)
	event := c.notTold(c.touch(WebAuthnLoginBeginResponse{ChallengeId: challenge.ChallengeId, RequestOptions: challenge.Options}),
		http.StatusUnauthorized, "assertion_rejected", "assistant_elsewhere")
	require.Equal(t, accountPage, event.Detail["page"])
	require.Zero(t, c.keys.asked)
	require.Len(t, c.rows.stored("createConnectTicket"), 1)
}

// The issuer's host may be the id. host of a front door as well, however the settings
// write it. The page is there, because the instance's own people have no other.
func TestTheMasterKeyIsReplacedOnAHostThatIsAFrontDoorsToo(t *testing.T) {
	for _, issuer := range []string{accountPage, accountPage + "/", accountPage + ":8443", "https://ID.memql.acme.test", "http://id.memql.acme.test"} {
		t.Run(issuer, func(t *testing.T) {
			c := newAtMasterKey(t)
			c.node.Cfg.BaseURL = issuer
			c.standAt(accountPage, "memql.acme.test")
			ticket := c.stands(c.connect(), "ready")
			c.stands(c.start(ticket), "running")

			c.passkey.origin = accountShell
			c.notTold(c.connect(), http.StatusUnauthorized, "assertion_rejected", "assistant_elsewhere")
		})
	}
}

// A touch for this names no client, as one for a person's connections, and does not
// ask whether the instance accepts an assistant.
func TestATouchIsBegunForTheMasterKeyAlone(t *testing.T) {
	c := newAtMasterKey(t)
	for _, door := range []string{"", instanceDoor} {
		c.node.Cfg.AssistantDoorURL = door
		require.NotEmpty(t, c.begin().ChallengeId)
		events := c.audit.snapshot()
		require.Equal(t, "passkey_login_challenge_issued", events[len(events)-1].Action)
		require.Equal(t, "master-key", events[len(events)-1].Detail["purpose"])
	}
	for name, ask := range map[string]WebAuthnLoginBeginRequest{
		"a client":                {Purpose: "master-key", ClientId: helperClient.ClientId},
		"a callback":              {Purpose: "master-key", RedirectURI: helperClient.RedirectURIs[0]},
		"a sign-in for no client": {Purpose: "master-key", FirstParty: true},
	} {
		answered(t, c.post("/auth/webauthn/login/begin", ask), http.StatusBadRequest, codedShape, "ambiguous_ceremony", "")
		require.Equal(t, 1, c.events("passkey_login_challenge_denied"), name)
		c.audit.events = nil
	}
	for _, nearly := range []string{"Master-Key", " master-key", "master_key", "masterkey"} {
		answered(t, c.post("/auth/webauthn/login/begin", WebAuthnLoginBeginRequest{Purpose: nearly}), http.StatusBadRequest, codedShape, "unknown_purpose", "")
	}
}

// WHAT CANNOT BE READ IS SAID TO BE SO. A node that cannot say where it stands never
// lets somebody believe that there is one key, or that all is done.
func TestAFailureSaysNothingOfTheMasterKey(t *testing.T) {
	for name, tc := range map[string]struct {
		fail    func(*atMasterKey)
		code    string
		touches bool // the touch fails of it too
		asks    bool // and asking with a ticket
	}{
		"a node without the part that replaces it": {func(c *atMasterKey) { c.node.MasterKey = nil }, "lookup_failed", true, true},
		"where it stands cannot be read":           {func(c *atMasterKey) { c.keys.err = errors.New("sentinel: unread") }, "lookup_failed", true, true},
		"the person cannot be read":                {func(c *atMasterKey) { c.rows.failing = "userByIdSystem" }, "lookup_failed", true, true},
		"the ticket cannot be written":             {func(c *atMasterKey) { c.rows.failing = "createConnectTicket" }, "persist_failed", true, false},
		"the ticket cannot be read":                {func(c *atMasterKey) { c.rows.failing = "connectTicketByHash" }, "lookup_failed", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			c := newAtMasterKey(t)
			ticket := c.stands(c.connect(), "ready")
			begun := c.begin()
			tc.fail(c)
			if tc.touches {
				event := c.notTold(c.touch(begun), http.StatusInternalServerError, tc.code, tc.code)
				require.Equal(t, identity.AuditOutcomeFailure, event.Outcome)
				require.Len(t, c.rows.stored("createConnectTicket"), 1, "a ticket that the page was not given")
			}
			if tc.asks {
				rec := c.state(ticket)
				require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
				loggedOnce(t, c.log, answered(t, rec, http.StatusInternalServerError, codedShape, tc.code, "sentinel"), "")
			}
		})
	}
}

// Nothing begins that the trail does not tell of, and what went wrong is there too.
func TestAStartThatFailsIsSaidToHaveFailed(t *testing.T) {
	for name, tc := range map[string]struct {
		fail func(*atMasterKey)
		code string
	}{
		"it cannot begin":                          {func(c *atMasterKey) { c.keys.err = errors.New("sentinel: not begun") }, "persist_failed"},
		"a node without the part that replaces it": {func(c *atMasterKey) { c.node.MasterKey = nil }, "persist_failed"},
		"the person cannot be read":                {func(c *atMasterKey) { c.rows.failing = "userByIdSystem" }, "lookup_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newAtMasterKey(t)
			ticket := c.stands(c.connect(), "ready")
			tc.fail(c)
			rec := c.start(ticket)
			event := c.notTold(rec, http.StatusInternalServerError, tc.code, tc.code)
			require.NotContains(t, rec.Body.String(), "sentinel")
			require.Equal(t, identity.AuditOutcomeFailure, event.Outcome)
			require.Equal(t, passkeyTestUserId, event.ActorUserId)
			require.Zero(t, c.events("master_key_replacement_started"))
		})
	}
}

// While the work goes on the page asks every five seconds, for an hour. That it
// cannot be told where it stands is on the node's log each time, and the trail, from
// which nothing is ever taken away, does not fill up with it.
func TestAPageThatWatchesDoesNotFillTheTrail(t *testing.T) {
	c := newAtMasterKey(t)
	ticket := c.stands(c.connect(), "ready")
	c.stands(c.start(ticket), "running")
	c.keys.err = errors.New("sentinel: unread")
	before := len(c.audit.snapshot())
	for range 3 {
		loggedOnce(t, c.log, answered(t, c.state(ticket), http.StatusInternalServerError, codedShape, "lookup_failed", "sentinel"), "sentinel: unread")
	}
	c.keys.err = nil
	engine := &unreliable{EngineExecutor: c.node.Store.Engine}
	c.node.Store.Engine = engine
	for _, engine.statement = range []string{"query connectTicketByHash", "query userByIdSystem"} {
		loggedOnce(t, c.log, answered(t, c.state(ticket), http.StatusInternalServerError, codedShape, "lookup_failed", "the statement"), "the statement failed")
	}
	engine.statement = ""
	require.Len(t, c.audit.snapshot(), before)
	c.stands(c.state(ticket), "running")
}

// ticketOf writes a ticket of this page for a person. Whoever is looked up here, the
// one row there is answers, which is an owner's.
func (c *atMasterKey) ticketOf(person string) (ticket string) {
	c.t.Helper()
	ticket = instancePage + "#" + person
	require.NoError(c.t, c.node.Store.CreateConnectTicket(context.Background(), identity.ConnectTicketRow{
		ID: "t-" + person, TicketHash: identity.HashSessionToken(ticket), Purpose: "master-key",
		UserId: person, IdentityId: "v1:identity:identity:pk", ExpiresAt: c.clock.Add(time.Hour),
	}))
	return ticket
}

// tooOften requires that a request is turned away, and nothing is written of it.
func (c *atMasterKey) tooOften(rec *httptest.ResponseRecorder, before int) {
	c.t.Helper()
	answered(c.t, rec, http.StatusTooManyRequests, codedShape, "rate_limited", "")
	require.NotEmpty(c.t, rec.Header().Get("Retry-After"))
	require.Len(c.t, c.audit.snapshot(), before, "the trail fills up with what is turned away")
}

// Asking has a budget of its own, for each person. A page asks twelve times in a
// minute, and somebody may have five of them open. Two owners behind one address can
// both watch, and a passkey can still be touched from there.
func TestAskingWhereItStandsHasABudgetOfItsOwn(t *testing.T) {
	t.Setenv(envPasskeyLoginPerHour, "2")
	c := newAtMasterKey(t)
	owners := []string{c.ticketOf(passkeyTestUserId), c.ticketOf("v1:identity:user:op-2")}
	for range 60 {
		for _, ticket := range owners {
			c.stands(c.state(ticket), "ready")
		}
	}
	before, asked := len(c.audit.snapshot()), c.keys.asked
	for _, ticket := range owners {
		rec := c.state(ticket)
		c.tooOften(rec, before)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	}
	require.Equal(t, asked, c.keys.asked)
	require.NotEmpty(t, c.stands(c.connect(), "ready"))
}

// A TICKET THAT DOES NOT WORK COUNTS FOR ITS ADDRESS AS A TOUCH DOES, on each of the
// node's own pages. Each one is on the trail, from which nothing is ever taken away. And
// once an address has no more to spend, the node does not look into its tables for it.
func TestATicketThatDoesNotWorkCountsAsATouch(t *testing.T) {
	for path, body := range map[string]any{
		"/master-key/state":  MasterKeyRequest{Ticket: "made-up"},
		"/master-key/start":  MasterKeyRequest{Ticket: "made-up"},
		"/connections/end":   EndConnectionRequest{Ticket: "made-up", SessionId: "s1"},
		"/authorize/approve": AssistantApproveRequest{Ticket: "made-up", AccountId: "a1"},
	} {
		t.Run(path, func(t *testing.T) {
			t.Setenv(envPasskeyLoginPerHour, "3")
			c := newAtMasterKey(t)
			c.node.Cfg.AssistantDoorURL = instanceDoor
			own := c.ticketOf(passkeyTestUserId)
			for range 3 {
				answered(t, c.post(path, body), http.StatusBadRequest, codedShape, "invalid_ticket", "")
			}
			require.Len(t, c.audit.snapshot(), 3)
			c.rows.failing = "connectTicketByHash" // whoever asks the tables now is answered that
			c.tooOften(c.post(path, body), 3)
			c.tooOften(c.post("/auth/webauthn/login/begin", c.ask), 3)
			c.tooOften(c.state(own), 3)

			// Another address has its own.
			c.rows.failing = ""
			elsewhere := c.request(path, body)
			elsewhere.Header.Set("X-Forwarded-For", "192.0.2.8")
			answered(t, c.send(elsewhere), http.StatusBadRequest, codedShape, "invalid_ticket", "")
		})
	}
}

// The ticket of somebody who is no owner any more works as little as a made-up one. And
// while nobody can tell which tickets work, or whose they are, none of them does.
func TestOnlyATicketThatWorksIsNotCountedAsATouch(t *testing.T) {
	for name, tc := range map[string]struct {
		breaks func(*atMasterKey)
		status int
		code   string
	}{
		"the person is no owner any more": {func(c *atMasterKey) { c.role("admin") }, http.StatusUnauthorized, "assertion_rejected"},
		"the tickets cannot be read":      {func(c *atMasterKey) { c.rows.failing = "connectTicketByHash" }, http.StatusInternalServerError, "lookup_failed"},
		"the person cannot be read":       {func(c *atMasterKey) { c.rows.failing = "userByIdSystem" }, http.StatusInternalServerError, "lookup_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(envPasskeyLoginPerHour, "3")
			c := newAtMasterKey(t)
			ticket := c.ticketOf(passkeyTestUserId)
			for range 5 {
				c.stands(c.state(ticket), "ready")
			}
			tc.breaks(c)
			for range 3 {
				answered(t, c.state(ticket), tc.status, codedShape, tc.code, "")
			}
			c.tooOften(c.state(ticket), len(c.audit.snapshot()))
		})
	}
}

// Both requests are held to what the passkey's own are held to: TLS and an instance
// that has its owner. A start is held to the limit on passkeys from one address too,
// and so is a request that nobody can read.
func TestTheMasterKeysRequestsAreGuardedAsTheSignInIs(t *testing.T) {
	t.Setenv(envPasskeyLoginPerHour, "4")
	c := newAtMasterKey(t)
	ticket := c.stands(c.connect(), "ready")
	for path, send := range map[string]func(string) *httptest.ResponseRecorder{"state": c.state, "start": c.start} {
		c.page = "http://identity.example.test"
		answered(t, send(ticket), http.StatusForbidden, codedShape, "insecure_transport", "")
		c.page = instancePage
		c.node.FirstOwner = &FirstOwner{Origin: instanceShell}
		require.Equal(t, http.StatusForbidden, send(ticket).Code, "an instance without its owner")
		c.node.FirstOwner = nil
		require.Equal(t, http.StatusMethodNotAllowed, c.send(httptest.NewRequest(http.MethodGet, instancePage+"/master-key/"+path, nil)).Code)
	}
	malformed := httptest.NewRequest(http.MethodPost, instancePage+"/master-key/state", strings.NewReader("{not json"))
	answered(t, c.send(malformed), http.StatusBadRequest, codedShape, "bad_request", "invalid character")
	require.Empty(t, c.keys.startedBy)

	c.stands(c.start(ticket), "running")
	limited := c.start(ticket)
	answered(t, limited, http.StatusTooManyRequests, codedShape, "rate_limited", "")
	require.NotEmpty(t, limited.Header().Get("Retry-After"))
	require.Len(t, c.keys.startedBy, 1)
}

// The person may close the page as soon as they pressed the button. What began goes
// to its end, and is on the trail.
func TestAStartIsOnTheTrailThoughTheSenderHangsUpMeanwhile(t *testing.T) {
	c := newAtMasterKey(t)
	ticket := c.stands(c.connect(), "ready")
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	c.keys.starting = func(context.Context) { hangUp() }
	rec := c.send(c.request("/master-key/start", map[string]string{"ticket": ticket}).WithContext(ctx))
	require.Error(t, ctx.Err())
	c.stands(rec, "running")
	require.Equal(t, 1, c.events("master_key_replacement_started"))
}

// The ticket is in the answer to the touch and nowhere else: no line of the log, no
// event and no row holds it.
func TestAMasterKeysTicketIsKeptByThePageAlone(t *testing.T) {
	c := newAtMasterKey(t)
	ticket := c.stands(c.connect(), "ready")
	c.stands(c.state(ticket), "ready")
	c.stands(c.start(ticket), "running")
	c.role("admin")
	c.start(ticket)
	c.state("made-up-ticket")
	c.start("made-up-ticket")
	events, err := json.Marshal(c.audit.snapshot())
	require.NoError(t, err)
	for _, told := range []string{c.log.buf.String(), string(events), strings.Join(c.rows.mutations, "\n")} {
		require.NotContains(t, told, ticket)
		require.NotContains(t, told, "made-up-ticket")
	}
}
