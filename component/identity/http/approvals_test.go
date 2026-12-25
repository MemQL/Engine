package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// approvals_test.go -- a person approves or declines what an app asks of them.
// The routes are driven as the page at /approve drives them, on two nodes over
// one database, for assistant_connections_test.go's reasons.

// atApprovals is a person at the page of a request, whose two nodes go by the
// test's clock.
type atApprovals struct{ *atConnections }

// newAtApprovals returns nil when there is no database to run on.
func newAtApprovals(t *testing.T) *atApprovals {
	t.Helper()
	c := newAtConnections(t)
	if c == nil {
		return nil
	}
	return &atApprovals{c}
}

// asked is a request that an app made, with what change makes different, and its
// plain id. The person's assistant asks, unless change says otherwise.
func (c *atApprovals) asked(change func(*identity.ApprovalRequestRow)) (plain string, row identity.ApprovalRequestRow) {
	c.t.Helper()
	plain, rowId := "request-"+id.NewShortId(), id.NewShortId()
	row = identity.ApprovalRequestRow{
		ID: rowId, RequestHash: identity.HashSessionToken(plain),
		Says: "Lend Ana's Mac to Ben", Details: []string{"Until tomorrow at 18:00"},
		Digest: identity.HashSessionToken("what is to be done"), Subject: "notices.noticeAnswer", Number: "042917",
		Assistant: "Helper", UserId: c.person, SessionId: "v1:identity:authSession:" + id.NewShortId(), Account: "a1",
		ExpiresAt: c.clock.Add(identity.ApprovalRequestTTL),
	}
	if change != nil {
		change(&row)
	}
	c.t.Cleanup(func() {
		_, _ = c.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:approvalRequest' AND payload->>'requestHash'=?`, row.RequestHash)
	})
	require.NoError(c.t, c.nodes[0].Store.CreateApprovalRequest(asNode(), row))
	return plain, row
}

// ofADevice makes a request one that a device asks, for whoever touches.
func ofADevice(row *identity.ApprovalRequestRow) {
	row.Assistant, row.UserId, row.SessionId, row.Account = "", "", "", ""
}

// is is a request as it is now, read on the other node than the one asked.
func (c *atApprovals) is(plain string) *identity.ApprovalRequestRow {
	c.t.Helper()
	row, err := c.nodes[1].Store.LookupApprovalRequest(asNode(), identity.HashSessionToken(plain))
	require.NoError(c.t, err)
	require.NotNil(c.t, row)
	return row
}

// approves has the person touch their passkey on the page of a request.
func (c *atApprovals) approves(plain string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.touch(c.beginsFor(plain))
}

// beginsFor has the person type what their device shows, if it shows anything.
func (c *atApprovals) beginsFor(plain string) WebAuthnLoginBeginResponse {
	c.t.Helper()
	c.ask = WebAuthnLoginBeginRequest{Purpose: "approve", Request: plain, Number: c.is(plain).Number}
	return c.begin()
}

func (c *atApprovals) declines(plain string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/approve/decline", map[string]string{"request": plain})
}

// approved requires an answer that says the request was approved, and nothing
// else: it signs nobody in. One for an assistant's request also has what this browser
// reads a link with, which it returns.
func (c *atApprovals) approved(rec *httptest.ResponseRecorder) (key string) {
	c.t.Helper()
	require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
	var says map[string]any
	require.NoError(c.t, json.Unmarshal(rec.Body.Bytes(), &says))
	if key, _ = says["linkKey"].(string); key != "" {
		require.Regexp(c.t, `^[A-Z2-7]{26}$`, key)
		delete(says, "linkKey")
	}
	require.Equal(c.t, map[string]any{"success": true, "approved": true}, says)
	require.Equal(c.t, "no-store", rec.Header().Get("Cache-Control"))
	setsNoCookie(c.t, "an approval", rec)
	return key
}

// notApproved requires a refusal at the page of a request.
func (c *atApprovals) notApproved(rec *httptest.ResponseRecorder, status int, code, reason string) identity.AuditEvent {
	c.t.Helper()
	return c.refusedAs("approval_refused", rec, status, code, reason)
}

// lastEvent is what was put on the trail last.
func (c *connecting) lastEvent() identity.AuditEvent {
	c.t.Helper()
	events := c.audit.snapshot()
	require.NotEmpty(c.t, events)
	return events[len(events)-1]
}

// THE TOUCH ANSWERS THE REQUEST IT WAS BEGUN FOR, on any node, whatever the browser
// says when it is made. It signs nobody in: there is no code, no session, no ticket
// and no cookie.
func TestATouchApprovesTheRequestItWasBegunFor(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, row := c.asked(nil)
	other, _ := c.asked(nil)
	begun := c.beginsFor(plain)
	issued := c.lastEvent()
	require.Equal(t, "passkey_login_challenge_issued", issued.Action)
	require.Equal(t, "approve", issued.Detail["purpose"])

	c.node = c.nodes[1]
	c.approved(c.send(c.request("/auth/webauthn/login/finish", map[string]any{
		"challengeId": begun.ChallengeId, "credential": c.passkey.assert(begun.RequestOptions.Response.Challenge.String(), c.person),
		"purpose": "", "request": other, "clientId": boardClient.ClientId,
	})))

	now := c.is(plain)
	require.Equal(t, identity.ApprovalGiven, now.State)
	require.Equal(t, c.person, now.ApprovedBy)
	require.NotEmpty(t, now.IdentityId)
	require.Equal(t, identity.ApprovalWaiting, c.is(other).State)

	given := c.lastEvent()
	require.Equal(t, "approval_given", given.Action)
	require.Equal(t, identity.AuditOutcomeSuccess, given.Outcome)
	require.Equal(t, c.person, given.ActorUserId)
	require.Equal(t, now.IdentityId, given.ActorIdentity)
	require.Equal(t, "approvalRequest", given.TargetType)
	require.Equal(t, row.ID, memqlengine.BareShortId(given.TargetId))
	require.Equal(t, map[string]any{"subject": "notices.noticeAnswer", "assistant": "Helper", "account": "a1"}, given.Detail)

	require.Zero(t, codesOf(t, c.db, c.person))
	require.Zero(t, c.sessionsOf(c.person))
	require.Zero(t, c.tickets())
	require.Zero(t, c.events("passkey_login_succeeded"))
}

// sessionsOf is how many sessions a person has, of any kind.
func (c *atApprovals) sessionsOf(person string) (n int) {
	c.t.Helper()
	require.NoError(c.t, c.db.NewRaw(`SELECT count(DISTINCT id) FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND payload->>'userId'=?`, person).
		Scan(context.Background(), &n))
	return n
}

// ONLY THE PERSON WHOSE ASSISTANT ASKS CAN APPROVE. Somebody else's touch is refused,
// without telling them whose request it is, and the request goes on waiting for the
// one it is for.
func TestSomebodyElsesTouchApprovesNothing(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	theirs := someone()
	plain, row := c.asked(func(row *identity.ApprovalRequestRow) { row.UserId = theirs })
	rec := c.approves(plain)
	event := c.notApproved(rec, http.StatusForbidden, "request_of_another", "request_of_another")
	require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
	require.Equal(t, c.person, event.ActorUserId)
	require.Equal(t, row.ID, memqlengine.BareShortId(event.TargetId))
	// The row is deleted after a day. What was refused then stands here alone.
	require.Equal(t, map[string]any{"subject": "notices.noticeAnswer", "assistant": "Helper", "account": "a1"}, event.Detail)
	require.NotContains(t, rec.Body.String(), memqlengine.BareShortId(theirs))
	require.NotContains(t, c.log.buf.String(), memqlengine.BareShortId(theirs))
	require.Equal(t, identity.ApprovalWaiting, c.is(plain).State)

	// Theirs is theirs, whichever way the id is written.
	own, _ := c.asked(func(row *identity.ApprovalRequestRow) { row.UserId = memqlengine.BareShortId(c.person) })
	c.approved(c.approves(own))
}

// A DEVICE ASKS FOR WHOEVER TOUCHES, and the request says who that was.
func TestWhoeverTouchesApprovesADevicesRequest(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, _ := c.asked(ofADevice)
	c.approved(c.approves(plain))
	require.Equal(t, c.person, c.is(plain).ApprovedBy)
	require.Equal(t, map[string]any{"subject": "notices.noticeAnswer"}, c.lastEvent().Detail)
}

// A TOUCH BEGUN FOR ANYTHING ELSE APPROVES NOTHING, and says what it was begun for:
// a sign-in, an assistant's connection and the list of connections each stay what they
// are, whatever the browser adds to them.
func TestATouchForSomethingElseApprovesNothing(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, _ := c.asked(nil)
	for name, ask := range map[string]WebAuthnLoginBeginRequest{
		"a sign-in":      {ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0]},
		"connections":    {Purpose: "connections"},
		"an assistant's": {ClientId: helperClient.ClientId, RedirectURI: helperClient.RedirectURIs[0], CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256", Resource: instanceDoor},
	} {
		c.ask = ask
		begun := c.begin()
		rec := c.send(c.request("/auth/webauthn/login/finish", map[string]any{
			"challengeId": begun.ChallengeId, "credential": c.passkey.assert(begun.RequestOptions.Response.Challenge.String(), c.person),
			"purpose": "approve", "request": plain,
		}))
		require.Equal(t, http.StatusOK, rec.Code, "%s: %s", name, rec.Body.String())
		require.NotContains(t, rec.Body.String(), "approved", name)
		require.Equal(t, identity.ApprovalWaiting, c.is(plain).State, name)
	}
	require.Zero(t, c.events("approval_given"))

	// What was kept for the purpose without a request is nobody's to approve either.
	ceremony, err := c.node.webauthnCeremonyFor(c.request("/auth/webauthn/login/begin", nil))
	require.NoError(t, err)
	for _, kept := range []webauthn.OAuthContext{{Purpose: "approve"}, {Purpose: "approve", Request: "nobodys"}} {
		challenge, err := ceremony.BeginLogin(kept)
		require.NoError(t, err)
		c.notApproved(c.touch(WebAuthnLoginBeginResponse{ChallengeId: challenge.ChallengeId, RequestOptions: challenge.Options}),
			http.StatusConflict, "approval_ended", "request_unknown")
	}
}

// A touch is begun for a request that waits, and for nothing beside it.
func TestATouchIsBegunForARequestThatWaits(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	begin := func(ask WebAuthnLoginBeginRequest) *httptest.ResponseRecorder {
		return c.post("/auth/webauthn/login/begin", ask)
	}
	waits, _ := c.asked(nil)
	for name, ask := range map[string]WebAuthnLoginBeginRequest{
		"a client":                      {Purpose: "approve", Request: waits, ClientId: boardClient.ClientId},
		"a callback":                    {Purpose: "approve", Request: waits, RedirectURI: boardClient.RedirectURIs[0]},
		"a sign-in for no client":       {Purpose: "approve", Request: waits, FirstParty: true},
		"a request and no purpose":      {Request: waits},
		"a request, for a client":       {Request: waits, ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0]},
		"a request and another purpose": {Request: waits, Purpose: "connections"},
	} {
		answered(t, begin(ask), http.StatusBadRequest, codedShape, "ambiguous_ceremony", "")
		require.Equal(t, "ambiguous_ceremony", c.lastEvent().FailureReason, name)
	}

	person, passkey, now := c.person, "v1:identity:identity:pk", c.clock
	store := c.nodes[0].Store
	moved := func(change func(row *identity.ApprovalRequestRow) error) string {
		plain, _ := c.asked(nil)
		require.NoError(t, change(c.is(plain)))
		return plain
	}
	expired, _ := c.asked(func(row *identity.ApprovalRequestRow) { row.ExpiresAt = c.clock })
	for reason, plain := range map[string]string{
		"request_unknown": "made-up-request",
		"request_expired": expired,
		"request_declined": moved(func(row *identity.ApprovalRequestRow) error {
			return store.DeclineApprovalRequest(asNode(), row, now)
		}),
		"request_approved": moved(func(row *identity.ApprovalRequestRow) error {
			return store.ApproveApprovalRequest(asNode(), row, now, person, passkey, "")
		}),
		"request_taken": moved(func(row *identity.ApprovalRequestRow) error {
			if err := store.ApproveApprovalRequest(asNode(), row, now, person, passkey, ""); err != nil {
				return err
			}
			approved, err := store.LookupApprovalRequestById(asNode(), row.ID)
			if err != nil {
				return err
			}
			return store.TakeApprovalRequest(asNode(), approved, now)
		}),
	} {
		event := c.notApproved(begin(WebAuthnLoginBeginRequest{Purpose: "approve", Request: plain}), http.StatusConflict, "approval_ended", reason)
		require.Empty(t, event.ActorUserId, "nobody has touched anything yet")
	}
	c.notApproved(begin(WebAuthnLoginBeginRequest{Purpose: "approve"}), http.StatusConflict, "approval_ended", "request_unknown")

	c.node.Cfg.AssistantDoorURL = ""
	answered(t, begin(WebAuthnLoginBeginRequest{Purpose: "approve", Request: waits}), http.StatusBadRequest, codedShape, "unknown_purpose", "")
	require.Equal(t, http.StatusNotFound, c.declines(waits).Code)
}

// WHAT BECAME OF A REQUEST SINCE THE TOUCH WAS BEGUN COUNTS. It was declined in
// another tab, approved in another tab or left for ten minutes: the touch changes
// nothing.
func TestATouchForARequestThatHasEndedChangesNothing(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	for reason, end := range map[string]func(plain string){
		"request_declined": func(plain string) { require.Equal(t, http.StatusOK, c.declines(plain).Code) },
		"request_approved": func(plain string) { c.approved(c.approves(plain)) },
		"request_expired":  func(plain string) { c.clock = c.is(plain).ExpiresAt },
	} {
		plain, _ := c.asked(func(row *identity.ApprovalRequestRow) { row.ExpiresAt = c.clock.Add(time.Minute) })
		begun := c.beginsFor(plain)
		end(plain)
		before := c.is(plain)
		event := c.notApproved(c.touch(begun), http.StatusConflict, "approval_ended", reason)
		require.Equal(t, c.person, event.ActorUserId)
		require.Equal(t, before, c.is(plain))
	}
}

// Two tabs, or a double click, are one approval, however the requests are spread:
// one is told that it approved, and the others that the request has ended.
func TestTouchesAtOnceAreOneApproval(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, _ := c.asked(nil)
	const racers = 6
	start, answers := make(chan struct{}), make([]*httptest.ResponseRecorder, racers)
	var wg sync.WaitGroup
	for i := range racers {
		touch, there := c.touching(c.beginsFor(plain)), *c.connecting
		there.node = c.nodes[i%2]
		wg.Go(func() {
			<-start
			answers[i] = there.send(touch)
		})
	}
	close(start)
	wg.Wait()
	won := 0
	for _, rec := range answers {
		if rec.Code == http.StatusOK {
			won++
			continue
		}
		answered(t, rec, http.StatusConflict, codedShape, "approval_ended", "")
	}
	require.Equal(t, 1, won)
	require.Equal(t, 1, c.events("approval_given"))
	require.Equal(t, racers-1, c.events("approval_refused"))
}

// DECLINING TAKES NO PASSKEY, and so names nobody. It is done once, and a request
// that has ended is not declined.
func TestDecliningARequest(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, row := c.asked(nil)
	c.node = c.nodes[1]
	rec := c.declines(plain)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"success": true}`, rec.Body.String())
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	setsNoCookie(t, "a request declined", rec)
	require.Equal(t, identity.ApprovalRefused, c.is(plain).State)
	event := c.lastEvent()
	require.Equal(t, "approval_declined", event.Action)
	require.Equal(t, identity.AuditOutcomeSuccess, event.Outcome)
	require.Empty(t, event.ActorUserId)
	require.Equal(t, row.ID, memqlengine.BareShortId(event.TargetId))
	require.Equal(t, map[string]any{"subject": "notices.noticeAnswer", "assistant": "Helper", "account": "a1"}, event.Detail)

	c.notApproved(c.declines(plain), http.StatusConflict, "approval_ended", "request_declined")
	for _, nobodys := range []string{"", "made-up-request", `x" || true`, row.ID, row.RequestHash} {
		c.notApproved(c.declines(nobodys), http.StatusConflict, "approval_ended", "request_unknown")
	}
	approved, _ := c.asked(nil)
	c.approved(c.approves(approved))
	c.notApproved(c.declines(approved), http.StatusConflict, "approval_ended", "request_approved")
	require.Equal(t, identity.ApprovalGiven, c.is(approved).State)
	late, _ := c.asked(func(row *identity.ApprovalRequestRow) { row.ExpiresAt = c.clock })
	c.notApproved(c.declines(late), http.StatusConflict, "approval_ended", "request_expired")
	require.Equal(t, 1, c.events("approval_declined"))
}

// The passkey has to be touched on the sign-in node's own page of the host that was
// asked, which is the one that showed the sentence. Each sign-in host has that page.
func TestAnApprovalCountsOnItsPage(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	for touched, at := range map[string]struct{ page, rpID string }{
		instanceShell: {instancePage, "identity.example.test"},
		accountShell:  {accountPage, "memql.acme.test"},
	} {
		plain, _ := c.asked(nil)
		c.standAt(at.page, at.rpID)
		c.passkey.origin = touched
		event := c.notApproved(c.approves(plain), http.StatusForbidden, "assistant_elsewhere", "assistant_elsewhere")
		require.Equal(t, c.person, event.ActorUserId)
		require.Equal(t, map[string]any{"page": touched, "subject": "notices.noticeAnswer", "assistant": "Helper", "account": "a1"}, event.Detail)
		require.Equal(t, identity.ApprovalWaiting, c.is(plain).State)

		c.standAt(at.page, at.rpID)
		c.approved(c.approves(plain))
	}
}

// Somebody who was switched off approves nothing.
func TestAPersonWhoWasSwitchedOffApprovesNothing(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	_, err := c.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || '{"active": false}' WHERE concept='v1:identity:user' AND id=?`, c.person)
	require.NoError(t, err)
	for _, change := range []func(*identity.ApprovalRequestRow){nil, ofADevice} {
		plain, _ := c.asked(change)
		event := c.notApproved(c.approves(plain), http.StatusForbidden, "person_inactive", "person_inactive")
		require.Equal(t, c.person, event.ActorUserId)
		require.Equal(t, identity.ApprovalWaiting, c.is(plain).State)
	}
}

// WHOEVER CAME BY AN INVITATION'S LINK APPROVES NO MACHINE until they have shown their address:
// what a machine gets for it has no end. The request waits on, and they approve it once they
// have. What their assistant asks they approve all along.
func TestWhoeverCameByALinkApprovesNoMachine(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	cameInByALink(t, c.db, c.person)
	machine, _ := c.asked(ofADevice)
	event := c.notApproved(c.approves(machine), http.StatusForbidden, "address_not_shown", "address_not_shown")
	require.Equal(t, c.person, event.ActorUserId)
	require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
	require.Equal(t, identity.ApprovalWaiting, c.is(machine).State)
	require.Empty(t, c.is(machine).ApprovedBy)

	assistants, _ := c.asked(nil)
	c.approved(c.approves(assistants))

	_, err := c.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || '{"addressShownAt": "2026-12-24T10:00:00Z"}' WHERE id = ?`, c.person)
	require.NoError(t, err)
	c.approved(c.approves(machine))
	require.Equal(t, c.person, c.is(machine).ApprovedBy)
}

// A read or a write that fails is the node's failure, and not an ending: the person
// may try again.
func TestAFailureApprovesNothing(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	engine := &unreliable{EngineExecutor: c.node.Store.Engine}
	c.node.Store.Engine = engine
	plain, _ := c.asked(nil)
	c.ask = WebAuthnLoginBeginRequest{Purpose: "approve", Request: plain, Number: "042917"}
	for _, tc := range []struct{ step, statement, code string }{
		{"begin", "query approvalRequestByHash", "lookup_failed"},
		{"begin", "mutation countApprovalNumber", "persist_failed"},
		{"finish", "query approvalRequestById", "lookup_failed"},
		{"finish", "query userByIdSystem", "lookup_failed"},
		{"finish", "mutation approveApprovalRequest", "persist_failed"},
		{"decline", "query approvalRequestByHash", "lookup_failed"},
		{"decline", "mutation declineApprovalRequest", "persist_failed"},
	} {
		ask := func() *httptest.ResponseRecorder { return c.declines(plain) }
		switch tc.step {
		case "begin":
			ask = func() *httptest.ResponseRecorder { return c.post("/auth/webauthn/login/begin", c.ask) }
		case "finish":
			begun := c.begin()
			ask = func() *httptest.ResponseRecorder { return c.touch(begun) }
		}
		engine.statement = tc.statement
		rec := ask()
		engine.statement = ""
		event := c.notApproved(rec, http.StatusInternalServerError, tc.code, tc.code)
		require.Equal(t, identity.AuditOutcomeFailure, event.Outcome, "%s: %s", tc.step, tc.statement)
		require.Equal(t, identity.ApprovalWaiting, c.is(plain).State, "%s: %s", tc.step, tc.statement)
	}
	c.approved(c.approves(plain))
}

// Declining is held to what the passkey's own requests are held to: TLS, the limit on
// sign-ins from one address, and an instance that has its owner.
func TestDecliningIsGuardedAsTheSignInIs(t *testing.T) {
	t.Setenv(envPasskeyLoginPerHour, "2")
	c := newConnecting(t, acme)
	decline := func() *httptest.ResponseRecorder {
		return c.post("/approve/decline", map[string]string{"request": "r"})
	}
	c.page = "http://identity.example.test"
	answered(t, decline(), http.StatusForbidden, codedShape, "insecure_transport", "")
	c.page = instancePage
	c.node.FirstOwner = &FirstOwner{Origin: instanceShell}
	require.Equal(t, http.StatusForbidden, decline().Code, "an instance without its owner")
	c.node.FirstOwner = nil

	malformed := httptest.NewRequest(http.MethodPost, instancePage+"/approve/decline", strings.NewReader("{not json"))
	answered(t, c.send(malformed), http.StatusBadRequest, codedShape, "bad_request", "invalid character")
	decline()
	limited := decline()
	answered(t, limited, http.StatusTooManyRequests, codedShape, "rate_limited", "")
	require.NotEmpty(t, limited.Header().Get("Retry-After"))
}

// The id of a request opens it, answers it and takes the answer. It is in the page's
// address and with who asked: no line of the log, no event and no row holds it. Nor
// does the trail or the log repeat what the person was asked, which the row says until
// it is deleted.
func TestARequestsIdIsOnNoTrail(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	approved, row := c.asked(nil)
	declined, _ := c.asked(nil)
	c.post("/auth/webauthn/login/begin", WebAuthnLoginBeginRequest{Purpose: "approve", Request: approved, Number: "555444"})
	c.approved(c.approves(approved))
	c.post("/auth/webauthn/login/begin", c.ask)
	c.declines(declined)
	c.declines(declined)
	c.declines("made-up-request")
	c.post("/auth/webauthn/login/begin", WebAuthnLoginBeginRequest{Purpose: "approve", Request: "made-up-request"})

	events, err := json.Marshal(c.audit.snapshot())
	require.NoError(t, err)
	var rows string
	require.NoError(t, c.db.NewRaw(`SELECT coalesce(string_agg(payload::text, ' '), '') FROM "MemoryNodes" WHERE concept IN ('v1:identity:approvalRequest', 'v1:identity:auditEvent', 'v1:identity:authActivity')`).
		Scan(context.Background(), &rows))
	require.Contains(t, rows, row.RequestHash)
	for _, told := range []string{c.log.buf.String(), string(events), rows} {
		for _, plain := range []string{approved, declined, "made-up-request"} {
			require.NotContains(t, told, plain)
		}
	}
	for _, told := range []string{c.log.buf.String(), string(events)} {
		for _, said := range []string{row.Says, "Until tomorrow", row.Number, "555444", row.Digest, row.RequestHash} {
			require.NotContains(t, told, said)
		}
	}
}

func TestAnApprovalRecordsTheUseOfThePasskey(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, _ := c.asked(nil)
	c.passkey.signCount = 5
	c.approved(c.approves(plain))
	used, err := (&webauthn.Store{Engine: c.nodes[1].Store.Engine}).LookupByCredentialId(asNode(), c.passkey.credentialIdB64())
	require.NoError(t, err)
	require.EqualValues(t, 5, used.SignCount)
	require.False(t, used.LastUsedAt.IsZero())
}
