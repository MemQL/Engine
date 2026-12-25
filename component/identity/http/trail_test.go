package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/webauthn"
	"github.com/MemQL/Engine/core/id"
)

// trail_test.go -- what the node has decided to put on a trail is there, whether or
// not the sender still waits for the answer. A client that closes no more than its
// own sending side goes on reading, and for the node its request is over all the
// same. Each sender here hangs up right before the trail would be written.

// activity is the person's activity log as it is stored: what happened, why it was
// refused, and who they are.
func (e *exchanging) activity() []string {
	e.t.Helper()
	return e.recorded(`concat_ws(' ', payload->>'action', nullif(payload->>'failureReason', ''), payload->>'actorEmail', payload->>'actorRole')`,
		"v1:identity:authActivity")
}

// refusals is what the audit trail holds of the person that did not succeed, each
// with its reason.
func (e *exchanging) refusals() []string {
	e.t.Helper()
	return e.recorded(`concat_ws(' ', payload->>'action', payload->>'failureReason')`, "v1:identity:auditEvent", "blocked", "failure")
}

// recorded is a line for each event of the person's in a log, or for those of an
// outcome.
func (e *exchanging) recorded(line, log string, outcomes ...string) []string {
	e.t.Helper()
	var lines []string
	query := e.db.NewSelect().TableExpr(`"MemoryNodes"`).ColumnExpr(line).
		Where("concept = ?", log).Where("payload->>'actorUserId' = ?", e.person).OrderExpr(`"createdAt"`)
	if len(outcomes) > 0 {
		query = query.Where("payload->>'outcome' IN (?)", bun.In(outcomes))
	}
	require.NoError(e.t, query.Scan(context.Background(), &lines))
	return lines
}

// kept is a session that somebody holds and is about to refresh.
type kept struct {
	token   func(*exchanging) string // the first refresh token of a new session
	refresh func(e *exchanging, token string) sending
}

// renews makes a refresh by a client ready.
func (e *exchanging) renews(token, client string) sending {
	return e.posts(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {client}})
}

var keptSessions = map[string]kept{
	"a person's, in their browser": {(*exchanging).signInBrowser,
		func(e *exchanging, token string) sending {
			return e.browses("/auth/refresh", cookie(refreshCookieName, token))
		}},
	"a person's, with their client": {func(e *exchanging) string { return e.givenToThePerson(e.signIn()) },
		func(e *exchanging, token string) sending { return e.renews(token, boardClient.ClientId) }},
	"an assistant's": {func(e *exchanging) string { return e.given(e.exchange(e.code())).RefreshToken },
		func(e *exchanging, token string) sending { return e.renews(token, helperClient.ClientId) }},
}

// A copy of a refresh token is known by the digest that its refresh leaves on the
// activity log, and by nothing else. So the digest is there as soon as there is a
// new token, and the copy ends the session when it comes back.
func TestARefreshLeavesItsEvidenceThoughTheSenderHangsUp(t *testing.T) {
	for name, session := range keptSessions {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			token := session.token(e)
			rec := e.hangsUp(session.refresh(e, token), "after mutation rotateAuthSession(")
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			e.afterGrace()
			e = e.at(1)
			require.NotEqual(t, http.StatusOK, session.refresh(e, token)(context.Background()).Code)
			require.Equal(t, "reuse_detected", e.held()[0].RevokedReason)
			require.Equal(t, []string{"refresh_token_reuse_detected refresh_token_reuse"}, e.refusals())
		})
	}
}

// A refused refresh is on the log with the person whose session it is.
func TestARefusedRefreshIsOnTheLogThoughTheSenderHangsUp(t *testing.T) {
	for name, session := range keptSessions {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			token := session.token(e)
			endsElsewhere(t, e.nodes[1], e.held()[0].ID, "admin")
			person, err := e.nodes[1].Store.LookupUserById(asNode(), e.person)
			require.NoError(t, err)

			before := len(e.activity())
			e.hangsUp(session.refresh(e, token), "before query userByIdSystem(")
			require.Equal(t, []string{"session_refresh_blocked session_revoked " + person.PrimaryEmail + " " + person.Role}, e.activity()[before:])
		})
	}
}

// So is a refused sign-in on the trail, whatever it was made with.
func TestARefusedSignInIsOnTheTrailThoughTheSenderHangsUp(t *testing.T) {
	for name, tc := range map[string]struct {
		ready           func(*exchanging) sending
		moment, refusal string
	}{
		"with an assistant's code and not its verifier": {func(e *exchanging) sending {
			form := exchangeForm(e.code())
			form.Set("code_verifier", strings.Repeat("v", 43))
			return e.posts(form)
		}, "after query authCodeByCodeHash(", "auth_code_redemption_blocked pkce_failed"},
		"with a device's code that was used": {func(e *exchanging) sending {
			code := e.deviceCode()
			row, err := e.node.DeviceCodes.LookupByDeviceCodeHash(asNode(), devicecode.HashDeviceCode(code))
			require.NoError(e.t, err)
			require.NoError(e.t, e.node.DeviceCodes.Redeem(asNode(), row.ID, e.node.now()))
			return e.posts(url.Values{"grant_type": {DeviceGrantType}, "device_code": {code}, "client_id": {boardClient.ClientId}})
		}, "after mutation touchDeviceCodePoll(", "device_grant_replay already_redeemed"},
		"with a passkey, for a purpose that no page has": {func(e *exchanging) sending {
			ceremony, err := e.node.webauthnCeremonyFor(e.request("/auth/webauthn/login/begin", nil))
			require.NoError(e.t, err)
			challenge, err := ceremony.BeginLogin(webauthn.OAuthContext{Purpose: "later"})
			require.NoError(e.t, err)
			touch := e.touching(WebAuthnLoginBeginResponse{ChallengeId: challenge.ChallengeId, RequestOptions: challenge.Options})
			return func(ctx context.Context) *httptest.ResponseRecorder { return e.send(touch.WithContext(ctx)) }
		}, "after query passkeyByCredentialId(", "passkey_login_denied unknown_purpose"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			send := tc.ready(e)
			require.Empty(t, e.refusals())
			e.hangsUp(send, tc.moment)
			require.Equal(t, []string{tc.refusal}, e.refusals())
			require.Empty(t, e.held())
		})
	}
}

// What a person approves or ends on the two pages of their assistants is done once
// the node begins to write it, and is on the trail once and with nothing beside it.
// Their browser may be closed by then.
func TestAnApprovalAndAnEndingAreOnTheTrailThoughTheSenderHangsUp(t *testing.T) {
	inTheirAccount := func(e *exchanging) sending { return e.touchesFor(e.ask) }
	inOneTheyPicked := func(e *exchanging) sending {
		e.accounts = []identity.AccountChoice{acme, bolt}
		return e.asks("/authorize/approve", map[string]string{"ticket": e.ticket(e.connect()), "accountId": bolt.ID})
	}
	ofAConnection := func(e *exchanging) sending {
		e.given(e.exchange(e.code()))
		session := e.held()[0].ID
		e.ask = WebAuthnLoginBeginRequest{Purpose: "connections"}
		return e.asks("/connections/end", map[string]string{"ticket": e.ticket(e.connect()), "sessionId": session})
	}
	ofARequest := func(e *exchanging) sending {
		plain, _ := e.askedOfAnyone()
		return e.touchesFor(WebAuthnLoginBeginRequest{Purpose: "approve", Request: plain})
	}
	for name, tc := range map[string]struct {
		ready         func(*exchanging) sending
		moment, event string
	}{
		"an approval, before there is a code":             {inTheirAccount, "before mutation createAssistantAuthCode(", "assistant_connect_approved"},
		"an approval, once there is a code":               {inTheirAccount, "after mutation createAssistantAuthCode(", "assistant_connect_approved"},
		"one in a picked account, before there is a code": {inOneTheyPicked, "before mutation createAssistantAuthCode(", "assistant_connect_approved"},
		"a request approved, before it is written":        {ofARequest, "before mutation approveApprovalRequest(", "approval_given"},
		"a request approved, once it is written":          {ofARequest, "after mutation approveApprovalRequest(", "approval_given"},
		"an ending, as soon as it is asked for":           {ofAConnection, "before query connectTicketByHash(", "assistant_connection_ended"},
		"an ending, before it is written":                 {ofAConnection, "before mutation revokeAuthSession(", "assistant_connection_ended"},
		"an ending, once it is written":                   {ofAConnection, "after mutation revokeAuthSession(", "assistant_connection_ended"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			send := tc.ready(e)
			before := len(e.trail())
			rec := e.hangsUp(send, tc.moment)
			trail := e.trail()[before:]
			require.Len(t, trail, 1, "%q", trail)
			require.Equal(t, tc.event, strings.Fields(trail[0])[0])
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		})
	}
}

// askedOfAnyone is a request that a device makes, which waits for whoever touches: its plain id and
// the id of its row.
func (e *exchanging) askedOfAnyone() (plain, row string) {
	e.t.Helper()
	plain, row = "request-"+id.NewShortId(), id.NewShortId()
	require.NoError(e.t, e.node.Store.CreateApprovalRequest(asNode(), identity.ApprovalRequestRow{
		ID: row, RequestHash: identity.HashSessionToken(plain), Says: "Lend the Mac", Digest: identity.HashSessionToken("what is to be done"),
		Subject: "notices.noticeAnswer", ExpiresAt: e.clock.Add(identity.ApprovalRequestTTL)}))
	return plain, row
}

// So is a request that they declined, for which they touch nothing. It names nobody, and
// is found by the request.
func TestADeclinedRequestIsOnTheTrailThoughTheSenderHangsUp(t *testing.T) {
	for _, moment := range []string{"before query approvalRequestByHash(", "before mutation declineApprovalRequest(", "after mutation declineApprovalRequest("} {
		t.Run(moment, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			plain, row := e.askedOfAnyone()
			rec := e.hangsUp(e.asks("/approve/decline", map[string]string{"request": plain}), moment)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var trail []string
			require.NoError(t, e.db.NewRaw(`SELECT payload->>'action' FROM "MemoryNodes" WHERE concept='v1:identity:auditEvent' AND payload->>'targetId' LIKE '%' || ?`, row).
				Scan(context.Background(), &trail))
			require.Equal(t, []string{"approval_declined"}, trail)
			declined, err := e.nodes[1].Store.LookupApprovalRequestById(asNode(), row)
			require.NoError(t, err)
			require.Equal(t, identity.ApprovalRefused, declined.State)
		})
	}
}
