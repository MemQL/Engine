package http

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/refresh"
)

// POST /oauth/token, for an assistant's code
//
// A person approved one assistant in one of their accounts, and the assistant
// got a code for that (assistant_connect.go). This file is what it gets for the
// code: a session of its own. Its tokens are good at one address, in that one
// account, and a refresh gives the same again (component/identity/refresh).
//
// IT NEVER GETS THE PERSON'S OWN SESSION. issueSessionForUser makes those, and
// leaves the browser a cookie. A code with anything of an assistant about it
// comes here instead (handleToken), and one that is not good is refused. Nothing
// here goes on to the person's session, and nothing here sets a cookie.
//
// EVERY PART OF THE APPROVAL IS ASKED AGAIN. It may be a minute old, and another
// node may have taken it. What the settings no longer allow gives no session, and
// neither does an account the person has left. All of it is asked before the code
// is used up, so a request that was wrong, or that this node could not answer,
// does not cost the person their approval.
//
// ONCE THE CODE IS BEING USED UP THE EXCHANGE GOES TO ITS END, whether or not the
// client still waits for it. The code is gone by then, and a connection may have
// ended to make room. The session is written whole, in one write, and what
// happened is on the trail.
//
// Each refusal is one event on the audit trail, with the client, its label and
// the reason. The client reads invalid_grant, whatever the reason was. Only a
// request that names another address than the code's reads invalid_target.
// A failure of this node is neither: an assistant that reads invalid_grant throws
// its connection away.

// connection is what a good code stands for.
type connection struct {
	code    *identity.AuthCodeRow
	client  identity.RegisteredClient
	person  *identity.UserRow
	account identity.AccountChoice
}

// exchangeAssistantCode answers a code that is an assistant's, or that an
// assistant presents.
func (s *Server) exchangeAssistantCode(w http.ResponseWriter, r *http.Request, body *tokenRequest, code *identity.AuthCodeRow) {
	made, refused := s.connectionOf(r.Context(), body, code)
	var answer tokenResponse
	if refused == nil {
		rest, cancel := toItsEnd(r.WithContext(identity.ContextWithPersonAsRead(r.Context(), made.person, nil)))
		defer cancel()
		r = rest
		answer, refused = s.startConnection(r, made)
	}
	if refused != nil {
		s.refuseExchange(w, r, body, code, refused)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

// connectionOf holds the request to the code, and the code to what is so now.
func (s *Server) connectionOf(ctx context.Context, body *tokenRequest, code *identity.AuthCodeRow) (*connection, *connectRefusal) {
	client, assistant := s.Cfg.AssistantClient(code.ClientId)
	switch {
	case !s.now().Before(code.ExpiresAt):
		return nil, codeRefused("code_expired", "auth code has expired")
	case !code.ConsumedAt.IsZero():
		return nil, codeUsed
	case !constantTimeEq(code.ClientId, body.ClientId):
		return nil, codeRefused("client_mismatch", "auth code does not match client_id")
	case !constantTimeEq(code.RedirectURI, body.RedirectURI):
		return nil, codeRefused("callback_mismatch", "auth code does not match redirect_uri")
	case !assistant:
		// Its callback was held to the settings before (handleToken): the one that
		// came with the request, which is the code's.
		return nil, codeRefused("invalid_client", "the settings do not name the client as an assistant")
	case verifyPKCE(code.CodeChallenge, code.CodeChallengeMethod, body.CodeVerifier) != nil:
		return nil, codeRefused("pkce_failed", "PKCE verification failed")
	case code.Account == "" || code.Resource == "":
		// Only an approval writes a code with both. An assistant's code without
		// them was made some other way, and nobody agreed to a connection.
		return nil, codeRefused("no_approval", "the auth code names no account or no address, so no approval made it")
	case body.Resource != "" && body.Resource != code.Resource:
		return nil, &connectRefusal{status: http.StatusBadRequest, code: "invalid_target", reason: "other_resource",
			diagnosis: "resource is not the address the auth code is for"}
	}
	switch open, err := s.Cfg.AssistantDoorOpen(ctx, s.doors(), code.Resource, code.Account); {
	case err != nil:
		return nil, exchangeFailed("the live front doors cannot be read", err)
	case !open:
		return nil, codeRefused("invalid_target", "the address the auth code is for is no door of its account now")
	}
	person, err := s.Store.LookupUserById(ctx, code.UserId)
	if err != nil {
		return nil, exchangeFailed("the person cannot be read", err)
	}
	if person == nil || !person.Active {
		return nil, codeRefused("person_inactive", "the person is not active")
	}
	accounts, refused := s.accountsOf(ctx, approval{userId: code.UserId})
	if refused != nil && refused.err != nil {
		return nil, exchangeFailed(refused.diagnosis, refused.err)
	}
	if refused != nil {
		return nil, codeRefused(refused.code, refused.diagnosis)
	}
	at := slices.IndexFunc(accounts, func(account identity.AccountChoice) bool { return account.ID == code.Account })
	if at < 0 {
		return nil, codeRefused(notInAccount.code, notInAccount.diagnosis)
	}
	return &connection{code: code, client: client, person: person, account: accounts[at]}, nil
}

// startConnection uses the code up and makes its session. No token leaves this
// node before the session is written and held to the client's limit.
func (s *Server) startConnection(r *http.Request, c *connection) (tokenResponse, *connectRefusal) {
	ctx, now, live := r.Context(), s.now(), s.effectiveTokenSettings(r.Context())
	failed := func(diagnosis string, err error) (tokenResponse, *connectRefusal) {
		return tokenResponse{}, exchangeFailed(diagnosis, err)
	}

	// What needs no store is made while the code still works.
	sessionId, err := identity.NewRandomId("")
	if err != nil {
		return failed("no session id could be made", err)
	}
	refreshToken, refreshHash, err := refresh.NewRefreshToken()
	if err != nil {
		return failed("no refresh token could be made", err)
	}
	accessToken, ends, err := s.Issuer.IssueAssistantAccessToken(identity.AssistantIssueInput{
		UserId: c.code.UserId, Email: c.person.PrimaryEmail, Name: c.person.DisplayName, Role: c.person.Role,
		RevocationEpoch: c.person.RevocationEpoch, SessionId: sessionId,
		Door: c.code.Resource, Assistant: c.client.Assistant, Account: c.account.ID, AccountName: c.account.Name,
		TTLOverride: live.AccessTokenTTL,
	}, now)
	if err != nil {
		return failed("no access token could be made", err)
	}

	// THE CODE IS USED UP BEFORE THERE IS A SESSION, so of any number of requests
	// with it one gets a session. When that then cannot be written, the person
	// connects again.
	if err := s.Store.ConsumeAuthCode(ctx, c.code, clientIP(r)); errors.Is(err, identity.ErrAuthCodeAlreadyConsumed) {
		return tokenResponse{}, codeUsed
	} else if err != nil {
		return failed("the auth code could not be used", err)
	}

	// The name the person approved it under, as the connect page showed it.
	name := cmp.Or(strings.TrimSpace(c.client.Name), c.client.Assistant)
	replaced, err := s.Store.CreateAssistantSession(ctx, c.client.MaxActiveSessions, identity.NewAuthSession{
		SessionId: sessionId, Subject: c.code.UserId, UserId: c.code.UserId, IdentityId: c.code.IdentityId,
		TokenHash: hashCode(accessToken), RefreshTokenHash: refreshHash, ExpiresAt: now.Add(live.RefreshTokenTTL).Format(time.RFC3339Nano),
		ClientId: c.client.ClientId, ClientLabel: name, Assistant: c.client.Assistant,
		Account: c.account.ID, Resource: c.code.Resource,
	})
	// What it ended to make room has ended, also when the new one then could not
	// be written.
	for _, ended := range replaced {
		detail := map[string]any{"clientId": c.client.ClientId, "assistant": c.client.Assistant}
		if err == nil {
			detail["replacedBy"] = sessionId
		}
		s.audit(r, identity.AuditEvent{
			Category: identity.AuditCategoryAuth, Action: "assistant_connection_replaced", Outcome: identity.AuditOutcomeSuccess,
			ActorUserId: c.code.UserId, TargetType: "session", TargetId: ended, Detail: detail,
		})
	}
	if err != nil {
		return failed("the session could not be written", err)
	}

	s.audit(r, identity.AuditEvent{
		Category: identity.AuditCategoryAuth, Action: "session_created", Outcome: identity.AuditOutcomeSuccess,
		ActorUserId: c.code.UserId, ActorIdentity: c.code.IdentityId, TargetType: "session", TargetId: sessionId,
		Detail: map[string]any{
			"clientId": c.client.ClientId, "assistant": c.client.Assistant, "source": "assistant",
			"account": c.account.ID, "resource": c.code.Resource, "refreshTokenIssued": true,
		},
	})
	// Told as of any new session, with the assistant's name where a sign-in has
	// its browser. The terms are not recorded as accepted again (createSessionRow):
	// a person accepts them by signing in, and this is no sign-in.
	s.notifyNewSession(r, newSessionNotice{
		SessionId: sessionId, UserId: c.code.UserId, Email: c.person.PrimaryEmail, Source: "assistant", ClientLabel: name, At: now,
	})
	return tokenResponse{
		AccessToken: accessToken, TokenType: "Bearer", ExpiresIn: int(ends.Sub(now) / time.Second), RefreshToken: refreshToken,
	}, nil
}

// codeRefused is a code that gives no session. The reason is for the trail.
func codeRefused(reason, diagnosis string) *connectRefusal {
	return &connectRefusal{status: http.StatusBadRequest, code: "invalid_grant", reason: reason, diagnosis: diagnosis}
}

var codeUsed = codeRefused("code_replay", "auth code has already been used")

// exchangeFailed is this node's own failure, which refuses nobody. A code whose passkey has
// ended is over (connectFailed).
func exchangeFailed(diagnosis string, err error) *connectRefusal {
	if errors.Is(err, identity.ErrAccessEnded) {
		return codeRefused("access_ended", diagnosis+": the passkey that approved it has ended")
	}
	return connectFailed("internal_error", diagnosis, err)
}

// refuseExchange answers a request that gets no session, and writes why.
func (s *Server) refuseExchange(w http.ResponseWriter, r *http.Request, body *tokenRequest, code *identity.AuthCodeRow, refused *connectRefusal) {
	if refused.err != nil {
		s.writeJSONError(w, r, refused.status, refused.code, refused.diagnosis,
			"event", "assistant_token_failed", "client_id", code.ClientId, "error", refused.err.Error())
		return
	}
	client, _ := s.Cfg.AssistantClient(code.ClientId)
	detail := map[string]any{"clientId": code.ClientId, "assistant": client.Assistant}
	if body.ClientId != code.ClientId {
		detail["presentedBy"] = body.ClientId
	}
	action := "auth_code_redemption_blocked"
	if refused == codeUsed {
		action = "auth_code_replay"
	}
	s.audit(r, identity.AuditEvent{
		Category: identity.AuditCategoryAuth, Action: action, Outcome: identity.AuditOutcomeBlocked, FailureReason: refused.reason,
		ActorUserId: code.UserId, TargetType: "authCode", TargetId: code.ID, Detail: detail,
	})
	s.writeJSONError(w, r, refused.status, refused.code, refused.diagnosis, "client_id", code.ClientId, "reason", refused.reason)
}

// assistantDetail is what an event says of the client that asked when it is an
// assistant, for a refusal that comes before there is a code to name. It is nil
// for any other client.
func (s *Server) assistantDetail(clientId string) map[string]any {
	client, ok := s.Cfg.AssistantClient(clientId)
	if !ok {
		return nil
	}
	return map[string]any{"clientId": client.ClientId, "assistant": client.Assistant}
}
