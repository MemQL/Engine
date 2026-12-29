package http

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/webauthn"
)

// POST /authorize/approve, and what the passkey routes do for an assistant
//
// A person connects an assistant by touching their passkey on the connect page
// (component/identity/web). webauthn_login.go begins and verifies the touch, as
// it does for any client. This file is what the touch then leads to: a one-time
// code for that assistant, in ONE of the person's accounts. A person in several
// picks one first. The passkey's answer is kept for them in a ticket, and the
// approve route trades the ticket for the code.
//
// AN APPROVAL IS NOT A SIGN-IN. The same touch signs a person in to any other
// client, and leaves them a browser session unless that client is a tool on their
// computer. Here it starts no session and sets no cookie, and the code is for a
// session of the assistant's own. So:
//
//   - THE PASSKEY IS THE ONLY WAY IN. A link in an email, an upstream sign-in,
//     a device code and a new passkey each prove something, but not that the
//     person read what this assistant asks for and agreed. Each of those routes
//     refuses an assistant (refusesAssistant).
//   - THE TOUCH COUNTS ONLY ON THE PAGE THAT SAID IT, which is stricter than a
//     sign-in is: see finishAssistantConnect.
//   - EVERY STEP ASKS AGAIN. The steps may land on different nodes, minutes
//     apart. What the settings no longer allow, or an account the person has
//     left since, is not approved, whatever an earlier step found. Nor is
//     anything for a person who was switched off since.
//
// Each approval is one event on the audit trail, assistant_connect_approved, and
// each refusal another, assistant_connect_refused, with its reason. Neither they
// nor the log name a ticket, a code, or the assistant's state and challenge.

// ticketToConnect is the purpose of a ticket that finishes an approval.
const ticketToConnect = "connect"

// assistantNeedsPasskey is what the log says of a request for an assistant on
// another way in.
const assistantNeedsPasskey = "an assistant is connected with a passkey, on the connect page only"

// AssistantApproveRequest is the JSON body for POST /authorize/approve: the
// ticket that login/finish gave, and the id of the account the person picked.
type AssistantApproveRequest struct {
	Ticket    string `json:"ticket"`
	AccountId string `json:"accountId"`
}

// approval is one person's answer to one assistant, as far as it has come.
type approval struct {
	asked      webauthn.OAuthContext // what the assistant asked for
	userId     string                // who answered, and
	identityId string                // with which passkey: both empty until the touch

	assistant string // the label the settings give the client
	frontDoor string // the reserved name of the front door it asked for; "" is the instance's own door
}

// connectRefusal is why a request of the connect page, or of the page of a
// person's connections, goes no further. The page is given the code and the
// audit trail the reason, which is the code unless it says more.
type connectRefusal struct {
	status       int
	code, reason string
	diagnosis    string         // for the log
	detail       map[string]any // for the event
	err          error          // set when the node failed, and nobody was refused
}

// isAssistant reports whether the settings call the client an assistant.
func (s *Server) isAssistant(clientId string) bool {
	_, ok := s.Cfg.AssistantClient(clientId)
	return ok
}

// refusesAssistant reports whether a request on another way in is for an
// assistant, and puts the refusal on the audit trail. The caller answers it with
// unauthorized_client, in the shape of its own route.
func (s *Server) refusesAssistant(r *http.Request, clientId string) bool {
	if !s.isAssistant(clientId) {
		return false
	}
	event := connectRefused(approval{asked: webauthn.OAuthContext{ClientId: clientId}})
	event.FailureReason, event.Detail = "passkey_only", map[string]any{"route": r.Method + " " + r.URL.Path}
	s.audit(r, event)
	return true
}

// admitAssistantBegin holds the request that begins an approval to what an
// assistant has to send. It answers the request itself when it does not admit it.
func (s *Server) admitAssistantBegin(w http.ResponseWriter, r *http.Request, asked webauthn.OAuthContext, firstParty bool) bool {
	a := approval{asked: asked}
	refused := s.checkAssistantRequest(r.Context(), &a)
	if firstParty {
		refused = &connectRefusal{status: http.StatusBadRequest, code: "ambiguous_ceremony",
			diagnosis: "firstParty is a sign-in for no client, and cannot be for an assistant"}
	}
	if refused != nil {
		s.refuseConnect(w, r, a, refused)
		return false
	}
	return true
}

// checkAssistantRequest holds what the assistant asked for to the settings of
// this moment, and fills in what they say of it.
func (s *Server) checkAssistantRequest(ctx context.Context, a *approval) *connectRefusal {
	client, ok := s.Cfg.AssistantClient(a.asked.ClientId)
	if !ok || !s.Cfg.AllowsRedirectURI(a.asked.ClientId, a.asked.RedirectURI) {
		return &connectRefusal{status: http.StatusBadRequest, code: "invalid_client",
			diagnosis: "the client is not a configured assistant, or redirect_uri is not registered for it"}
	}
	if a.asked.CodeChallenge == "" || a.asked.CodeChallengeMethod != "S256" {
		return &connectRefusal{status: http.StatusBadRequest, code: "challenge_required",
			diagnosis: "an assistant has to send a code challenge with the method S256"}
	}
	_, frontDoor, ok, err := s.Cfg.AssistantResource(ctx, s.doors(), a.asked.Resource)
	if err != nil {
		return doorsUnread(err)
	}
	if !ok {
		return &connectRefusal{status: http.StatusBadRequest, code: "invalid_target",
			diagnosis: "resource is not a door of this instance"}
	}
	a.assistant, a.frontDoor = client.Assistant, frontDoor
	return nil
}

// finishAssistantConnect is what handleWebAuthnLoginFinish does with a verified
// touch that was begun for an assistant. It answers with the way back to the
// assistant, or with a ticket when the person has an account to pick.
func (s *Server) finishAssistantConnect(w http.ResponseWriter, r *http.Request, store *webauthn.Store, asserted *webauthn.AssertedLogin) {
	ctx := r.Context()
	a := approval{asked: asserted.OAuth, userId: strings.TrimSpace(asserted.Row.UserId), identityId: asserted.Row.ID}
	if refused := s.checkAssistantRequest(ctx, &a); refused != nil {
		s.refuseConnect(w, r, a, refused)
		return
	}

	// THE TOUCH COUNTS ONLY ON THE CONNECT PAGE, the one place that told the
	// person who is asking and for what. That is the sign-in node's own page, on
	// the host where this door's people use their passkeys. The rule for a
	// sign-in (signInPageRefusal) lets the shell in as well, and a product's page
	// for a client of its own; both may prompt for a passkey, and neither shows
	// what this approves. The page is what the authenticator signed over: a
	// header would be what the sender typed.
	page := webauthn.SignInOrigin(s.Cfg.BaseURL, a.frontDoor)
	var refused *connectRefusal
	if webauthn.OnHost(page, r.Host) {
		// A front door may be on the issuer's own host. The pages for both doors are
		// drawn there then, at the one address a browser has for them. The settings
		// may write it another way: with a port, in capitals or with http.
		page, refused = s.signInPage(r)
	}
	if refused == nil {
		refused = touchedElsewhere(asserted, page)
	}
	if refused != nil {
		s.refuseConnect(w, r, a, refused)
		return
	}
	r, _, ok := s.personOfTouch(w, r, store, asserted)
	if !ok {
		return
	}
	ctx = r.Context()

	// Whoever was switched off is in no account either. They are told what is so,
	// and not that they are in none.
	answer := WebAuthnLoginFinishResponse{Success: true}
	var accounts []identity.AccountChoice
	refused = s.stillOnTheTeam(ctx, a.userId)
	if refused == nil {
		accounts, refused = s.accountsOf(ctx, a)
	}
	switch {
	case refused != nil:
	case len(accounts) == 1:
		answer.RedirectTo, refused = s.issueAssistantCode(r, a, accounts[0].ID)
	default:
		answer.Accounts = identity.ShownAccounts(accounts)
		answer.Person, answer.Ticket, refused = s.keepForPick(r, a)
	}
	if refused != nil {
		s.refuseConnect(w, r, a, refused)
		return
	}
	s.recordTouch(r, store, asserted, s.now())
	writeConnectAnswer(w, answer)
}

// touchedElsewhere refuses a touch that was not made on page, the origin of the
// one page that says what it is for. There may be no such page, "".
func touchedElsewhere(asserted *webauthn.AssertedLogin, page string) *connectRefusal {
	if page != "" && asserted.Origin == page {
		return nil
	}
	return &connectRefusal{status: http.StatusForbidden, code: "assistant_elsewhere",
		diagnosis: "the passkey was not touched on the sign-in node's own page for this",
		detail:    map[string]any{"page": asserted.Origin}}
}

// handleAssistantApprove finishes the approval a ticket stands for, in the
// account the person picked.
func (s *Server) handleAssistantApprove(w http.ResponseWriter, r *http.Request) {
	var body AssistantApproveRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	ticket, refused := s.presentedTicket(r, body.Ticket, ticketToConnect)
	a := approvalOf(ticket)
	redirectTo := ""
	if refused == nil {
		redirectTo, refused = s.approveIn(r, a, ticket.ID, body.AccountId)
	}
	if refused != nil {
		s.refuseConnect(w, r, a, refused)
		return
	}
	writeConnectAnswer(w, WebAuthnLoginFinishResponse{Success: true, RedirectTo: redirectTo})
}

// approveIn makes the code of a kept approval, in the account the person picked.
func (s *Server) approveIn(r *http.Request, a approval, ticketId, account string) (redirectTo string, refused *connectRefusal) {
	ctx := r.Context()
	if refused := s.checkAssistantRequest(ctx, &a); refused != nil {
		return "", refused
	}
	if refused := s.stillOnTheTeam(ctx, a.userId); refused != nil {
		return "", refused
	}
	accounts, refused := s.accountsOf(ctx, a)
	if refused != nil {
		return "", refused
	}
	if !slices.ContainsFunc(accounts, func(choice identity.AccountChoice) bool { return choice.ID == account }) {
		return "", notInAccount
	}
	// THE TICKET IS SPENT BEFORE THE CODE IS MADE, so of two requests with one
	// ticket at most one gets a code. A code that then cannot be written costs
	// the person another touch. The other order would cost them the "once".
	switch err := s.Store.ConsumeConnectTicket(ctx, ticketId); {
	case err == nil:
	case errors.Is(err, identity.ErrConnectTicketAlreadyConsumed):
		return "", ticketRefused("ticket_used")
	case errors.Is(err, identity.ErrConnectTicketExpired):
		return "", ticketRefused("ticket_expired")
	default:
		return "", connectFailed("persist_failed", "the ticket could not be used", err)
	}
	return s.issueAssistantCode(r, a, account)
}

var notInAccount = &connectRefusal{status: http.StatusForbidden, code: "not_in_account",
	diagnosis: "the person is not in the account the connection is for"}

// accountsOf is every account the person may approve this request for, now, and
// a refusal when there is none. Through the instance's own door that is each one
// they are in. A front door is one account's, so a connection through it is in
// that account or not at all.
//
// A LIST THAT CANNOT BE READ IS NOT AN EMPTY ONE. It fails the request.
func (s *Server) accountsOf(ctx context.Context, a approval) ([]identity.AccountChoice, *connectRefusal) {
	if s.Accounts == nil {
		return nil, connectFailed("lookup_failed", "the person's accounts cannot be read", errors.New("no list of accounts is wired"))
	}
	accounts, err := s.Accounts(ctx, a.userId)
	if err != nil {
		return nil, connectFailed("lookup_failed", "the person's accounts cannot be read", err)
	}
	if a.frontDoor == "" {
		if len(accounts) == 0 {
			return nil, &connectRefusal{status: http.StatusForbidden, code: "no_account", diagnosis: "the person is in no account"}
		}
		return accounts, nil
	}
	own, live := s.doors().LiveDoor(ctx, a.frontDoor)
	for _, account := range accounts {
		if live && account.ID == own {
			return []identity.AccountChoice{account}, nil
		}
	}
	return nil, notInAccount
}

// issueAssistantCode makes the code of an approval and returns the callback that
// takes it to the assistant. The code works once, within a minute, and is for
// this one account.
func (s *Server) issueAssistantCode(r *http.Request, a approval, account string) (redirectTo string, refused *connectRefusal) {
	failed := func(err error) (string, *connectRefusal) {
		return "", connectFailed("persist_failed", "the code could not be made", err)
	}
	plain, hash, err := newPasskeyAuthCode()
	if err != nil {
		return failed(err)
	}
	if redirectTo, err = s.buildClientCallback(a.asked.RedirectURI, plain, a.asked.State); err != nil {
		return failed(err)
	}
	codeId, err := identity.NewRandomId("")
	if err != nil {
		return failed(err)
	}
	r, cancel := toItsEnd(r)
	defer cancel()
	if err := s.Store.CreateAssistantAuthCode(r.Context(), identity.NewAssistantAuthCode{
		CodeId: codeId, CodeHash: hash,
		ClientId: a.asked.ClientId, RedirectURI: a.asked.RedirectURI, State: a.asked.State,
		CodeChallenge: a.asked.CodeChallenge, CodeChallengeMethod: a.asked.CodeChallengeMethod,
		UserId: a.userId, IdentityId: a.identityId, Account: account, Resource: a.asked.Resource,
		ExpiresAt: s.now().Add(authCodeTTL),
	}); err != nil {
		return failed(err)
	}
	s.audit(r, identity.AuditEvent{
		Category: identity.AuditCategoryAuth, Action: "assistant_connect_approved", Outcome: identity.AuditOutcomeSuccess,
		ActorUserId: a.userId, ActorIdentity: a.identityId, TargetType: "authCode", TargetId: codeId,
		Detail: map[string]any{"clientId": a.asked.ClientId, "assistant": a.assistant, "account": account, "resource": a.asked.Resource},
	})
	return redirectTo, nil
}

// keepForPick keeps an approval that has no account yet, and returns the ticket
// it is kept under with the name the page greets the person by. Nothing else is
// made: a person who leaves the page has connected nothing.
func (s *Server) keepForPick(r *http.Request, a approval) (person, ticket string, refused *connectRefusal) {
	row, err := s.Store.LookupUserById(r.Context(), a.userId)
	if err == nil && row == nil {
		err = errors.New("no active person has the id")
	}
	if err != nil {
		return "", "", connectFailed("lookup_failed", "the person cannot be read", err)
	}
	ticket, refused = s.newTicket(r, identity.ConnectTicketRow{
		Purpose:  ticketToConnect,
		ClientId: a.asked.ClientId, RedirectURI: a.asked.RedirectURI, State: a.asked.State,
		CodeChallenge: a.asked.CodeChallenge, CodeChallengeMethod: a.asked.CodeChallengeMethod, Resource: a.asked.Resource,
		UserId: a.userId, IdentityId: a.identityId,
	})
	return personName(row), ticket, refused
}

// personName is what a page calls a person: their display name, or the best
// that their row has instead.
func personName(row *identity.UserRow) string {
	for _, name := range []string{row.DisplayName, row.FirstName + " " + row.LastName, row.PrimaryEmail} {
		if name = identity.ShownName(name); name != "" {
			return name
		}
	}
	return ""
}

// admitTicketRequest holds a request that brings a ticket to what the passkey's
// own requests are held to: it is a further step of the same act, on the same
// budget for each address. It reads the request's JSON into body, and answers
// the request itself when it does not admit it.
func (s *Server) admitTicketRequest(w http.ResponseWriter, r *http.Request, body any) bool {
	return s.admitPageRequest(w, r, passkeyLoginLimiter(s), body)
}

// admitPageRequest is admitTicketRequest on a budget of its own.
func (s *Server) admitPageRequest(w http.ResponseWriter, r *http.Request, budget *abuse.IPRateLimiter, body any) bool {
	if !s.requireSecureRequest(w, r) {
		return false
	}
	if s.Store == nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "server", "identity engine not wired")
		return false
	}
	if allowed, retryAfter := budget.Allow(clientIP(r)); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.writeCodedError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests of the sign-in pages from this address")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasskeyLoginBody)).Decode(body); err != nil {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// signInPage is the origin of the sign-in node's own pages on the host a
// request came to: an account's live front door, or else the issuer. While the front
// doors cannot be read, a host that would be one's is not taken for the issuer.
func (s *Server) signInPage(r *http.Request) (page string, refused *connectRefusal) {
	issuer := webauthn.SignInOrigin(s.Cfg.BaseURL, "")
	reservedName, err := s.doors().NameAt(r.Context(), r.Host)
	switch {
	case reservedName != "":
		return webauthn.SignInOrigin(s.Cfg.BaseURL, reservedName), nil
	case err != nil && !webauthn.OnHost(issuer, r.Host):
		return "", doorsUnread(err)
	}
	return issuer, nil
}

// newTicket writes the row of a new ticket and returns the ticket, which only
// the page gets.
//
// A TICKET WORKS ON THE SIGN-IN HOST IT WAS MADE ON. It begins with the origin
// of that host's pages. The digest that finds its row covers those words too, so
// nobody can put another origin there.
func (s *Server) newTicket(r *http.Request, row identity.ConnectTicketRow) (ticket string, refused *connectRefusal) {
	page, refused := s.signInPage(r)
	if refused != nil {
		return "", refused
	}
	secret := randToken()
	id, err := identity.NewRandomId("")
	if err == nil && secret == "" {
		err = errors.New("no random value")
	}
	if err == nil {
		ticket = page + "#" + secret
		row.ID, row.TicketHash, row.ExpiresAt = id, identity.HashSessionToken(ticket), s.now().Add(identity.ConnectTicketTTL)
		err = s.Store.CreateConnectTicket(r.Context(), row)
	}
	if err != nil {
		return "", connectFailed("persist_failed", "the ticket could not be made", err)
	}
	return ticket, nil
}

// presentedTicket is the ticket a page sent, when it is for this purpose and
// this host and still works. A ticket that does not is refused, and comes along
// if there is one, for what it says of the person.
//
// The page is told the same of every ticket that does not work: which it was is
// on the audit trail.
func (s *Server) presentedTicket(r *http.Request, plain, purpose string) (*identity.ConnectTicketRow, *connectRefusal) {
	ticket, err := s.Store.LookupConnectTicket(r.Context(), identity.HashSessionToken(plain))
	page, unread := s.signInPage(r)
	switch {
	case err != nil:
		return nil, connectFailed("lookup_failed", "the ticket cannot be read", err)
	case ticket == nil:
		return nil, ticketRefused("ticket_unknown")
	case ticket.Purpose != purpose:
		return ticket, ticketRefused("ticket_of_another_page")
	case unread != nil:
		return ticket, unread
	case !strings.HasPrefix(plain, page+"#"):
		return ticket, ticketRefused("ticket_of_another_host")
	case !ticket.ConsumedAt.IsZero():
		return ticket, ticketRefused("ticket_used")
	case !s.now().Before(ticket.ExpiresAt):
		return ticket, ticketRefused("ticket_expired")
	}
	return ticket, nil
}

// approvalOf is the approval a ticket stands for, and an empty one for no ticket.
func approvalOf(ticket *identity.ConnectTicketRow) approval {
	if ticket == nil {
		return approval{}
	}
	return approval{
		asked: webauthn.OAuthContext{
			ClientId: ticket.ClientId, RedirectURI: ticket.RedirectURI, State: ticket.State,
			CodeChallenge: ticket.CodeChallenge, CodeChallengeMethod: ticket.CodeChallengeMethod, Resource: ticket.Resource,
		},
		userId: ticket.UserId, identityId: ticket.IdentityId,
	}
}

func ticketRefused(reason string) *connectRefusal {
	return &connectRefusal{status: http.StatusBadRequest, code: "invalid_ticket", reason: reason,
		diagnosis: "the ticket is not one that works here now"}
}

// connectFailed is a refusal that is the node's own failure. What the store did not write
// because the passkey, or the person's access, had ended by then is none: the page is told
// what refuseEndedTouch tells one.
func connectFailed(code, diagnosis string, err error) *connectRefusal {
	if errors.Is(err, identity.ErrAccessEnded) {
		status, code := passkeyLoginErrorCode(webauthn.ErrCredentialRevoked)
		return &connectRefusal{status: status, code: code, reason: "access_ended", diagnosis: diagnosis + ": the passkey has ended"}
	}
	return &connectRefusal{status: http.StatusInternalServerError, code: code, diagnosis: diagnosis, err: err}
}

// doorsUnread is that failure when nobody can say whether an address or a host is a
// live front door's, because the list of them cannot be read.
func doorsUnread(err error) *connectRefusal {
	return connectFailed("lookup_failed", "the accounts' front doors cannot be read", err)
}

// refuseConnect answers a request that gets no code, and writes why.
func (s *Server) refuseConnect(w http.ResponseWriter, r *http.Request, a approval, refused *connectRefusal) {
	s.refuse(w, r, refused, connectRefused(a), "client_id", a.asked.ClientId)
}

// connectRefused is the event of an approval that was refused, all but why.
func connectRefused(a approval) identity.AuditEvent {
	return identity.AuditEvent{
		Category: identity.AuditCategoryAuth, Action: "assistant_connect_refused", Outcome: identity.AuditOutcomeBlocked,
		ActorUserId: a.userId, ActorIdentity: a.identityId, TargetType: "oauthClient", TargetId: a.asked.ClientId,
	}
}

// refuse answers a request with a refusal, and writes why: to the log with
// attrs, and to the audit trail as event, which says who asked and for what.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, refused *connectRefusal, event identity.AuditEvent, attrs ...any) {
	event.FailureReason = cmp.Or(refused.reason, refused.code)
	if event.Detail == nil {
		event.Detail = refused.detail
	} else {
		maps.Copy(event.Detail, refused.detail)
	}
	attrs = append(attrs, "reason", event.FailureReason)
	if refused.err != nil {
		event.Outcome, attrs = identity.AuditOutcomeFailure, append(attrs, "error", refused.err.Error())
	}
	s.audit(r, event)
	s.writeCodedError(w, r, refused.status, refused.code, refused.diagnosis, attrs...)
}

// writeConnectAnswer sends what the page needs to go on after a touch, for an
// assistant, a tool or a web app. It may hold a code or a ticket, so no cache keeps it.
func writeConnectAnswer(w http.ResponseWriter, answer WebAuthnLoginFinishResponse) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, answer)
}
