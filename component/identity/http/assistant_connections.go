package http

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// POST /connections/end, and what a touch begun for a person's connections
// leads to
//
// assistant_connect.go is how an assistant comes to act for a person. This is
// how it stops, on the page at /connections (component/identity/web): the person
// touches their passkey, is shown what their assistants hold, and ends any of
// it. Nothing here needs the assistant's help. So:
//
//   - NOTHING THE BROWSER SENDS SAYS WHOSE CONNECTIONS THESE ARE. The touch
//     does, and after it the ticket, whose row names the person it was made for.
//     What the browser sends picks one among theirs.
//   - IT IS NO SIGN-IN. The touch makes no code, starts no session and sets no
//     cookie. It counts only on the node's own page of the host that was asked,
//     as an approval's does.
//   - EVERY REQUEST ASKS AGAIN whether the person is active and what they hold.
//     A ticket ends as many connections as they like for its five minutes, and
//     none once they are switched off.
//
// Each connection a person ends is one event on the audit trail,
// assistant_connection_ended, and each refusal another,
// assistant_connections_refused, with its reason. Neither they nor the log name
// a ticket.

// forConnections is the purpose of a touch, and of the ticket it leaves, that
// shows a person their connections and lets them end one.
const forConnections = "connections"

// ConnectionView is one connection, as its person is shown it.
type ConnectionView struct {
	ID        string `json:"id"`                  // the session's id
	Assistant string `json:"assistant"`           // the name the person approved it under, else its label
	Account   string `json:"account"`             // the account's name, or its id when it is not known
	AccountID string `json:"accountId,omitempty"` // set when the name of another account of the person looks the same
	Door      string `json:"door"`                // the host of the address it works at
	Since     string `json:"since"`               // when the person connected it, RFC 3339
	LastUsed  string `json:"lastUsed"`            // when it last got an access token, RFC 3339; the first is from Since
}

// EndConnectionRequest is the JSON body for POST /connections/end: the ticket
// that login/finish gave, and the id of the connection to end.
type EndConnectionRequest struct {
	Ticket    string `json:"ticket"`
	SessionId string `json:"sessionId"`
}

// finishConnections is what handleWebAuthnLoginFinish does with a verified touch
// that was begun for connections. It answers with the person's, and with the
// ticket that ends one.
func (s *Server) finishConnections(w http.ResponseWriter, r *http.Request, store *webauthn.Store, asserted *webauthn.AssertedLogin) {
	s.finishForPage(w, r, store, asserted, s.refuseConnections,
		func(ctx context.Context, by identity.ConnectTicketRow, answer *WebAuthnLoginFinishResponse) (refused *connectRefusal) {
			answer.Connections, refused = s.connectionsOf(ctx, by.UserId)
			return refused
		})
}

// finishForPage answers a verified touch that opened a page on which a person ends something
// of theirs: with what shows fills in, and with the ticket for what the page asks next. refuse
// answers when there is nothing to show.
func (s *Server) finishForPage(w http.ResponseWriter, r *http.Request, store *webauthn.Store, asserted *webauthn.AssertedLogin,
	refuse func(http.ResponseWriter, *http.Request, identity.ConnectTicketRow, *connectRefusal),
	shows func(context.Context, identity.ConnectTicketRow, *WebAuthnLoginFinishResponse) *connectRefusal) {
	by := identity.ConnectTicketRow{Purpose: asserted.OAuth.Purpose, UserId: asserted.Row.UserId, IdentityId: asserted.Row.ID}
	page, refused := s.signInPage(r)
	if refused == nil {
		refused = touchedElsewhere(asserted, page)
	}
	if refused != nil {
		refuse(w, r, by, refused)
		return
	}
	var ok bool
	if r, by.UserId, ok = s.personOfTouch(w, r, store, asserted); !ok {
		return
	}
	answer := WebAuthnLoginFinishResponse{Success: true}
	refused = s.stillActive(r.Context(), by.UserId)
	if refused == nil {
		refused = shows(r.Context(), by, &answer)
	}
	if refused == nil {
		answer.Ticket, refused = s.newTicket(r, by)
	}
	if refused != nil {
		refuse(w, r, by, refused)
		return
	}
	s.recordTouch(r, store, asserted, s.now())
	writeConnectAnswer(w, answer)
}

// handleEndConnection ends one connection of a ticket's person, and answers with
// the ones that are left.
func (s *Server) handleEndConnection(w http.ResponseWriter, r *http.Request) {
	var body EndConnectionRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	// The person may close the page right after they pressed "End". The connection ends
	// all the same.
	r, cancel := toItsEnd(r)
	defer cancel()
	ticket, refused := s.presentedTicket(r, body.Ticket, forConnections)
	if ticket == nil {
		ticket = &identity.ConnectTicketRow{}
	}
	answer := WebAuthnLoginFinishResponse{Success: true}
	if refused == nil {
		refused = s.stillActive(r.Context(), ticket.UserId)
	}
	if refused == nil {
		refused = s.endConnection(r, *ticket, body.SessionId)
	}
	if refused == nil {
		answer.Connections, refused = s.connectionsOf(r.Context(), ticket.UserId)
	}
	if refused != nil {
		s.refuseConnections(w, r, *ticket, refused)
		return
	}
	writeConnectAnswer(w, answer)
}

// endConnection ends a connection for the person of a ticket, if it is theirs.
func (s *Server) endConnection(r *http.Request, by identity.ConnectTicketRow, sessionId string) *connectRefusal {
	session, err := s.Store.LookupAuthSessionById(r.Context(), sessionId)
	switch {
	case err != nil:
		return connectFailed("lookup_failed", "the connection cannot be read", err)
	case session == nil:
		return noConnection("session_unknown", nil)
	case memqlengine.BareShortId(session.UserId) != memqlengine.BareShortId(by.UserId):
		return noConnection("session_of_another", session)
	case session.Source != "assistant":
		return noConnection("session_of_no_assistant", session)
	}
	ended, err := s.Store.RevokeOwnAuthSession(r.Context(), session.ID, by.UserId, "user_action")
	if err != nil {
		return connectFailed("persist_failed", "the connection could not be ended", err)
	}
	if !ended {
		// Somebody else ended it, before this request or at the same moment. The
		// person gets what they asked for, and the trail no second ending.
		return nil
	}
	s.audit(r, identity.AuditEvent{
		Category: identity.AuditCategoryAuth, Action: "assistant_connection_ended", Outcome: identity.AuditOutcomeSuccess,
		ActorUserId: by.UserId, ActorIdentity: by.IdentityId, TargetType: "session", TargetId: session.ID,
		Detail: map[string]any{"clientId": session.ClientId, "assistant": session.Assistant, "account": session.Account, "resource": session.Resource},
	})
	return nil
}

// noConnection refuses to end what is no connection of the person's. The page is
// told the same of a session nobody has, of somebody else's and of a sign-in:
// which it was is on the audit trail.
func noConnection(reason string, session *identity.AuthSessionRow) *connectRefusal {
	refused := &connectRefusal{status: http.StatusNotFound, code: "unknown_connection", reason: reason,
		diagnosis: "the session is no connection of this person's"}
	if session != nil {
		refused.detail = map[string]any{"sessionId": session.ID}
	}
	return refused
}

// stillActive refuses a person who was switched off. Their passkey still signs,
// and a ticket from before is still in its five minutes.
func (s *Server) stillActive(ctx context.Context, person string) *connectRefusal {
	active, _, err := s.Store.PersonStanding(ctx, person)
	switch {
	case err != nil:
		return connectFailed("lookup_failed", "the person cannot be read", err)
	case !active:
		return personInactive()
	}
	return nil
}

// stillOnTheTeam refuses a person who was switched off, and one who has no place here. Nobody
// approves anything in the organization from outside it. What they have they still end.
func (s *Server) stillOnTheTeam(ctx context.Context, person string) *connectRefusal {
	if refused := s.stillActive(ctx, person); refused != nil {
		return refused
	}
	switch err := memqlengine.PersonHasAPlace(ctx, person); {
	case errors.Is(err, memqlengine.ErrNoPlace):
		return &connectRefusal{status: http.StatusForbidden, code: memqlengine.ErrNoPlace.Code, diagnosis: "the person has no place in the organization"}
	case err != nil:
		return connectFailed("lookup_failed", "the person's place cannot be read", err)
	}
	return nil
}

func personInactive() *connectRefusal {
	return &connectRefusal{status: http.StatusForbidden, code: "person_inactive", diagnosis: "the person is not active"}
}

// connectionsOf is what the person's assistants hold now, the latest connected
// first.
//
// A LIST THAT CANNOT BE READ IS NOT AN EMPTY ONE, which would say that nothing
// can act for the person. It fails the request. A name that cannot be read does
// not: the person has to be able to end a connection all the same.
func (s *Server) connectionsOf(ctx context.Context, person string) ([]ConnectionView, *connectRefusal) {
	sessions, err := s.Store.ListAssistantSessions(ctx, person)
	if err != nil {
		return nil, connectFailed("lookup_failed", "the person's connections cannot be read", err)
	}
	accounts := s.shownAccounts(ctx, person)
	views := []ConnectionView{} // and not nil, which would leave the list out of the answer
	for _, session := range sessions {
		view := ConnectionView{
			ID:        memqlengine.BareShortId(session.ID),
			Assistant: cmp.Or(identity.ShownName(session.ClientLabel), session.Assistant),
			Account:   session.Account,
			Since:     timeShown(session.FirstAuthAt),
			LastUsed:  timeShown(session.LastRefreshedAt),
		}
		if account := accounts[session.Account]; account.Name != "" {
			view.Account = account.Name
			if account.Alike {
				view.AccountID = account.ID
			}
		}
		if door, err := url.Parse(session.Resource); err == nil {
			view.Door = door.Host
		}
		views = append(views, view)
	}
	return views, nil
}

// shownAccounts is each of the person's accounts, by its id.
func (s *Server) shownAccounts(ctx context.Context, person string) map[string]identity.AccountChoice {
	shown := map[string]identity.AccountChoice{}
	if s.Accounts == nil {
		return shown
	}
	accounts, err := s.Accounts(ctx, person)
	if err != nil {
		s.logErr("connections: shown without the names of their accounts", err)
	}
	for _, account := range identity.ShownAccounts(accounts) {
		shown[account.ID] = account
	}
	return shown
}

// timeShown is a time as the page gets it.
func timeShown(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// refuseConnections answers a request that is shown no connections, and writes
// why.
func (s *Server) refuseConnections(w http.ResponseWriter, r *http.Request, by identity.ConnectTicketRow, refused *connectRefusal) {
	s.refuse(w, r, refused, identity.AuditEvent{
		Category: identity.AuditCategoryAuth, Action: "assistant_connections_refused", Outcome: identity.AuditOutcomeBlocked,
		ActorUserId: by.UserId, ActorIdentity: by.IdentityId, TargetType: "user", TargetId: by.UserId,
	})
}
