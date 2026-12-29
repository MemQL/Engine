package http

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// POST /approve/decline and /approve/link, and what a touch begun for a request leads to
//
// Before an app does something that a person has to have read, it asks them, and
// they answer on this node's page at /approve (component/identity/web). They
// approve with a touch of their passkey, which webauthn_login.go begins and
// verifies, or they decline. Who asked then takes the answer, on another node
// (app/approvals.go), and does it. So:
//
//   - A TOUCH ANSWERS THE ONE REQUEST IT WAS BEGUN FOR. Begin finds the request
//     by the id in the page's address and keeps its row on the challenge. Finish
//     goes by that, and by nothing the browser says then.
//   - IT IS FOR WHOM IT ASKS. A request that an assistant made is approved by
//     that assistant's person and nobody else. One that a device made asks
//     whoever touches, and says afterwards who that was.
//   - WHOEVER CAME BY AN INVITATION'S LINK APPROVES NO DEVICE until they have shown their
//     address (component/memql, address_not_shown.go): what a device gets for it may have
//     no end. Only the touch says who they are. They are told then what helps, and the
//     request waits on. What their assistant asks they approve.
//   - THE DEVICE IS IN FRONT OF WHOEVER TOUCHES. A device's request has six digits,
//     which the device shows and the page does not. The person types them, and Begin
//     makes no challenge before they are right. So a page that somebody was sent for a
//     device they do not see leads to nothing. After five wrong tries the request is
//     over (identity.Store, TryApprovalNumber).
//   - IT IS NO SIGN-IN. The touch makes no code, starts no session and sets no
//     cookie. It counts only on the node's own page of the host that was asked,
//     which is the one that showed what is to be done.
//   - A LINK THAT THE CHANGE LEAVES IS FOR THE BROWSER OF THE TOUCH. The link of an
//     invitation, say, lets its holder in, so the assistant that asked for it never
//     gets it (component/identity, approval_link.go). Finish hands the page a random
//     value, whose digest is on the row with the approval. The page asks with it, and
//     the link is given out once. Whoever else has the page's address gets nothing.
//   - DECLINING TAKES NO PASSKEY. Whoever has the page's address can do it, and
//     nothing happens then.
//
// Each approval is one event on the audit trail, approval_given, each request
// that is declined another, approval_declined, each link that was read a third,
// approval_link_read, and each refusal to answer a fourth, approval_refused, with its
// reason. Neither they nor the log name the id of a request, or repeat what it says.

// forApproval is the purpose of a touch that approves a request.
const forApproval = "approve"

// DeclineRequest is the JSON body for POST /approve/decline: the id in the
// address of the page.
type DeclineRequest struct {
	Request string `json:"request"`
}

// approver is who touched a passkey for a request, and with which. Both are empty
// until somebody has.
type approver struct{ userId, identityId string }

// requestToAnswer is a request that was just read, when it still waits for an
// answer. One that does not is refused, and comes along if there is one, for the
// audit trail. The page is told the same of each, and draws itself anew to say
// which it was.
func (s *Server) requestToAnswer(asked *identity.ApprovalRequestRow, err error) (*identity.ApprovalRequestRow, *connectRefusal) {
	switch {
	case err != nil:
		return nil, connectFailed("lookup_failed", "the request cannot be read", err)
	case asked == nil:
		return nil, requestEnded("request_unknown")
	}
	if state := asked.StateAt(s.now()); asked.OutOfTries() {
		return asked, requestEnded(outOfTries)
	} else if state != identity.ApprovalWaiting {
		return asked, requestEnded("request_" + state)
	}
	return asked, nil
}

// outOfTries is why a request is over whose number was typed wrong too often.
const outOfTries = "number_wrong_too_often"

func requestEnded(reason string) *connectRefusal {
	return &connectRefusal{status: http.StatusConflict, code: "approval_ended", reason: reason,
		diagnosis: "the request does not wait for an answer"}
}

// sixDigits is what a device shows. Anything else is no try at its number, because it
// could never be right.
var sixDigits = regexp.MustCompile(`\A[0-9]{6}\z`)

// typedNumber compares what the person typed with the number of the request, if it has
// one. Its two refusals say nothing of the number, and neither does the log.
func (s *Server) typedNumber(r *http.Request, asked *identity.ApprovalRequestRow, typed string) (refused *connectRefusal, again bool) {
	if asked.Number == "" {
		return nil, false
	}
	if !sixDigits.MatchString(typed) {
		return &connectRefusal{status: http.StatusBadRequest, code: "number_missing",
			diagnosis: "six digits have to come with a touch for a device's request"}, false
	}
	switch right, err := s.Store.TryApprovalNumber(r.Context(), asked, s.now(), typed); {
	case errors.Is(err, identity.ErrApprovalRequestMoved):
		return nil, true
	case err != nil:
		return connectFailed("persist_failed", "the try at the number could not be counted", err), false
	case right:
		return nil, false
	case asked.WrongNumbers+1 >= identity.ApprovalNumberTries:
		return requestEnded(outOfTries), false
	}
	return &connectRefusal{status: http.StatusForbidden, code: "number_wrong",
		diagnosis: "the digits are not those that the device shows"}, false
}

// admitApprovalBegin finds the request that a touch is to answer, by the id its page
// has, and holds what was typed to its number. It answers the request itself when there
// is none that waits, or the number is wrong.
func (s *Server) admitApprovalBegin(w http.ResponseWriter, r *http.Request, plain, typed string) (oauth webauthn.OAuthContext, ok bool) {
	var asked *identity.ApprovalRequestRow
	var refused *connectRefusal
	// Another try at the same moment was counted before this one: then it is read again
	// what is left to try. Each of those changed the request, and it ends at the fifth.
	for again := true; again; {
		asked, refused = s.requestToAnswer(s.Store.LookupApprovalRequest(r.Context(), identity.HashSessionToken(plain)))
		again = false
		if refused == nil {
			refused, again = s.typedNumber(r, asked, typed)
		}
	}
	if refused != nil {
		s.refuseApproval(w, r, asked, approver{}, refused)
		return webauthn.OAuthContext{}, false
	}
	return webauthn.OAuthContext{Purpose: forApproval, Request: asked.ID}, true
}

// finishApproval is what handleWebAuthnLoginFinish does with a verified touch that was
// begun for a request.
func (s *Server) finishApproval(w http.ResponseWriter, r *http.Request, store *webauthn.Store, asserted *webauthn.AssertedLogin) {
	by := approver{userId: asserted.Row.UserId, identityId: asserted.Row.ID}
	asked, refused := s.requestToAnswer(s.Store.LookupApprovalRequestById(r.Context(), asserted.OAuth.Request))
	page := ""
	if refused == nil {
		page, refused = s.signInPage(r)
	}
	if refused == nil {
		refused = touchedElsewhere(asserted, page)
	}
	if refused != nil {
		s.refuseApproval(w, r, asked, by, refused)
		return
	}
	var ok bool
	if r, by.userId, ok = s.personOfTouch(w, r, store, asserted); !ok {
		return
	}
	refused = s.stillOnTheTeam(r.Context(), by.userId)
	if refused == nil && asked.OfAnAssistant() && memqlengine.BareShortId(asked.UserId) != memqlengine.BareShortId(by.userId) {
		// Neither the answer nor the log says whose it is.
		refused = &connectRefusal{status: http.StatusForbidden, code: "request_of_another",
			diagnosis: "the request is for another person to approve"}
	}
	key := ""
	if asked.OfAnAssistant() {
		key = rand.Text() // 130 random bits
	}
	if refused == nil {
		refused = s.approveRequest(r, asked, by, key)
	}
	if refused != nil {
		s.refuseApproval(w, r, asked, by, refused)
		return
	}
	s.recordTouch(r, store, asserted, s.now())
	writeConnectAnswer(w, WebAuthnLoginFinishResponse{Success: true, Approved: true, LinkKey: key})
}

// approveRequest writes the approval of a request, as it was read, and puts it on the
// audit trail. Of two that arrive together one is refused. key is what the browser of
// the touch reads a link with, or "" for none.
func (s *Server) approveRequest(r *http.Request, asked *identity.ApprovalRequestRow, by approver, key string) *connectRefusal {
	r, cancel := toItsEnd(r)
	defer cancel()
	readerHash := ""
	if key != "" {
		readerHash = identity.HashSessionToken(key)
	}
	if err := s.Store.ApproveApprovalRequest(r.Context(), asked, s.now(), by.userId, by.identityId, readerHash); err != nil {
		return requestNotMoved(err)
	}
	s.audit(r, approvalEvent("approval_given", identity.AuditOutcomeSuccess, asked, by))
	return nil
}

// handleDecline declines the request whose page asks for it.
func (s *Server) handleDecline(w http.ResponseWriter, r *http.Request) {
	var body DeclineRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	// The person may close the page right after they pressed "Decline".
	r, cancel := toItsEnd(r)
	defer cancel()
	asked, refused := s.requestToAnswer(s.Store.LookupApprovalRequest(r.Context(), identity.HashSessionToken(body.Request)))
	if refused == nil {
		if err := s.Store.DeclineApprovalRequest(r.Context(), asked, s.now()); err != nil {
			refused = requestNotMoved(err)
		}
	}
	if refused != nil {
		s.refuseApproval(w, r, asked, approver{}, refused)
		return
	}
	s.audit(r, approvalEvent("approval_declined", identity.AuditOutcomeSuccess, asked, approver{}))
	writeConnectAnswer(w, WebAuthnLoginFinishResponse{Success: true})
}

// approvalLinksPerHour is how often one address may ask for a link. A page asks some 150
// times when it waits for the whole time of its request.
const approvalLinksPerHour = 3600

// LinkRequest is the JSON body for POST /approve/link: the id in the address of the page,
// and what the page got when the request was approved.
type LinkRequest struct {
	Request string `json:"request"`
	Key     string `json:"key"`
}

// LinkResponse is the answer: the link, or none while the change that may leave one has
// not run.
type LinkResponse struct {
	Success bool                   `json:"success"`
	Link    *identity.ApprovalLink `json:"link,omitempty"`
}

// handleApprovalLink gives the page of an approved request the link that the change left,
// once. A page that may not have it is told what one is told whose request has ended.
// Only a link that was read is on the audit trail: the page asks every few seconds.
func (s *Server) handleApprovalLink(w http.ResponseWriter, r *http.Request) {
	s.approvalLinkLimiterOnce.Do(func() { s.approvalLinkLimiter = abuse.NewIPRateLimiter(approvalLinksPerHour, s.Logger) })
	var body LinkRequest
	if !s.admitPageRequest(w, r, s.approvalLinkLimiter, &body) {
		return
	}
	asked, err := s.Store.LookupApprovalRequest(r.Context(), identity.HashSessionToken(body.Request))
	var link *identity.ApprovalLink
	if err == nil && mayReadLink(asked, body.Key, s.now()) {
		link, err = s.Store.TakeApprovalLink(r.Context(), asked)
	} else if err == nil {
		s.writeCodedError(w, r, http.StatusConflict, "approval_ended", "no link is to be read here, or not any more")
		return
	}
	if err != nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "lookup_failed", "whether there is a link cannot be read", "error", err.Error())
		return
	}
	if link != nil {
		r, cancel := toItsEnd(r)
		defer cancel()
		s.audit(r, approvalEvent("approval_link_read", identity.AuditOutcomeSuccess, asked, approver{userId: asked.ApprovedBy, identityId: asked.IdentityId}))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, LinkResponse{Success: true, Link: link})
}

// mayReadLink is whether a page with this key may ask for the link of a request now: it is
// the page where the request was approved, and a change can still leave one.
func mayReadLink(asked *identity.ApprovalRequestRow, key string, now time.Time) bool {
	return asked != nil && asked.MayLeaveLink(now) &&
		subtle.ConstantTimeCompare([]byte(identity.HashSessionToken(key)), []byte(asked.ReaderHash)) == 1
}

// requestNotMoved is why an answer to a request was not written.
func requestNotMoved(err error) *connectRefusal {
	if errors.Is(err, identity.ErrApprovalRequestMoved) {
		return requestEnded("request_answered_meanwhile")
	}
	if refusal := memqlengine.ErrOwnAddressNotShown; errors.Is(err, refusal) {
		return &connectRefusal{status: http.StatusForbidden, code: refusal.Code, diagnosis: refusal.Sentence}
	}
	return connectFailed("persist_failed", "the answer to the request could not be written", err)
}

// approvalEvent is the event of what became of a request, or of a try at one. It names
// the row, and not the id that opens it.
func approvalEvent(action string, outcome identity.AuditOutcome, asked *identity.ApprovalRequestRow, by approver) identity.AuditEvent {
	event := identity.AuditEvent{
		Category: identity.AuditCategoryAuth, Action: action, Outcome: outcome,
		ActorUserId: by.userId, ActorIdentity: by.identityId, TargetType: "approvalRequest",
	}
	if asked == nil {
		return event
	}
	event.TargetId, event.Detail = asked.ID, map[string]any{"subject": asked.Subject}
	if asked.OfAnAssistant() {
		event.Detail["assistant"], event.Detail["account"] = asked.Assistant, asked.Account
	}
	return event
}

// refuseApproval answers a request to approve or to decline that changes nothing, and
// writes why.
func (s *Server) refuseApproval(w http.ResponseWriter, r *http.Request, asked *identity.ApprovalRequestRow, by approver, refused *connectRefusal) {
	s.refuse(w, r, refused, approvalEvent("approval_refused", identity.AuditOutcomeBlocked, asked, by))
}
