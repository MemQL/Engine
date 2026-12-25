package http

import (
	"context"
	"errors"
	"net/http"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/invitation"
)

// POST /invitation/accept: "Accept" on the page that the link of an invitation opens
// (component/identity/web, invitation.go).
//
// THE CODE OF THE LINK IS ALL THAT IS ASKED FOR, because its person has nothing here yet.
// Every rule of an invitation is asked where it is accepted (component/identity/invitation,
// page.go). It signs nobody in. The page gets the code of an enrolment, with which its
// person adds their first passkey through the routes that every enrolment uses.

// Invitations accepts an invitation by the code in its link (invitation.Page).
type Invitations interface {
	Accept(ctx context.Context, code, sourceIP string) (invitation.AcceptResult, error)
}

// acceptedPerHour is how often one network address may accept one: as often as it can add a
// passkey, which takes two requests. So nobody is let in whom the same hour keeps from
// their passkey.
func acceptedPerHour() int { return max(passkeyRegisterPerHour()/2, 1) }

// AcceptInvitationRequest is the JSON body for POST /invitation/accept.
type AcceptInvitationRequest struct {
	Code string `json:"code"`
}

// AcceptInvitationResponse is what the page goes on with. The code is good for the first
// passkey of the person whom the link let in, and for a quarter of an hour. Until they have
// one, accepting again gives another code.
type AcceptInvitationResponse struct {
	Success       bool   `json:"success"`
	EnrolmentCode string `json:"enrolmentCode"`
	Email         string `json:"email"`
}

// invitationHandler lets the person in whom a code invites. Every code that lets nobody in
// gets one answer, and the trail has the reason and the invitation.
func (s *Server) invitationHandler() http.HandlerFunc {
	limiter := abuse.NewIPRateLimiter(acceptedPerHour(), s.Logger)
	return func(w http.ResponseWriter, r *http.Request) {
		var body AcceptInvitationRequest
		if !s.admitPageRequest(w, r, limiter, &body) {
			return
		}
		// The person may close the page right after they pressed "Accept".
		r, cancel := toItsEnd(r)
		defer cancel()
		accepted, err := s.Invitations.Accept(r.Context(), body.Code, clientIP(r))
		if err != nil {
			refused, invitationId := connectFailed("lookup_failed", "the invitation could not be accepted", err), ""
			var over *invitation.Refused
			if errors.As(err, &over) {
				invitationId = over.InvitationId
				refused = &connectRefusal{status: http.StatusNotFound, code: "invitation_over", reason: over.Reason, diagnosis: "the link lets nobody in"}
			}
			s.refuse(w, r, refused, identity.AuditEvent{Category: identity.AuditCategoryIdentity, Action: "invitation_refused",
				Outcome: identity.AuditOutcomeBlocked, TargetType: "invitation", TargetId: invitationId})
			return
		}
		action := "user_registered"
		if accepted.Again {
			action = "invitation_gone_on_with"
		}
		s.audit(r, identity.AuditEvent{Category: identity.AuditCategoryIdentity, Action: action, Outcome: identity.AuditOutcomeSuccess,
			TargetType: "user", TargetId: accepted.UserId, TargetEmail: accepted.Email,
			Detail: map[string]any{"invitationId": accepted.InvitationId, "by": "invitation_page"}})
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, AcceptInvitationResponse{Success: true, EnrolmentCode: accepted.EnrolmentCode, Email: accepted.Email})
	}
}
