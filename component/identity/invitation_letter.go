package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// invitation_letter.go -- an invitation on its way to whom it is for. The node that makes an
// invitation sends no email, and the sign-in node does. So the link waits for that node as
// the one for the page of the approval does (approval_link.go): sealed, in a row of its own
// that whoever reads it deletes first, and that goes when the time of its request is over.
// The two are apart, so the page has its link whether or not the email arrives.

// InvitationLetter is an invitation to send: the link and whom it is for, which invitation
// it opens, and the role that it gives.
type InvitationLetter struct {
	ApprovalLink
	Invitation, Role string
}

// letterRow ends the id of a letter's row, which begins with its request's.
const letterRow = "-letter"

// LeaveInvitationLetter leaves a letter for the sign-in node. A request has one.
func (s *Store) LeaveInvitationLetter(ctx context.Context, request *ApprovalRequestRow, letter InvitationLetter) error {
	return s.leaveLink(ctx, request, sealedLink{Request: memqlengine.BareShortId(request.ID) + letterRow,
		ApprovalLink: letter.ApprovalLink, Invitation: letter.Invitation, Role: letter.Role})
}

// staged-data: MUST-NOT-GATE -- for readApprovalLink's reason.
const waitingLetters = `SELECT id FROM "MemoryNodes" WHERE concept = $1 AND id LIKE '%' || $2 AND (payload->>'expiresAt')::timestamptz > now() LIMIT 20`

// TakeInvitationLetters reads the letters that wait and deletes them. Of any number of
// nodes one gets each. A letter that this node cannot open stays for one that can, and is
// in the error, which may come with letters.
func (s *Store) TakeInvitationLetters(ctx context.Context) ([]InvitationLetter, error) {
	if s == nil || s.DirectDB == nil || s.DirectDB() == nil {
		return nil, errors.New("identity.store: read invitation letters: no database handle")
	}
	rows, err := s.DirectDB().QueryContext(ctx, waitingLetters, approvalLinkConcept, letterRow)
	if err != nil {
		return nil, fmt.Errorf("identity.store: read invitation letters: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("identity.store: read invitation letters: %w", err)
		}
		ids = append(ids, memqlengine.BareShortId(id))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("identity.store: read invitation letters: %w", err)
	}
	var letters []InvitationLetter
	var unread error
	for _, id := range ids {
		link, err := s.takeLink(ctx, id)
		if err != nil {
			unread = errors.Join(unread, err)
		} else if link != nil {
			letters = append(letters, InvitationLetter{ApprovalLink: link.ApprovalLink, Invitation: link.Invitation, Role: link.Role})
		}
	}
	return letters, unread
}

// RecordInvitationMailed writes on an invitation what became of its letter. One that did not
// go is still on the page of the approval.
func (s *Store) RecordInvitationMailed(ctx context.Context, invitation string, sent bool) error {
	if s == nil || s.Engine == nil {
		return errNoEngine
	}
	state, failure := "sent", ""
	if !sent {
		state, failure = "page", "the email could not be sent"
	}
	var b strings.Builder
	b.WriteString(`mutation recordUserInvitationDelivery(`)
	writeKVString(&b, "invitationId", invitation, true)
	writeKVString(&b, "deliveryState", state, false)
	writeKVString(&b, "deliveryError", failure, false)
	b.WriteString(`)`)
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ContextWithSystemActor(ctx)), b.String()); err != nil {
		return fmt.Errorf("identity.store: record invitation mailed: %w", err)
	}
	return nil
}
