package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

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
	Roles            []string // the names of the roles that it brings, where places decide
}

// letterRow ends the id of a letter's row, which begins with its request's.
const letterRow = "-letter"

// LeaveInvitationLetter leaves a letter for the sign-in node. A request has one.
func (s *Store) LeaveInvitationLetter(ctx context.Context, request *ApprovalRequestRow, letter InvitationLetter) error {
	return s.leaveLink(ctx, request.ServesUntil(), sealedLink{Request: memqlengine.BareShortId(request.ID) + letterRow,
		ApprovalLink: letter.ApprovalLink, Invitation: letter.Invitation, Role: letter.Role, Roles: letter.Roles})
}

// How long MailInvitation waits: for a sign-in node to take the letter, which looks every two
// seconds, and then for it to say what became of it.
var letterWaits, letterIsSent = 10 * time.Second, 30 * time.Second

// staged-data: MUST-NOT-GATE -- an invitation is never staged, and this one was just made.
const invitationMailed = `SELECT COALESCE(payload->>'deliveryState', '') FROM "MemoryNodes" WHERE concept = 'v1:identity:invitation' AND id IN ($1, $2) ORDER BY "createdAt" DESC LIMIT 1`

// MailInvitation has a sign-in node email an invitation that nobody has approved on a page,
// and answers when it has gone. After an error nobody is to get the link: a letter that no
// node took is taken back first. The end of ctx does not stop this, because by then somebody
// may have the email.
func (s *Store) MailInvitation(ctx context.Context, letter InvitationLetter) error {
	if s == nil || s.DirectDB == nil || s.DirectDB() == nil {
		return errors.New("identity.store: mail invitation: no database handle")
	}
	ctx = context.WithoutCancel(ctx)
	invitation := memqlengine.BareShortId(letter.Invitation)
	id := invitation + letterRow
	if err := s.leaveLink(ctx, time.Now().Add(letterWaits+letterIsSent), sealedLink{Request: id,
		ApprovalLink: letter.ApprovalLink, Invitation: letter.Invitation, Role: letter.Role, Roles: letter.Roles}); err != nil {
		return err
	}
	said := func(within time.Duration) (state string) {
		for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			// What cannot be read now may be read the next time.
			if s.DirectDB().QueryRowContext(ctx, invitationMailed, invitation, "v1:identity:invitation:"+invitation).Scan(&state) == nil && (state == "sent" || state == "page") {
				return state // RecordInvitationMailed wrote it: a new invitation says not_attempted
			}
		}
		return ""
	}
	state := said(letterWaits)
	if state == "" {
		back, err := s.DirectDB().ExecContext(ctx, takeApprovalLink, approvalLinkConcept, id, approvalLinkConcept+":"+id)
		if err != nil {
			return fmt.Errorf("identity.store: mail invitation: %w", err)
		}
		if waited, err := back.RowsAffected(); err == nil && waited > 0 {
			return errors.New("identity.store: mail invitation: no sign-in node sends email")
		}
		state = said(letterIsSent)
	}
	if state != "sent" {
		return errors.New("identity.store: mail invitation: the email could not be sent")
	}
	return nil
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
			letters = append(letters, InvitationLetter{ApprovalLink: link.ApprovalLink, Invitation: link.Invitation, Role: link.Role, Roles: link.Roles})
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
