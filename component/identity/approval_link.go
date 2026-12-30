package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/secret"
)

// approval_link.go -- the one link that an approved change may leave for the person who
// approved it. An assistant asks for an invitation, say. The invitation's link lets its
// holder in, so the assistant must not get it, and the answer to the assistant does not
// have it. The person gets it on the page where they touched their passkey, in the
// browser that they touched it in (component/identity/http, approvals.go).
//
// While it waits it is sealed with the key of the instance's secrets
// (component/secret), in a row of its own. It is not on the request's row: the table
// keeps every version of a row, and this one has to be gone. Whoever reads it deletes it
// first, and one statement deletes it, so it is read once. One that nobody read goes when
// the time of its request is over (ApprovalServesAfter).
//
// Nothing here is ever put into an error or a log.

const approvalLinkConcept = "v1:identity:approvalLink"

// ApprovalLink is a link, the address of whom it is for, and until when it works.
type ApprovalLink struct {
	URL   string    `json:"url"`
	For   string    `json:"for"`
	Until time.Time `json:"until"`
}

// sealedLink is what is sealed: the link, and the request that it was left for. So a row
// that somebody moved is not read as another request's.
type sealedLink struct {
	Request string `json:"request"`
	ApprovalLink
	// The rest is on a letter alone (InvitationLetter).
	Invitation string   `json:"invitation,omitempty"`
	Role       string   `json:"role,omitempty"`
	Roles      []string `json:"roles,omitempty"`
}

// UseApprovalRequest marks an approval that was given out as used by the change that
// leaves a link, EXACTLY ONCE, as TakeApprovalRequest does. One approval lets one
// person in, however often it is run.
func (s *Store) UseApprovalRequest(ctx context.Context, read *ApprovalRequestRow, now time.Time) error {
	if !read.UsedAt.IsZero() || !now.Before(read.ServesUntil()) {
		return ErrApprovalRequestMoved
	}
	return s.moveApprovalRequest(ctx, read, now, ApprovalTaken, `mutation useApprovalRequest(requestId: `+dslJSONString(read.ID)+`)`)
}

// CanLeaveApprovalLink says why no link can be left on this node, for whoever has to know
// before they make one.
func (s *Store) CanLeaveApprovalLink() error {
	if s == nil || s.Engine == nil {
		return errNoEngine
	}
	_, _, err := secret.Encrypt("a link")
	return err
}

// LeaveApprovalLink leaves a link for whoever approved a request. A request has one.
func (s *Store) LeaveApprovalLink(ctx context.Context, request *ApprovalRequestRow, link ApprovalLink) error {
	return s.leaveLink(ctx, request.ServesUntil(), sealedLink{Request: memqlengine.BareShortId(request.ID), ApprovalLink: link})
}

// leaveLink seals a link into the row that its Request names, until a time.
func (s *Store) leaveLink(ctx context.Context, until time.Time, link sealedLink) error {
	if s == nil || s.Engine == nil {
		return errNoEngine
	}
	id := link.Request
	open, err := json.Marshal(link)
	if err != nil {
		return errors.New("identity.store: leave approval link: it cannot be encoded")
	}
	// The second answer is the end of what is sealed, which is for telling two keys apart.
	sealed, _, err := secret.Encrypt(string(open))
	if err != nil {
		return fmt.Errorf("identity.store: leave approval link: %w", err)
	}
	var b strings.Builder
	b.WriteString(`mutation createApprovalLink(`)
	writeKVString(&b, "linkId", id, true)
	writeKVString(&b, "sealed", sealed, false)
	writeKVString(&b, "expiresAt", until.UTC().Format(time.RFC3339Nano), false)
	b.WriteString(`)`)
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), b.String()); err != nil {
		return fmt.Errorf("identity.store: leave approval link: %w", err)
	}
	return nil
}

// staged-data: MUST-NOT-GATE -- nothing stages a link, and one that a gate left out
// would stay for good.
const readApprovalLink = `SELECT payload->>'sealed' FROM "MemoryNodes" WHERE concept = $1 AND id IN ($2, $3) LIMIT 1`

// staged-data: MUST-NOT-GATE -- for readApprovalLink's reason.
const takeApprovalLink = `DELETE FROM "MemoryNodes" WHERE concept = $1 AND id IN ($2, $3)`

// TakeApprovalLink reads the link of a request and deletes it, or answers nil when there
// is none: not yet, or not any more. Of any number of callers one gets it: the one that
// deleted it. A node that cannot open it, because it has another key, leaves it to one
// that can. Who may read it, and until when, is for the caller to have asked.
func (s *Store) TakeApprovalLink(ctx context.Context, request *ApprovalRequestRow) (*ApprovalLink, error) {
	link, err := s.takeLink(ctx, memqlengine.BareShortId(request.ID))
	if link == nil {
		return nil, err
	}
	return &link.ApprovalLink, nil
}

func (s *Store) takeLink(ctx context.Context, id string) (*sealedLink, error) {
	if s == nil || s.DirectDB == nil || s.DirectDB() == nil {
		return nil, errors.New("identity.store: read approval link: no database handle")
	}
	var sealed string
	err := s.DirectDB().QueryRowContext(ctx, readApprovalLink, approvalLinkConcept, id, approvalLinkConcept+":"+id).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("identity.store: read approval link: %w", err)
	}
	open, err := secret.Decrypt(sealed)
	if err != nil {
		return nil, fmt.Errorf("identity.store: read approval link: %w", err)
	}
	var link sealedLink
	if json.Unmarshal([]byte(open), &link) != nil || link.Request != id {
		return nil, errors.New("identity.store: read approval link: it is not one of this request")
	}
	taken, err := database.ChangeOldRows(ctx, s.DirectDB(), takeApprovalLink, approvalLinkConcept, id, approvalLinkConcept+":"+id)
	if err != nil {
		return nil, fmt.Errorf("identity.store: read approval link: %w", err)
	}
	if taken == 0 {
		return nil, nil
	}
	return &link, nil
}

// staged-data: MUST-NOT-GATE -- for readApprovalLink's reason.
const deleteEndedApprovalLinks = `DELETE FROM "MemoryNodes" WHERE concept = $1 AND (payload->>'expiresAt')::timestamptz <= $2`

// SweepApprovalLinks deletes the links whose time is over by now, and returns how many. Any
// number of nodes may sweep at once.
func (s *Store) SweepApprovalLinks(ctx context.Context, now time.Time) (int64, error) {
	if s == nil || s.DirectDB == nil || s.DirectDB() == nil {
		return 0, errors.New("identity.store: sweep approval links: no database handle")
	}
	deleted, err := database.ChangeOldRows(ctx, s.DirectDB(), deleteEndedApprovalLinks, approvalLinkConcept, now)
	if err != nil {
		return 0, fmt.Errorf("identity.store: sweep approval links: %w", err)
	}
	return deleted, nil
}
