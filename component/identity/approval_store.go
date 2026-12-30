package identity

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// approval_store.go -- the rows of what a person is asked to approve with their
// passkey: a request waits, is approved or declined on a page of the sign-in
// node, and an approval is taken once by who asked (app/approvals.go).
//
// Neither side is a caller with rows of their own: the page starts no session,
// and an app asks and takes in the node's name. So nothing here is scoped to an
// actor, every construct behind this file is @serverOnly, and every call of one
// stamps internal origin.
//
// The plain id of a request opens its page and takes its approval. A row holds
// its SHA-256 digest, and a request with the id in clear is refused before it is
// written.

// ApprovalRequestTTL is how long a request lives, answered or not.
const ApprovalRequestTTL = 10 * time.Minute

// ApprovalServesAfter is how long past its ten minutes an approval still serves, when it
// was taken in time: until then the change it is for can use it and leave a link, and the
// person can read that. An approval may be taken in the last second. The change starts
// within a minute of that (app.Approvals.With) and takes less than one, and a minute is
// left for the page to find the link and show it.
const ApprovalServesAfter = memqlengine.ApprovalServesAfter

// ApprovalRequestKept is how long the row of a request is kept. Until then the
// page can still say what became of it.
const ApprovalRequestKept = 24 * time.Hour

const approvalRequestConcept = "v1:identity:approvalRequest"

// The states of a request (ApprovalRequestRow.StateAt).
const (
	ApprovalWaiting = "waiting"  // nobody has answered
	ApprovalGiven   = "approved" // a person approved it, and nobody took that yet
	ApprovalRefused = "declined" // a person declined it
	ApprovalTaken   = "taken"    // the approval was given out, once
	ApprovalExpired = "expired"  // its time was over before it was declined or taken: no row says this
)

// ApprovalNumberTries is how often the number of a device can be typed wrong before its
// request is over (TryApprovalNumber).
const ApprovalNumberTries = 5

// ErrApprovalRequestMoved means that a request is not, or no longer, in the
// state that the change needs: it was answered or taken before, by another call
// at the same moment, or it has expired. For TryApprovalNumber it may also be that
// another try was counted at the same moment.
var ErrApprovalRequestMoved = errors.New("identity.store: the approval request is no longer in the state it was read in")

// ApprovalRequestRow projects a v1:identity:approvalRequest row.
type ApprovalRequestRow struct {
	ID, RequestHash string
	// Says and Details are what the person reads, Digest is what exactly is to
	// be done, Subject the task that asks, and Number the six digits that a
	// device shows, which the person types. No page and no answer holds them.
	Says                    string
	Details                 []string
	Digest, Subject, Number string
	// Of an assistant's request: what the person knows the assistant as, who
	// they are, and the one session and account that take the approval. All are
	// empty when a device asks.
	Assistant, UserId, SessionId, Account string
	AccountName                           string // what that account is called
	State                                 string
	ApprovedBy, IdentityId                string // who approved it, with which passkey
	// ReaderHash is the SHA-256 digest of the value that the browser they approved it in
	// has, and UsedAt when the approval was used by a change that leaves a link
	// (approval_link.go).
	ReaderHash   string
	UsedAt       time.Time
	WrongNumbers int // how often the number was typed wrong
	ExpiresAt    time.Time

	// version is the version of the row that was read, which a change is fenced on.
	version time.Time
}

// OfAnAssistant is whether an assistant asks, for one person. A device's request
// is approved by whoever touches.
func (r *ApprovalRequestRow) OfAnAssistant() bool { return r.UserId != "" }

// ServesUntil is until when an approval that was taken serves what was approved.
func (r *ApprovalRequestRow) ServesUntil() time.Time { return r.ExpiresAt.Add(ApprovalServesAfter) }

// MayLeaveLink is whether the change that was approved can still leave a link for the
// person. A device's never does: whoever touched for it is no assistant's person.
func (r *ApprovalRequestRow) MayLeaveLink(now time.Time) bool {
	state := r.StateAt(now)
	return r.OfAnAssistant() && (state == ApprovalGiven || state == ApprovalTaken && now.Before(r.ServesUntil()))
}

// OutOfTries is whether the number was typed wrong so often that the request is over.
func (r *ApprovalRequestRow) OutOfTries() bool { return r.WrongNumbers >= ApprovalNumberTries }

// StateAt is what has become of the request by now: the state its row says, or
// ApprovalExpired when its time was over before it came to an end. One that was
// declined or taken stays that. One whose number was typed wrong too often counts as
// declined, for the page and for who asked.
func (r *ApprovalRequestRow) StateAt(now time.Time) string {
	if r.State == ApprovalWaiting && r.OutOfTries() {
		return ApprovalRefused
	}
	if (r.State == ApprovalWaiting || r.State == ApprovalGiven) && !now.Before(r.ExpiresAt) {
		return ApprovalExpired
	}
	return r.State
}

// CreateApprovalRequest writes a new request, which waits. Its State and who
// approved it are not read.
//
// A request names the assistant, its person, its session and its account, or
// none of them. With one of them missing, anybody could approve for somebody
// else's assistant, or any session could take what one of them asked for.
func (s *Store) CreateApprovalRequest(ctx context.Context, row ApprovalRequestRow) error {
	if s == nil || s.Engine == nil {
		return errNoEngine
	}
	required := []rowPart{{"ID", row.ID}, {"Says", row.Says}, {"Subject", row.Subject}}
	if row.Assistant+row.UserId+row.SessionId+row.Account != "" {
		required = append(required, rowPart{"Assistant", row.Assistant}, rowPart{"UserId", row.UserId},
			rowPart{"SessionId", row.SessionId}, rowPart{"Account", row.Account})
	}
	if err := checkAssistantRow("approval request", row.RequestHash, row.ExpiresAt, required...); err != nil {
		return err
	}
	if !digestPattern.MatchString(row.Digest) {
		return errors.New("identity.store: approval request: Digest is not a SHA-256 hex digest")
	}
	details := row.Details
	if details == nil {
		details = []string{}
	}
	lines, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("identity.store: approval request: encode details: %w", err)
	}
	var b strings.Builder
	b.WriteString(`mutation createApprovalRequest(`)
	writeKVString(&b, "requestId", row.ID, true)
	writeKVString(&b, "requestHash", row.RequestHash, false)
	writeKVString(&b, "says", row.Says, false)
	b.WriteString(`,details: ` + string(lines))
	writeKVString(&b, "digest", row.Digest, false)
	writeKVString(&b, "subject", row.Subject, false)
	writeKVString(&b, "number", row.Number, false)
	writeKVString(&b, "assistant", row.Assistant, false)
	writeKVString(&b, "userId", row.UserId, false)
	writeKVString(&b, "sessionId", row.SessionId, false)
	writeKVString(&b, "account", row.Account, false)
	writeKVString(&b, "accountName", row.AccountName, false)
	writeKVString(&b, "expiresAt", row.ExpiresAt.UTC().Format(time.RFC3339Nano), false)
	b.WriteString(`)`)
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), b.String()); err != nil {
		return fmt.Errorf("identity.store: create approval request: %w", err)
	}
	return nil
}

// LookupApprovalRequest returns the request whose plain id has the given hash, or
// nil if none has. It returns one that was answered, taken or has expired too, so
// the caller goes by its StateAt.
func (s *Store) LookupApprovalRequest(ctx context.Context, requestHash string) (*ApprovalRequestRow, error) {
	return s.readApprovalRequest(ctx, `query approvalRequestByHash(requestHash: `+dslJSONString(requestHash)+`)`)
}

// LookupApprovalRequestById is LookupApprovalRequest by the id of the row, which a
// passkey's challenge holds. No id is no request's.
func (s *Store) LookupApprovalRequestById(ctx context.Context, id string) (*ApprovalRequestRow, error) {
	if id == "" {
		return nil, nil
	}
	return s.readApprovalRequest(ctx, `query approvalRequestById(requestId: `+dslJSONString(id)+`)`)
}

// readApprovalRequest reads one request, fresh, or nil when there is none, for
// readConnectTicket's reasons.
func (s *Store) readApprovalRequest(ctx context.Context, query string) (*ApprovalRequestRow, error) {
	nodes, err := s.executeAndExtractInternal(memqlengine.ContextWithFreshRead(ctx), query)
	if err != nil {
		return nil, fmt.Errorf("identity.store: lookup approval request: %w", err)
	}
	if len(nodes) == 0 {
		return nil, nil
	}
	return approvalRequestRowFromNode(nodes[0]), nil
}

// TryApprovalNumber compares what a person typed with the number of a waiting request,
// and says whether it was right. A wrong one is counted on the row, and the last of
// ApprovalNumberTries ends the request.
//
// A RIGHT ONE IS WRITTEN AS WELL, with the count as it was. So every try is a change of
// the row as it was read, and of any number at once each is compared only after the
// ones before it were counted. Whoever gets ErrApprovalRequestMoved reads the request
// again and learns nothing of the number.
func (s *Store) TryApprovalNumber(ctx context.Context, read *ApprovalRequestRow, now time.Time, typed string) (right bool, err error) {
	wrong := read.WrongNumbers
	if right = subtle.ConstantTimeCompare([]byte(typed), []byte(read.Number)) == 1; !right {
		wrong++
	}
	err = s.moveApprovalRequest(ctx, read, now, ApprovalWaiting,
		`mutation countApprovalNumber(requestId: `+dslJSONString(read.ID)+`, wrongNumbers: `+strconv.Itoa(wrong)+`)`)
	return right && err == nil, err
}

// ApproveApprovalRequest marks a waiting request approved by the person whose
// passkey answered for it. It says nothing of who that may be: the caller has
// compared them with the person whose assistant asked. readerHash is the digest of
// what the browser of the touch reads a link with, or "" for a request that can
// leave none.
func (s *Store) ApproveApprovalRequest(ctx context.Context, read *ApprovalRequestRow, now time.Time, userId, identityId, readerHash string) error {
	if strings.TrimSpace(userId) == "" || strings.TrimSpace(identityId) == "" {
		return errors.New("identity.store: approve approval request: the person and their passkey are required")
	}
	if readerHash != "" && !digestPattern.MatchString(readerHash) {
		return errors.New("identity.store: approve approval request: the reader's value is not a SHA-256 hex digest")
	}
	return s.AsRead(ctx, func(ctx context.Context) error {
		return s.WhilePasskeyStands(ctx, identityId, func(ctx context.Context) error {
			return s.moveApprovalRequest(ctx, read, now, ApprovalWaiting,
				`mutation approveApprovalRequest(requestId: `+dslJSONString(read.ID)+
					`, userId: `+dslJSONString(userId)+`, identityId: `+dslJSONString(identityId)+`, readerHash: `+dslJSONString(readerHash)+`)`)
		})
	})
}

// DeclineApprovalRequest marks a waiting request declined.
func (s *Store) DeclineApprovalRequest(ctx context.Context, read *ApprovalRequestRow, now time.Time) error {
	return s.moveApprovalRequest(ctx, read, now, ApprovalWaiting, `mutation declineApprovalRequest(requestId: `+dslJSONString(read.ID)+`)`)
}

// TakeApprovalRequest marks an approval given out, EXACTLY ONCE. Of any number of
// callers one gets nil, and the others get ErrApprovalRequestMoved.
func (s *Store) TakeApprovalRequest(ctx context.Context, read *ApprovalRequestRow, now time.Time) error {
	return s.moveApprovalRequest(ctx, read, now, ApprovalGiven, `mutation takeApprovalRequest(requestId: `+dslJSONString(read.ID)+`)`)
}

// moveApprovalRequest runs one change of a request that was read in the state it
// needs. The fence is what makes the change happen once, as for a ticket
// (ConsumeConnectTicket): the engine writes only if the row is still the version
// that was read, checked in the write's own transaction. So a request that somebody
// else moved is not moved again, and what the caller checked of it still holds.
func (s *Store) moveApprovalRequest(ctx context.Context, read *ApprovalRequestRow, now time.Time, from, mutation string) error {
	if s == nil || s.Engine == nil {
		return errNoEngine
	}
	if read.StateAt(now) != from {
		return ErrApprovalRequestMoved
	}
	if read.version.IsZero() {
		return errors.New("identity.store: change approval request: the row carries no version to fence on")
	}
	_, err := s.Engine.Execute(
		auth.ContextWithInternalOrigin(memqlengine.ContextWithRowVersionFence(ctx, approvalRequestConcept, read.ID, read.version)), mutation)
	if memqlengine.IsRowVersionChanged(err) {
		return ErrApprovalRequestMoved
	}
	if err != nil {
		return fmt.Errorf("identity.store: change approval request: %w", err)
	}
	return nil
}

func approvalRequestRowFromNode(node *memqlv1.MemoryNode) *ApprovalRequestRow {
	if node == nil {
		return nil
	}
	g := newFieldGetter(node)
	return &ApprovalRequestRow{
		ID:          firstNonEmpty(g.str("id"), node.GetId()),
		RequestHash: g.str("requestHash"),
		Says:        g.str("says"),
		Details:     g.strList("details"),
		Digest:      g.str("digest"),
		Subject:     g.str("subject"),
		Number:      g.str("number"),
		Assistant:   g.str("assistant"),
		UserId:      g.str("userId"),
		SessionId:   g.str("sessionId"),
		Account:     g.str("account"),
		AccountName: g.str("accountName"),
		State:       g.str("state"),
		ApprovedBy:  g.str("approvedBy"),
		IdentityId:  g.str("identityId"),
		ReaderHash:  g.str("readerHash"),
		UsedAt:      g.time("usedAt"),

		WrongNumbers: g.intField("wrongNumbers"),
		ExpiresAt:    g.time("expiresAt"),
		version:      rowVersion(node),
	}
}

// staged-data: MUST-NOT-GATE -- nothing stages a request, and one that a gate
// left out would keep what it said for good: this is all that ever deletes one.
//
// Every version of a request is written within its ten minutes, so versions that
// are old enough are whole requests, and one that a sweep meets in the middle goes
// with the next.
const deleteOldApprovalRequests = `DELETE FROM "MemoryNodes" WHERE concept = $1 AND "createdAt" < $2`

// SweepApprovalRequests deletes the requests that were last changed before a time,
// which has to be past the life of any request, and returns how many versions of
// rows that was. The database is asked directly, as for the activity log
// (authactivity): the language has no statement that deletes. Any number of nodes
// may sweep at once.
func (s *Store) SweepApprovalRequests(ctx context.Context, before time.Time) (int64, error) {
	if s == nil || s.DirectDB == nil || s.DirectDB() == nil {
		return 0, errors.New("identity.store: sweep approval requests: no database handle")
	}
	if time.Since(before) <= ApprovalRequestTTL {
		return 0, errors.New("identity.store: sweep approval requests: one of these may still wait")
	}
	deleted, err := s.DirectDB().ExecContext(ctx, deleteOldApprovalRequests, approvalRequestConcept, before)
	if err != nil {
		return 0, fmt.Errorf("identity.store: sweep approval requests: %w", err)
	}
	return deleted.RowsAffected()
}
