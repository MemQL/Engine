package memql

// THE ACCOUNT NOTICES OUTBOX.
//
// When a client account's owner is replaced or handed on, or somebody is
// placed in an account, the people it concerns are told by email. This file
// holds the outbox those emails wait in: the row a change writes, the claim a
// sending pass takes, and the record that a notice went. The sending pass and
// the words of each email are not the engine's.
//
// WRITTEN WITH THE CHANGE. writeAccountNotice inserts into account_notice on
// the transaction of the change it announces (the owner change, an accepted
// owner invitation, a placement), so the notice commits with the change or not
// at all: nobody is told about a change that rolled back, and no change goes
// untold because the mail server was down when it was made. Writing sends
// nothing. Mail is slow, fails and is tried again, and none of that belongs
// inside the account authority lock that every identity write waits on.
//
// CLAIMED ONCE. ClaimOwedAccountNotices takes what is owed in one statement:
// UPDATE ... SET tried_at WHERE the row is in a subselect taken FOR UPDATE
// SKIP LOCKED. The claim and its stamp are one statement, so two replicas
// never take one row: a row another replica is claiming is locked and
// skipped, not waited for, and a row it has claimed is stamped and no longer
// owed. Whatever places the sending pass on one replica can change hands; the
// claim, not that placement, is what makes a notice go once.
//
// HALF AN HOUR BETWEEN TRIES. A claimed notice is owed again only
// accountNoticeRetryEvery after its stamp. That one interval is both the wait
// after a failed send and the protection of a send still running: the pass
// bounds each send, so a notice is settled or given up long before another
// pass may take it. A notice is told twice only when it went and the record
// that it went could not be written; told twice was chosen over possibly
// never.
//
// WHO IS TOLD is decided when the notice is claimed, from the recipient's user
// row as it is then. A notice nobody can be told (the person is inactive,
// unknown or has no address) is settled at once as 'nobody' and not answered,
// so the pass does not ask about it again every minute for ever.
//
// A KIND THIS ENGINE CANNOT WORD IS NOT CLAIMED. kind carries no CHECK, so a
// later release adds a kind without a migration. During a roll an engine of
// this release would claim that release's notice, find no words for it, fail
// to send it and hold it for half an hour; it claims only the kinds below, and
// leaves the rest for an engine that has their words.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/MemQL/Engine/core/id"
	"github.com/MemQL/Engine/core/logger"
	"github.com/uptrace/bun"
)

const (
	AccountNoticeOwnerReplacedPrevious = "owner-replaced-previous" // to the owner the primary owner replaced
	AccountNoticeOwnerReplacedNew      = "owner-replaced-new"      // to the owner the primary owner named
	AccountNoticeOwnerTransferredNew   = "owner-transferred-new"   // to the member a client's own owner handed the account to
	AccountNoticePersonPlaced          = "person-placed"           // to a client account's owner
	accountNoticeRetryEvery            = 30 * time.Minute
)

// accountNoticeKinds are the kinds this engine writes: the one list the writer
// refuses by and the claim selects by.
var accountNoticeKinds = []string{
	AccountNoticeOwnerReplacedPrevious,
	AccountNoticeOwnerReplacedNew,
	AccountNoticeOwnerTransferredNew,
	AccountNoticePersonPlaced,
}

// How a notice was settled, in its settled column.
const (
	accountNoticeSettledSent   = "sent"
	accountNoticeSettledNobody = "nobody"
)

// NoticePerson is a person a notice names. Role is their role in the account
// ("owner", "developer", "admin", "member", "viewer"), or "" where the writer
// knew none.
type NoticePerson struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	Role  string `json:"role,omitempty"`
}

// AccountNoticeFacts is what happened, as the writer knew it when the change
// committed. Which fields a kind carries is the words' business.
type AccountNoticeFacts struct {
	AccountName     string         `json:"accountName"`
	By              *NoticePerson  `json:"by,omitempty"`
	Previous        *NoticePerson  `json:"previous,omitempty"`
	New             *NoticePerson  `json:"new,omitempty"`
	Person          *NoticePerson  `json:"person,omitempty"`
	KeptAsDeveloper bool           `json:"keptAsDeveloper,omitempty"`
	PrimaryPeople   []NoticePerson `json:"primaryPeople,omitempty"`
	At              time.Time      `json:"at"`
}

// AccountNotice is one claimed notice: who is told, and what. ID is the
// account_notice row's id.
type AccountNotice struct {
	ID, AccountID, Kind string
	Recipient           NoticePerson // resolved when claimed; Role is not
	Facts               AccountNoticeFacts
}

// AccountNoticeClaim is what one claim took: the notices somebody can be told,
// oldest first, and what became of the rest. Nobody is how many it settled because nobody could be told. Unread is
// how many it could not address because a read failed; those stay owed and
// are claimed again after accountNoticeRetryEvery.
type AccountNoticeClaim struct {
	Notices []AccountNotice
	Nobody  int
	Unread  int
}

// writeAccountNotice records one notice inside the caller's transaction: the
// notice commits with the change it announces, or not at all. It refuses a
// kind outside the closed set and a notice that names no account or no
// person: a refusal fails the caller's change, which is the safe direction
// for a change whose announcement is part of it. It never sends.
func writeAccountNotice(ctx context.Context, tx bun.IDB, accountID, kind, recipientUserID string, facts AccountNoticeFacts) error {
	if !accountNoticeKindWritten(kind) {
		return fmt.Errorf("account_notice_kind: %q is not a notice this engine writes", kind)
	}
	account := BareShortId(strings.TrimSpace(accountID))
	recipient := BareShortId(strings.TrimSpace(recipientUserID))
	if account == "" || recipient == "" {
		return errors.New("account_notice_unaddressed: a notice names the account and the person it tells")
	}
	// Every notice says when; a writer that left the time out means now.
	if facts.At.IsZero() {
		facts.At = time.Now().UTC()
	}
	encoded, err := json.Marshal(facts)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO account_notice (id, account_id, kind, recipient_user_id, facts) VALUES (?, ?, ?, ?, ?::jsonb)`,
		id.NewShortId(), account, kind, recipient, string(encoded))
	return err
}

func accountNoticeKindWritten(kind string) bool {
	for _, known := range accountNoticeKinds {
		if kind == known {
			return true
		}
	}
	return false
}

// ClaimOwedAccountNotices is the claim with the counts the sending pass
// reports: up to limit owed notices, each stamped as tried in the statement
// that takes it. The
// notices nobody can be told are settled here and counted, not answered. An
// error means nothing was claimed.
func (e *MemQLEngine) ClaimOwedAccountNotices(ctx context.Context, limit int) (AccountNoticeClaim, error) {
	var out AccountNoticeClaim
	if e == nil || limit <= 0 {
		return out, nil
	}
	db := e.database()
	if db == nil {
		return out, errors.New("account notices: this node has no database")
	}
	var notices []accountNoticeClaimed
	err := db.NewRaw(`UPDATE account_notice SET tried_at = clock_timestamp()
			WHERE id IN (SELECT id FROM account_notice
			              WHERE sent_at IS NULL AND kind IN (?)
			                AND (tried_at IS NULL OR tried_at < clock_timestamp() - make_interval(secs => ?))
			              ORDER BY created_at, id LIMIT ? FOR UPDATE SKIP LOCKED)
			RETURNING id, account_id, kind, recipient_user_id, facts, created_at`,
		bun.In(accountNoticeKinds), accountNoticeRetryEvery.Seconds(), limit).Scan(ctx, &notices)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return AccountNoticeClaim{}, fmt.Errorf("account notices: claim: %w", err)
	}
	// RETURNING answers in no particular order.
	sort.Slice(notices, func(a, b int) bool { return notices[a].before(notices[b]) })

	// Addressed after the claim committed, outside its statement: the stamps
	// are what keep the rows this replica's, and a read made under the row
	// locks would only hold them longer.
	for _, row := range notices {
		notice, addressed, err := e.addressAccountNotice(ctx, db, row)
		switch {
		case err != nil:
			out.Unread++
			if e.Component != nil && e.Logger != nil {
				e.Logger.Warn("account notices: whom a notice is for could not be read; it is claimed again in half an hour",
					"noticeId", row.ID, "kind", row.Kind, logger.Subject(conceptAccount, row.AccountID), "error", err)
			}
		case !addressed:
			out.Nobody++
			if err := e.settleAccountNotice(ctx, notice, accountNoticeSettledNobody); err != nil && e.Component != nil && e.Logger != nil {
				e.Logger.Warn("account notices: a notice nobody can be told could not be settled; it is asked about again in half an hour",
					"noticeId", row.ID, "kind", row.Kind, logger.Subject(conceptAccount, row.AccountID), "error", err)
			}
		default:
			out.Notices = append(out.Notices, notice)
		}
	}
	return out, nil
}

// accountNoticeClaimed is one row a claim took.
type accountNoticeClaimed struct {
	ID        string          `bun:"id"`
	AccountID string          `bun:"account_id"`
	Kind      string          `bun:"kind"`
	Recipient string          `bun:"recipient_user_id"`
	Facts     json.RawMessage `bun:"facts"`
	CreatedAt time.Time       `bun:"created_at"`
}

// before orders claimed rows oldest first, then by id, the order the claim
// selected them in.
func (r accountNoticeClaimed) before(other accountNoticeClaimed) bool {
	if !r.CreatedAt.Equal(other.CreatedAt) {
		return r.CreatedAt.Before(other.CreatedAt)
	}
	return r.ID < other.ID
}

// addressAccountNotice resolves whom a claimed notice is for. addressed is
// false when nobody can be told; the notice is then still answered, so the
// caller can settle it. An error is a read that failed: nobody is decided.
func (e *MemQLEngine) addressAccountNotice(ctx context.Context, db bun.IDB, row accountNoticeClaimed) (AccountNotice, bool, error) {
	notice := AccountNotice{ID: row.ID, AccountID: row.AccountID, Kind: row.Kind}
	// Only a direct insert can store facts that do not read, and no later try
	// would read them either: nobody can be told.
	if err := json.Unmarshal(row.Facts, &notice.Facts); err != nil {
		if e.Component != nil && e.Logger != nil {
			e.Logger.Warn("account notices: a notice's facts do not read, so it is settled with nobody told",
				"noticeId", row.ID, "kind", row.Kind, logger.Subject(conceptAccount, row.AccountID))
		}
		return notice, false, nil
	}
	recipient, addressed, err := noticeRecipient(ctx, db, row.Recipient)
	if err != nil || !addressed {
		return notice, false, err
	}
	notice.Recipient = recipient
	if strings.TrimSpace(notice.Facts.AccountName) == "" {
		// A writer that knew no name: the account's own, as it is now.
		name, err := accountNoticeAccountName(ctx, db, row.AccountID)
		if err != nil {
			return notice, false, err
		}
		notice.Facts.AccountName = name
	}
	return notice, true, nil
}

// noticeRecipient is the person a notice can be told to: an active user with
// an address, read from their newest user row. addressed is false when nobody
// can be told; an error is a read that failed.
func noticeRecipient(ctx context.Context, db bun.IDB, userID string) (NoticePerson, bool, error) {
	userID = BareShortId(strings.TrimSpace(userID))
	if userID == "" {
		return NoticePerson{}, false, nil
	}
	user, found, err := authorityRow(ctx, db, conceptIdentityUser, userID)
	if err != nil {
		return NoticePerson{}, false, err
	}
	payload := accountRowPayload(user)
	address := strings.TrimSpace(stringFromAny(payload["primaryEmail"]))
	if !found || !activeAuthorityUser(payload) || address == "" {
		return NoticePerson{}, false, nil
	}
	return NoticePerson{ID: userID, Name: strings.TrimSpace(stringFromAny(payload["displayName"])), Email: address}, true, nil
}

// accountNoticeAccountName is an account's name as its row says now, or "".
func accountNoticeAccountName(ctx context.Context, db bun.IDB, accountID string) (string, error) {
	account, _, err := authorityRow(ctx, db, conceptAccount, accountID)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(stringFromAny(accountRowPayload(account)["name"])), nil
}

// SettleAccountNotice records that a notice was sent.
// A notice already settled is left as it is, so a second settle changes
// nothing. A send that failed is not settled: its stamp keeps it out of the
// passes for accountNoticeRetryEvery.
func (e *MemQLEngine) SettleAccountNotice(ctx context.Context, n AccountNotice) error {
	return e.settleAccountNotice(ctx, n, accountNoticeSettledSent)
}

func (e *MemQLEngine) settleAccountNotice(ctx context.Context, n AccountNotice, how string) error {
	if e == nil {
		return errors.New("account notices: no engine")
	}
	db := e.database()
	if db == nil {
		return errors.New("account notices: this node has no database")
	}
	if !accountNoticeKindWritten(n.Kind) {
		return fmt.Errorf("account notices: %q is not a notice kind", n.Kind)
	}
	_, err := db.ExecContext(ctx, `UPDATE account_notice SET sent_at = clock_timestamp(), settled = ?
		WHERE id = ? AND sent_at IS NULL`, how, n.ID)
	return err
}
