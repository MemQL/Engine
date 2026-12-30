package memql

// identity_letters.go -- THE LETTERS THAT SOMETHING WAITS FOR.
//
// A letter about a way back in is written in the transaction of what it is about, so there is
// no such request without its letter, whatever becomes of the node. A sign-in node that sends
// email takes it (ClaimIdentityLetters), sends it, and says so (SettleIdentityLetter). What
// waits for the letter goes on in the transaction that says so: "out" means that the sender
// accepted it. Whether it arrived nobody here knows, unless the program hears that it came back
// and says so (IdentityLetterBounced). Then it does not count, whatever went on since.
//
// ONE NODE TAKES A LETTER at a time. The claim and its stamp are one statement, as for the
// notices of the accounts (account_notices.go). One that did not go is taken again after a
// minute, then after two, and so on up to half an hour, for as long as something waits for it.
// It may go twice, when it went and that could not be stored, and it never counts twice.
//
// THE LETTER WITH A LINK HAS ANOTHER ID AT EACH TRY, because each has a link of its own and ends
// the one before. A mail service that has an id already sends nothing again under it, and the
// reader would keep the link that is over. Of its tries only the last counts, also when one is
// said to have come back.
//
// A LETTER IS ABOUT NOW. Whether anything still waits for it, and what it says, is read when it
// is taken. One that nothing waits for any more is over and goes to nobody.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// LetterRecoveryKey says that somebody came with a recovery key, and that it waits.
const LetterRecoveryKey = "recovery-key"

// LetterManagerNamed tells the Owner who accepted to be the Manager.
const LetterManagerNamed = "manager-named"

// tellingLasts is for how long a letter is tried that only tells something.
const tellingLasts = 14 * 24 * time.Hour

// identityLetterKinds are the letters that this release can write. A node leaves any other to
// one that knows it.
var identityLetterKinds = []string{LetterRecoveryKey, LetterWayBack, LetterWayBackLink, LetterTakeOver, LetterTakenOver, LetterManagerNamed}

// IdentityLetter is a letter that a node has taken, with what it says.
type IdentityLetter struct {
	ID, Kind, To string

	// Of a recovery key: whether it is the reader's own, what its person owns, and when it
	// opens. Zero while the day begins with this letter. Opened says that it does by now. A
	// letter of a way back (way_back.go) has none of these. DaysLeft are the days until the
	// instance can go to the Manager, and once it can OpensAt is until when.
	Own     bool
	Owns    string
	OpensAt time.Time
	Opened  bool

	DaysLeft int
	Name     string // of the new Manager

	row identityLetterRow
}

type identityLetterRow struct {
	ID        string `bun:"id"`
	Kind      string `bun:"kind"`
	About     string `bun:"about"`
	Round     string `bun:"round"`
	Recipient string `bun:"recipient_user_id"`
	Address   string `bun:"address"`
	Tries     int    `bun:"tries"`
}

// sentAs is the id under which this try of the letter goes.
func (letter identityLetterRow) sentAs() string {
	if letter.Kind != LetterWayBackLink {
		return letter.ID
	}
	return uuid.NewSHA1(uuid.NameSpaceOID, fmt.Appendf(nil, "%s %d", letter.ID, letter.Tries)).String()
}

type identityLetterKey struct{}

// IdentityLetterID is the id of the letter that is being sent, for whoever sends it, and "" for
// any other. It is a UUID, and one that is sent again keeps it, but for a letter with a link.
// A program that hears later that it came back says so by this id.
func IdentityLetterID(ctx context.Context) string {
	letter, _ := ctx.Value(identityLetterKey{}).(string)
	return letter
}

// ContextWithIdentityLetter is the context in which a letter is sent.
func ContextWithIdentityLetter(ctx context.Context, letter IdentityLetter) context.Context {
	return context.WithValue(ctx, identityLetterKey{}, letter.row.sentAs())
}

// writeIdentityLetter owes somebody a letter. The caller's transaction holds what it is about.
func writeIdentityLetter(ctx context.Context, tx bun.Tx, kind, about, round, recipient string, due time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO identity_letter (id, kind, about, round, recipient_user_id, due_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id.NewShortId(), kind, about, round, recipient, due)
	return err
}

// ClaimIdentityLetters takes the letters that are due, for a node that sends them now. The error
// may come with letters: one that could not be read is taken again later.
func (e *MemQLEngine) ClaimIdentityLetters(ctx context.Context, now time.Time, limit int) ([]IdentityLetter, error) {
	db := e.database()
	if db == nil {
		return nil, errors.New("identity letters: this node has no database")
	}
	// Nothing waits for these, and one of them keeps an address: they are not tried for ever.
	if _, err := db.ExecContext(ctx, `UPDATE identity_letter SET settled_at = ?0, settled = 'over', address = '' WHERE settled_at IS NULL AND kind IN (?1) AND due_at <= ?2`,
		now.UTC(), bun.In([]string{LetterTakenOver, LetterManagerNamed}), now.Add(-tellingLasts).UTC()); err != nil {
		return nil, fmt.Errorf("identity letters: end: %w", err)
	}
	kinds := identityLetterKinds
	if !auth.PlacesDecide() {
		kinds = []string{LetterRecoveryKey, LetterTakenOver} // the others stay owed for when places decide again
	}
	var rows []identityLetterRow
	err := db.NewRaw(`UPDATE identity_letter SET tries = tries + 1, tried_at = ?0
			WHERE id IN (SELECT id FROM identity_letter
			              WHERE settled_at IS NULL AND kind IN (?1) AND due_at <= ?0
			                AND (tried_at IS NULL OR tried_at <= ?0::timestamptz - make_interval(mins => least(tries, 30)))
			              ORDER BY due_at, id LIMIT ?2 FOR UPDATE SKIP LOCKED)
			RETURNING id, kind, about, round, recipient_user_id, address, tries`, now.UTC(), bun.In(kinds), limit).Scan(ctx, &rows)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("identity letters: claim: %w", err)
	}
	slices.SortFunc(rows, func(a, b identityLetterRow) int { return strings.Compare(a.ID, b.ID) })
	var letters []IdentityLetter
	var unread error
	for _, row := range rows {
		letter, stands, err := e.readIdentityLetter(ctx, db, row, now)
		if err == nil && !stands {
			_, err = settleIdentityLetter(ctx, db, row, "over", now)
		}
		if err != nil {
			unread = errors.Join(unread, fmt.Errorf("identity letters: %s %s: %w", row.Kind, row.ID, err))
		} else if stands {
			letters = append(letters, letter)
		}
	}
	return letters, unread
}

// readIdentityLetter is what a letter says now, and whether anything still waits for it. A
// person who has no address at the moment is an error: the letter stays owed.
func (e *MemQLEngine) readIdentityLetter(ctx context.Context, db bun.IDB, row identityLetterRow, now time.Time) (letter IdentityLetter, stands bool, err error) {
	letter = IdentityLetter{ID: row.ID, Kind: row.Kind, row: row}
	switch row.Kind {
	case LetterRecoveryKey:
		stands, err = letter.readRecovery(ctx, db, now)
	case LetterWayBack, LetterWayBackLink, LetterTakeOver:
		stands, err = letter.readWayBack(ctx, db, now)
	case LetterTakenOver:
		letter.To = row.Address
		return letter, true, nil
	case LetterManagerNamed:
		var manager memorynodes.MemoryNode
		manager, _, err = authorityRow(ctx, db, conceptIdentityUser, row.About)
		is := accountRowPayload(manager)
		letter.Name, stands = strings.Join(strings.Fields(stringFromAny(is["displayName"])), " "), is["place"] == string(auth.PlaceManager)
	}
	if err != nil || !stands {
		return letter, false, err
	}
	reader, addressed, err := noticeRecipient(ctx, db, row.Recipient)
	if err == nil && !addressed {
		err = errors.New("whoever it is for has no address here")
	}
	letter.To = reader.Email
	return letter, err == nil, err
}

// SettleIdentityLetter says that the sender accepted a letter, and what waited for it goes on.
// Whoever says so again changes nothing.
func (e *MemQLEngine) SettleIdentityLetter(ctx context.Context, letter IdentityLetter, now time.Time) error {
	db := e.database()
	if db == nil {
		return errors.New("identity letters: this node has no database")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var written []memorynodes.Node
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) (err error) {
		switch letter.Kind {
		case LetterRecoveryKey:
			written, err = e.recoveryLetterIsOut(ctx, tx, letter.row, now)
		case LetterWayBack, LetterWayBackLink, LetterTakeOver:
			written, err = e.wayBackLetterIsOut(ctx, tx, letter.row, now)
		case LetterTakenOver, LetterManagerNamed:
			_, err = settleIdentityLetter(ctx, tx, letter.row, "sent", now)
		}
		return err
	})
	if err == nil {
		e.announceAccountAccessWrites(ctx, letter.row.Recipient, written)
	}
	return err
}

// settleIdentityLetter closes the row of a letter, and says whether it was open. Of a letter with
// a link a try that has another one after it closes nothing: its link is over.
func settleIdentityLetter(ctx context.Context, db bun.IDB, letter identityLetterRow, how string, now time.Time) (bool, error) {
	done, err := db.ExecContext(ctx, `UPDATE identity_letter SET settled_at = ?, settled = ?, address = ''
		WHERE id = ? AND settled_at IS NULL AND (kind <> ? OR tries = ?)`, now.UTC(), how, letter.ID, LetterWayBackLink, letter.Tries)
	if err != nil {
		return false, err
	}
	closed, err := done.RowsAffected()
	return closed > 0, err
}

// IdentityLetterBounced says that a letter came back, by its own id (IdentityLetterID). What had
// counted from it is taken back, and another one is owed a day after it at the earliest. It
// answers false for a letter that is none of these, came back already, or was over. It is for the
// program that sends the letters, on whichever node it hears of it: no call from outside gets here.
func (e *MemQLEngine) IdentityLetterBounced(ctx context.Context, letterID string, now time.Time) (bool, error) {
	db := e.database()
	if db == nil {
		return false, errors.New("identity letters: this node has no database")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// By its own id, or by that of the last try. The letters with a link are few.
	var letters []identityLetterRow
	if err := db.NewRaw(`SELECT id, kind, about, round, recipient_user_id, tries FROM identity_letter WHERE id = ? OR kind = ?`, letterID, LetterWayBackLink).Scan(ctx, &letters); err != nil {
		return false, err
	}
	at := slices.IndexFunc(letters, func(letter identityLetterRow) bool { return letter.ID == letterID || letter.sentAs() == letterID })
	if at < 0 {
		return false, nil
	}
	letter := letters[at]
	var written []memorynodes.Node
	counts := false
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		theirs, err := holdPerson(ctx, tx, letter.Recipient) // and the lock of all authority
		if err != nil {
			return err
		}
		var sent time.Time
		err = tx.QueryRowContext(ctx, `UPDATE identity_letter SET settled = 'bounced', settled_at = coalesce(settled_at, ?), address = ''
			WHERE id = ? AND (settled IS NULL OR settled = 'sent') AND (kind <> ? OR tries = ?) RETURNING settled_at`, now.UTC(), letter.ID, LetterWayBackLink, letter.Tries).Scan(&sent)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		counts = true
		switch letter.Kind {
		case LetterRecoveryKey:
			written, err = e.recoveryLetterBounced(ctx, tx, letter, theirs, sent, now)
		case LetterWayBack, LetterWayBackLink, LetterTakeOver:
			written, err = e.wayBackLetterBounced(ctx, tx, letter, sent, now)
		}
		return err
	})
	if err != nil {
		return false, err
	}
	e.announceAccountAccessWrites(ctx, letter.Recipient, written)
	return counts, nil
}

// owedAgain has a letter like that one be due by then: the one that is owed already, or another.
func owedAgain(ctx context.Context, tx bun.Tx, letter identityLetterRow, now, due time.Time) error {
	done, err := tx.ExecContext(ctx, `UPDATE identity_letter SET due_at = least(due_at, ?) WHERE about = ? AND kind = ? AND recipient_user_id = ? AND settled_at IS NULL`,
		due.UTC(), letter.About, letter.Kind, letter.Recipient)
	if err != nil {
		return err
	}
	if owed, err := done.RowsAffected(); err != nil || owed > 0 {
		return err
	}
	round := letter.Round
	if letter.Kind != LetterRecoveryKey { // of a key it says which request it is about
		round = storedTime(now)
	}
	return writeIdentityLetter(ctx, tx, letter.Kind, letter.About, round, letter.Recipient, due)
}
