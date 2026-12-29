package memql

// identity_letters.go -- THE LETTERS THAT SOMETHING WAITS FOR.
//
// A letter about a way back in is written in the transaction of what it is about, so there is
// no such request without its letter, whatever becomes of the node. A sign-in node that sends
// email takes it (ClaimIdentityLetters), sends it, and says so (SettleIdentityLetter). What
// waits for the letter goes on in the transaction that says so: "out" means that the sender
// accepted it. Whether it arrived nobody here knows.
//
// ONE NODE TAKES A LETTER at a time. The claim and its stamp are one statement, as for the
// notices of the accounts (account_notices.go). One that did not go is taken again after a
// minute, then after two, and so on up to half an hour, for as long as something waits for it.
// It may go twice, when it went and that could not be stored, and it never counts twice.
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

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// LetterRecoveryKey says that somebody came with a recovery key, and that it waits.
const LetterRecoveryKey = "recovery-key"

// identityLetterKinds are the letters that this release can write. A node leaves any other to
// one that knows it.
var identityLetterKinds = []string{LetterRecoveryKey, LetterWayBack, LetterWayBackLink, LetterTakeOver}

// IdentityLetter is a letter that a node has taken, with what it says.
type IdentityLetter struct {
	ID, Kind, To string

	// Of a recovery key: whether it is the reader's own, what its person owns, and when it
	// opens. Zero while the day begins with this letter. A letter of a way back (way_back.go)
	// has none of these. DaysLeft are the days until the instance can go to the Manager.
	Own     bool
	Owns    string
	OpensAt time.Time

	DaysLeft int

	row identityLetterRow
}

type identityLetterRow struct {
	ID        string `bun:"id"`
	Kind      string `bun:"kind"`
	About     string `bun:"about"`
	Round     string `bun:"round"`
	Recipient string `bun:"recipient_user_id"`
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
	kinds := identityLetterKinds
	if !auth.PlacesDecide() {
		kinds = []string{LetterRecoveryKey} // the others stay owed for when places decide again
	}
	var rows []identityLetterRow
	err := db.NewRaw(`UPDATE identity_letter SET tries = tries + 1, tried_at = ?0
			WHERE id IN (SELECT id FROM identity_letter
			              WHERE settled_at IS NULL AND kind IN (?1) AND due_at <= ?0
			                AND (tried_at IS NULL OR tried_at <= ?0::timestamptz - make_interval(mins => least(tries, 30)))
			              ORDER BY due_at, id LIMIT ?2 FOR UPDATE SKIP LOCKED)
			RETURNING id, kind, about, round, recipient_user_id`, now.UTC(), bun.In(kinds), limit).Scan(ctx, &rows)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("identity letters: claim: %w", err)
	}
	slices.SortFunc(rows, func(a, b identityLetterRow) int { return strings.Compare(a.ID, b.ID) })
	var letters []IdentityLetter
	var unread error
	for _, row := range rows {
		letter, stands, err := e.readIdentityLetter(ctx, db, row, now)
		if err == nil && !stands {
			_, err = settleIdentityLetter(ctx, db, row.ID, "over", now)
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
		stands, err = letter.readRecovery(ctx, db)
	case LetterWayBack, LetterWayBackLink, LetterTakeOver:
		stands, err = letter.readWayBack(ctx, db, now)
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
		}
		return err
	})
	if err == nil {
		e.announceAccountAccessWrites(ctx, letter.row.Recipient, written)
	}
	return err
}

// settleIdentityLetter closes the row of a letter, and says whether it was open.
func settleIdentityLetter(ctx context.Context, db bun.IDB, letter, how string, now time.Time) (bool, error) {
	done, err := db.ExecContext(ctx, `UPDATE identity_letter SET settled_at = ?, settled = ? WHERE id = ? AND settled_at IS NULL`, now.UTC(), how, letter)
	if err != nil {
		return false, err
	}
	closed, err := done.RowsAffected()
	return closed > 0, err
}
