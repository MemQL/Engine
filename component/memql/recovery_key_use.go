package memql

// recovery_key_use.go -- A RECOVERY KEY GETS ITS PERSON BACK IN.
//
// With no way in left it opens at once. While one is on record nobody here can know that it is
// lost, so the key opens a day after somebody asked, the owners are told, and whoever still
// comes in calls it off.
//
// The day is on the row of the key: it outlasts every node and is the same at each of them. A
// request waits while the row is active and has opensAt, or letterOwedAt.
//
//   - Asked for: askedAt and opensAt are set. Asking again changes neither.
//   - Where places decide and the instance sends email, the day begins with the letter to the
//     person: letterOwedAt is set instead, and opensAt once the sender accepted it
//     (recoveryLetterIsOut). Whoever keeps letters from going out gets no day by it. When that
//     letter comes back the day is taken back, and begins with the next one.
//   - Called off, by any sign-in of the person: both are cleared, and calledOffAt says when.
//     The key itself stays good, and somebody can ask with it again.
//   - Begun anew, when the person was suspended meanwhile: they could not call it off.
//   - Used: the row is closed, with redeemedAt.
//   - Over, because there is a newer key, or the instance has another owner: the row is closed.
//
// # What a use does
//
// The person has one passkey afterwards, the one that is registered with it. All by which
// somebody was that person until then ends in the same write (accessOfPeople): another may have
// the passkey that is lost, and may have made themselves a token with it. Whatever was
// about to become a sign-in is refused, by the counter on the person's row (revocationEpoch).
// The open invitation to an owner role that was sent in their name is canceled: whoever accepts
// it would have that role instead of them.
//
// # One of them wins
//
// Whoever asks, calls off or uses the key holds the lock of its person's row while they read
// and write. So a sign-in at the moment of a use calls it off before, and the use is refused,
// or it comes after, and its passkey has ended.
//
// The locks are taken in the order of address_shown.go: the person, all authority, the rows.
//
// # A node of the release before
//
// It keeps the fields on every write (undeclared_fields.go) and acts on none of them. It
// writes on a passkey that it was used, though, and that calls a request off here as well.

import (
	"context"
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

// recoveryWait is how long a recovery key waits while a way in is on record.
const recoveryWait = 24 * time.Hour

// RecoveryKeyUse is somebody with a recovery key: which one, what else lets its person in
// here, the time, and from where they come. Letters says that the instance sends letters.
type RecoveryKeyUse struct {
	KeyID               string
	Ways                WaysIn
	Letters             bool
	Now                 time.Time
	SourceIP, UserAgent string
}

// RecoveryKeyAsked is the answer to whoever wants to use a recovery key. Opens says that they
// can now. Otherwise OpensAt is when they can. The call that began the day, and no other, says
// in Tell who has to hear of it, and in Owns what the person of the key owns, the "instance",
// its "organization" or nothing. CalledOffAt is when an earlier request was called off, if one
// was. LetterOwed says that the day has not begun: it does once the letter to the person is out.
type RecoveryKeyAsked struct {
	Opens       bool
	OpensAt     time.Time
	LetterOwed  bool
	CalledOffAt time.Time
	Tell        []ToldOfRecovery
	Owns        string
}

// ToldOfRecovery is somebody who is told that a recovery key was asked for: the person whose
// key it is (Own), and the owners.
type ToldOfRecovery struct {
	Address string
	Own     bool
}

// NewPasskey is the passkey that a recovery key registers.
type NewPasskey struct {
	ID, Label, CredentialID, PublicKey, AAGUID string
	SignCount                                  uint32
	Transports                                 []string
	BackupEligible, BackupState                bool
}

// RecoverySignIn is a sign-in that calls a recovery key off: whose it is, with which passkey if
// it was one, and what it was (passkey, letter or directory).
type RecoverySignIn struct {
	Person, Passkey, How string
	Now                  time.Time
	SourceIP, UserAgent  string
}

var (
	// ErrRecoveryWaits refuses a key whose day is not over, or was never begun.
	ErrRecoveryWaits = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "recovery_waits", Sentence: "a way in is on record, so this recovery key opens a day after it was asked for",
	}
	// ErrRecoveryCalledOff refuses a key that a sign-in called off.
	ErrRecoveryCalledOff = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "recovery_called_off", Sentence: "the person of this recovery key signed in, which called it off",
	}
	// ErrRecoveryKeySpent and ErrRecoveryKeyEnded refuse a key that is over.
	ErrRecoveryKeySpent = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "recovery_already_redeemed", Sentence: "this recovery key has been used",
	}
	ErrRecoveryKeyEnded = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "recovery_deactivated", Sentence: "this recovery key was ended, or a newer one took its place",
	}
	// ErrRecoveryPersonNotActive refuses the key of somebody who is suspended.
	ErrRecoveryPersonNotActive = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "account_not_active", Sentence: "the person of this recovery key is not active",
	}
	// ErrSignInEnded says that the passkey of a sign-in was removed while it was touched.
	ErrSignInEnded = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "passkey_ended", Sentence: "the passkey ended while it was touched",
	}
)

// recoveryKeyHeld is a recovery key as it stands while nobody else can change it: the row of
// the key with what is in its credentials, and the row of its person.
type recoveryKeyHeld struct {
	id, person         string
	row, holds, theirs map[string]any
}

// whileKeyHeld runs change for a key that is good, with nobody else changing it, its person or
// an owner meanwhile. A refusal is a BuiltinRefusal. Any other error leaves everything as it
// was, and whoever asked tries again.
func (e *MemQLEngine) whileKeyHeld(ctx context.Context, in RecoveryKeyUse, via string, change func(ctx context.Context, w *accountAccessWriter, key *recoveryKeyHeld) error) error {
	db := e.database()
	if db == nil {
		return errors.New("recovery key: this node has no database")
	}
	keyID := BareShortId(in.KeyID)
	if keyID == "" || in.Now.IsZero() {
		return errors.New("recovery key: a use names its key and the time")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// Whose it is never changes, so it is read before anything is held.
	stored, _, err := authorityRow(ctx, db, conceptIdentityIdentity, keyID)
	if err != nil {
		return err
	}
	person := personOfRecoveryKey(accountRowPayload(stored))
	if person == "" {
		return ErrRecoveryKeyEnded
	}
	var written []memorynodes.Node
	err = db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		theirs, err := holdPerson(ctx, tx, person)
		if err != nil {
			return err
		}
		if err := lockRowVersions(ctx, tx, conceptIdentityIdentity, keyID); err != nil {
			return err
		}
		row, _, err := authorityRow(ctx, tx, conceptIdentityIdentity, keyID)
		if err != nil {
			return err
		}
		key := recoveryKeyOf(row, theirs)
		switch {
		case key.person != person:
			return ErrRecoveryKeyEnded
		case stringFromAny(key.holds["redeemedAt"]) != "":
			return ErrRecoveryKeySpent
		case !boolFromAny(key.row["active"]):
			return ErrRecoveryKeyEnded
		case !activeAuthorityUser(key.theirs):
			return ErrRecoveryPersonNotActive
		}
		var stays accountAuthorityMutation
		if activeOwner(key.theirs) {
			stays.primaryOwner = person // their row is written, and the role on it stays as it is
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, &accountAccessState{users: map[string]memorynodes.MemoryNode{person: theirs}}, person, stays, via)
		if err := change(ctx, w, key); err != nil {
			return err
		}
		written = w.written
		return nil
	})
	if err != nil {
		return err
	}
	e.announceAccountAccessWrites(ctx, person, written)
	return nil
}

// personOfRecoveryKey is whose way back in a row is, or nobody's when it is no recovery key.
func personOfRecoveryKey(row map[string]any) string {
	if row["identityType"] != "recovery_key" {
		return ""
	}
	holds, _ := row["credentials"].(map[string]any)
	if person := BareShortId(stringFromAny(holds["boundOwnerUserId"])); person != "" {
		return person
	}
	return BareShortId(stringFromAny(row["userId"]))
}

// holdPerson takes the lock of a person's row and then the one of all authority, and answers
// the row as it stands under them.
func holdPerson(ctx context.Context, tx bun.Tx, person string) (memorynodes.MemoryNode, error) {
	if err := lockRowVersions(ctx, tx, conceptIdentityUser, person); err != nil {
		return memorynodes.MemoryNode{}, err
	}
	if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
		return memorynodes.MemoryNode{}, err
	}
	row, _, err := authorityRow(ctx, tx, conceptIdentityUser, person)
	return row, err
}

// recoveryDay is how a request to use a key stands. The key opens now, or at until, or a day
// after its letter is out (owed). None of them is said while nobody waits, and where the day does
// not count (suspendedSince). calledOff is a sign-in since the request that did not take it back
// itself: at a node of the release before, or where that could not be stored.
type recoveryDay struct {
	opens, owed      bool
	until, calledOff time.Time
}

func (d recoveryDay) runs() bool { return d.owed || !d.until.IsZero() }

func (key *recoveryKeyHeld) day(ctx context.Context, tx bun.IDB, in RecoveryKeyUse) (recoveryDay, error) {
	wayIn, _, err := hasWayInBesides(ctx, tx, key.person, key.theirs, "", in.Ways)
	if err != nil || !wayIn {
		return recoveryDay{opens: err == nil}, err
	}
	if !key.waits() {
		return recoveryDay{}, nil
	}
	until, err := key.time("opensAt")
	if err != nil {
		return recoveryDay{}, err
	}
	asked, err := key.time("askedAt")
	if err != nil {
		return recoveryDay{}, err
	}
	if away, err := suspendedSince(ctx, tx, key.person, asked); err != nil || away {
		return recoveryDay{}, err
	}
	touched, err := lastTouchOf(ctx, tx, key.person)
	if err != nil {
		return recoveryDay{}, err
	}
	if touched.After(asked) {
		return recoveryDay{calledOff: touched}, nil
	}
	if until.IsZero() {
		// Once the instance sends no email any more, no letter can begin the day.
		return recoveryDay{owed: in.Letters}, nil
	}
	return recoveryDay{opens: !in.Now.Before(until), until: until}, nil
}

// waits reports whether somebody asked to use the key and nobody called it off.
func (key *recoveryKeyHeld) waits() bool {
	return stringFromAny(key.holds["opensAt"]) != "" || key.letterOwed()
}

// letterOwed reports whether the day of the key begins with a letter that is not out.
func (key *recoveryKeyHeld) letterOwed() bool { return stringFromAny(key.holds["letterOwedAt"]) != "" }

// time is a time on the key's row. One that is there and cannot be read is a failure, and not
// a time that is over.
func (key *recoveryKeyHeld) time(field string) (time.Time, error) {
	stored := stringFromAny(key.holds[field])
	if stored == "" {
		return time.Time{}, nil
	}
	at, err := time.Parse(time.RFC3339Nano, stored)
	if err != nil {
		return time.Time{}, fmt.Errorf("recovery key %s: %s cannot be read: %w", key.id, field, err)
	}
	return at, nil
}

// suspendedSince reports whether somebody was not active at any time since then.
func suspendedSince(ctx context.Context, tx bun.IDB, person string, then time.Time) (bool, error) {
	return tx.NewSelect().Model((*memorynodes.MemoryNode)(nil)).Where("concept = ?", conceptIdentityUser).
		Where("id IN (?)", bun.In([]string{person, conceptIdentityUser + ":" + person})).
		Where(`"createdAt" > ? AND payload->>'active' IS DISTINCT FROM 'true'`, then).Exists(ctx)
}

// lastTouchOf is when a passkey of somebody was last used, of those that still work.
func lastTouchOf(ctx context.Context, tx bun.IDB, person string) (last time.Time, err error) {
	var rows []memorynodes.MemoryNode
	if err := tx.NewSelect().Model(&rows).DistinctOn("id").Where("concept = ?", conceptIdentityIdentity).
		Where("payload->>'identityType' = 'passkey'").Where("payload->>'userId' IN (?)", bun.In([]string{person, conceptIdentityUser + ":" + person})).
		OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
		return last, err
	}
	for _, row := range rows {
		p := accountRowPayload(row)
		holds, _ := p["credentials"].(map[string]any)
		if at, err := time.Parse(time.RFC3339Nano, stringFromAny(holds["lastUsedAt"])); err == nil && boolFromAny(p["active"]) && at.After(last) {
			last = at
		}
	}
	return last, nil
}

// AskToUseRecoveryKey is asked by whoever comes with a recovery key, before they are asked for
// a new passkey. It begins the day that the key waits, unless one runs already or none is
// needed (the file header).
func (e *MemQLEngine) AskToUseRecoveryKey(ctx context.Context, in RecoveryKeyUse) (RecoveryKeyAsked, error) {
	var out RecoveryKeyAsked
	err := e.whileKeyHeld(ctx, in, "recoveryKeyAsked", func(ctx context.Context, w *accountAccessWriter, key *recoveryKeyHeld) error {
		day, err := key.day(ctx, w.tx, in)
		if err != nil {
			return err
		}
		if out = (RecoveryKeyAsked{Opens: day.opens, OpensAt: day.until, LetterOwed: day.owed}); day.opens {
			return nil
		}
		if out.CalledOffAt, err = key.time("calledOffAt"); err != nil {
			return err
		}
		if day.runs() {
			return nil
		}
		if !day.calledOff.IsZero() {
			out.CalledOffAt = day.calledOff
			// From where that sign-in came is not known here: whoever brings the key is another.
			if err := w.callOff(ctx, key, day.calledOff, "passkey", "", ""); err != nil {
				return err
			}
		}
		tell, people, owns, err := toldOfRecovery(ctx, w.tx, key.person)
		if err != nil {
			return err
		}
		out.Tell, out.Owns = tell, owns
		last, err := lastTouchOf(ctx, w.tx, key.person)
		if err != nil {
			return err
		}
		asked := in.Now
		if last.After(asked) { // the clock of another node is ahead: that use was before this
			asked = last
		}
		key.holds["askedAt"] = storedTime(asked)
		detail := map[string]any{}
		// Without an address, or where no email goes out, no letter can begin the day.
		if out.LetterOwed = auth.PlacesDecide() && in.Letters && slices.Contains(people, key.person); out.LetterOwed {
			key.holds["opensAt"], key.holds["letterOwedAt"] = "", storedTime(asked)
			detail["waitsForLetter"] = true
		} else {
			out.OpensAt = in.Now.Add(recoveryWait)
			key.holds["opensAt"] = storedTime(out.OpensAt)
			delete(key.holds, "letterOwedAt")
			detail["opensAt"] = storedTime(out.OpensAt)
		}
		if err := w.appendRow(ctx, conceptIdentityIdentity, key.id, key.row); err != nil {
			return err
		}
		for _, reader := range people {
			if err := writeIdentityLetter(ctx, w.tx, LetterRecoveryKey, key.id, storedTime(asked), reader, in.Now); err != nil {
				return err
			}
		}
		return w.recordRecovery(ctx, key, "recovery_key_asked", in.Now, in.SourceIP, in.UserAgent, detail)
	})
	if err != nil {
		return RecoveryKeyAsked{}, err
	}
	return out, nil
}

// readRecovery is what a letter about a recovery key says, and whether that request still waits.
func (letter *IdentityLetter) readRecovery(ctx context.Context, db bun.IDB, now time.Time) (stands bool, err error) {
	row, _, err := authorityRow(ctx, db, conceptIdentityIdentity, letter.row.About)
	if err != nil {
		return false, err
	}
	key := recoveryKeyOf(row, memorynodes.MemoryNode{})
	if !key.asksFor(letter.row.Round) {
		return false, nil
	}
	if letter.OpensAt, err = key.time("opensAt"); err != nil {
		return false, err
	}
	letter.Opened = !letter.OpensAt.IsZero() && !now.Before(letter.OpensAt)
	letter.Own = key.person == letter.row.Recipient
	theirs, _, err := authorityRow(ctx, db, conceptIdentityUser, key.person)
	if err != nil {
		return false, err
	}
	organization, err := organizationOwner(ctx, db)
	letter.Owns = whatIsOwned(key.person, accountRowPayload(theirs), organization)
	return err == nil, err
}

// asksFor reports whether the request that was made at that time still waits.
func (key *recoveryKeyHeld) asksFor(round string) bool {
	return boolFromAny(key.row["active"]) && key.waits() && stringFromAny(key.holds["askedAt"]) == round
}

// recoveryLetterIsOut settles a letter about a recovery key. With the one to the person of the
// key the day begins, if it waited for that.
func (e *MemQLEngine) recoveryLetterIsOut(ctx context.Context, tx bun.Tx, letter identityLetterRow, now time.Time) ([]memorynodes.Node, error) {
	theirs, err := holdPerson(ctx, tx, letter.Recipient)
	if err != nil {
		return nil, err
	}
	if err := lockRowVersions(ctx, tx, conceptIdentityIdentity, letter.About); err != nil {
		return nil, err
	}
	first, err := settleIdentityLetter(ctx, tx, letter.ID, "sent", now)
	if err != nil || !first {
		return nil, err
	}
	row, _, err := authorityRow(ctx, tx, conceptIdentityIdentity, letter.About)
	if err != nil {
		return nil, err
	}
	key := recoveryKeyOf(row, theirs)
	if key.person != letter.Recipient || !key.letterOwed() || !key.asksFor(letter.Round) {
		return nil, nil
	}
	opens := storedTime(now.Add(recoveryWait))
	key.holds["opensAt"] = opens
	delete(key.holds, "letterOwedAt")
	ctx, w := e.newAccountAccessWriter(ctx, tx, &accountAccessState{users: map[string]memorynodes.MemoryNode{key.person: theirs}}, "", accountAuthorityMutation{}, "recoveryLetterIsOut")
	if err := w.appendRow(ctx, conceptIdentityIdentity, key.id, key.row); err != nil {
		return nil, err
	}
	return w.written, w.recordRecovery(ctx, key, "recovery_key_day_began", now, "", "", map[string]any{"opensAt": opens})
}

// recoveryLetterBounced takes back the day of a key that a letter began, if that letter came back.
// The day begins anew with the next one. The caller has marked the letter and holds the row of its
// reader and all authority. sent is when it went out.
func (e *MemQLEngine) recoveryLetterBounced(ctx context.Context, tx bun.Tx, letter identityLetterRow, theirs memorynodes.MemoryNode, sent, now time.Time) ([]memorynodes.Node, error) {
	if !auth.PlacesDecide() {
		return nil, nil // no day begins with a letter
	}
	if err := lockRowVersions(ctx, tx, conceptIdentityIdentity, letter.About); err != nil {
		return nil, err
	}
	row, _, err := authorityRow(ctx, tx, conceptIdentityIdentity, letter.About)
	if err != nil {
		return nil, err
	}
	key := recoveryKeyOf(row, theirs)
	if key.person != letter.Recipient || !key.asksFor(letter.Round) {
		return nil, nil
	}
	opens, err := key.time("opensAt")
	if err != nil {
		return nil, err
	}
	// The database keeps less of a second than the row of the key does.
	if !key.letterOwed() && opens.Sub(sent.Add(recoveryWait)).Abs() > time.Millisecond {
		return nil, nil // it began with the request
	}
	if err := owedAgain(ctx, tx, letter, now, sent.Add(recoveryWait)); err != nil || key.letterOwed() {
		return nil, err
	}
	key.holds["opensAt"], key.holds["letterOwedAt"] = "", storedTime(now)
	ctx, w := e.newAccountAccessWriter(ctx, tx, &accountAccessState{users: map[string]memorynodes.MemoryNode{key.person: theirs}}, "", accountAuthorityMutation{}, "recoveryLetterBounced")
	if err := w.appendRow(ctx, conceptIdentityIdentity, key.id, key.row); err != nil {
		return nil, err
	}
	return w.written, w.recordRecovery(ctx, key, "recovery_key_letter_came_back", now, "", "", map[string]any{})
}

// storedTime is a time as a row holds it.
func storedTime(at time.Time) string { return at.UTC().Format(time.RFC3339Nano) }

// toldOfRecovery is the person of a key and the owners, each of them once, with their ids, and
// what the person owns.
func toldOfRecovery(ctx context.Context, tx bun.IDB, person string) (tell []ToldOfRecovery, ids []string, owns string, err error) {
	organization, err := organizationOwner(ctx, tx)
	if err != nil {
		return nil, nil, "", err
	}
	people, err := authorityRows(ctx, tx, conceptIdentityUser)
	if err != nil {
		return nil, nil, "", err
	}
	for _, row := range people {
		who, p := BareShortId(row.ID), accountRowPayload(row)
		if who == person {
			owns = whatIsOwned(who, p, organization)
		}
		address := strings.TrimSpace(stringFromAny(p["primaryEmail"]))
		if address != "" && (who == person || whatIsOwned(who, p, organization) != "") {
			tell = append(tell, ToldOfRecovery{Address: address, Own: who == person})
			ids = append(ids, who)
		}
	}
	return tell, ids, owns, nil
}

// organizationOwner is who owns the organization of the instance, "" for nobody. Where places
// decide nobody does beside the Owner, whomever the account still names.
func organizationOwner(ctx context.Context, db bun.IDB) (string, error) {
	if auth.PlacesDecide() {
		return "", nil
	}
	account, _, err := authorityRow(ctx, db, conceptAccount, "self")
	return BareShortId(stringFromAny(accountRowPayload(account)["ownerUserId"])), err
}

// whatIsOwned is what somebody owns here: the "instance", its "organization" or nothing.
// Whoever has both roles owns the instance.
func whatIsOwned(who string, row map[string]any, organization string) string {
	switch {
	case activeOwner(row):
		return "instance"
	case who == organization && who != "" && activeAuthorityUser(row):
		return "organization"
	}
	return ""
}

// recoveryNews is what a screen tells somebody about recovery keys, and nil where there is
// nothing to tell:
//
//   - A key waits. Its person hears of it (own), and so do both owners. The answer says when the
//     key opens and what its person owns, and names nobody. While the day has not begun it says
//     letterOwed in place of when.
//   - They own the instance and have no key that anybody fetched (missing). The instance makes
//     one by itself, whose text nobody has seen, and that is none for a person.
//
// It is read anew each time, so it stands for as long as the request does, whatever became of
// the letters.
func (e *MemQLEngine) recoveryNews(ctx context.Context, reader string) (map[string]any, error) {
	db := e.database()
	if db == nil {
		return nil, errors.New("recovery key: this node has no database")
	}
	rows, err := recoveryKeys(ctx, db)
	if err != nil {
		return nil, err
	}
	theirs, _, err := authorityRow(ctx, db, conceptIdentityUser, reader)
	if err != nil {
		return nil, err
	}
	organization, err := organizationOwner(ctx, db)
	if err != nil {
		return nil, err
	}
	owns := whatIsOwned(reader, accountRowPayload(theirs), organization)
	missing := owns == "instance"
	var news map[string]any
	for _, row := range rows {
		key := recoveryKeyOf(row, theirs)
		own, opens := key.person == reader, stringFromAny(key.holds["opensAt"])
		if own && stringFromAny(key.holds["claimedAt"]) != "" {
			missing = false
		}
		if !key.waits() || !own && owns == "" {
			continue
		}
		if !own {
			whose, _, err := authorityRow(ctx, db, conceptIdentityUser, key.person)
			if err != nil {
				return nil, err
			}
			key = recoveryKeyOf(row, whose)
		}
		if !activeAuthorityUser(key.theirs) {
			continue // it opens nothing
		}
		// The reader's own comes before those of others, and then the one that opens first.
		if news == nil || own && news["own"] != true || own == news["own"] && opens < stringFromAny(news["opensAt"]) {
			news = map[string]any{"opensAt": opens, "own": own, "owns": whatIsOwned(key.person, key.theirs, organization)}
			if key.letterOwed() {
				news["letterOwed"] = true
			}
		}
	}
	if news == nil && missing {
		news = map[string]any{"missing": true}
	}
	return news, nil
}

// callOff takes a request back. at is when the person signed in.
func (w *accountAccessWriter) callOff(ctx context.Context, key *recoveryKeyHeld, at time.Time, how, sourceIP, userAgent string) error {
	asked, opened := key.holds["askedAt"], key.holds["opensAt"]
	key.holds["opensAt"], key.holds["calledOffAt"] = "", storedTime(at)
	delete(key.holds, "letterOwedAt")
	if err := w.appendRow(ctx, conceptIdentityIdentity, key.id, key.row); err != nil {
		return err
	}
	return w.recordRecovery(ctx, key, "recovery_key_called_off", at, sourceIP, userAgent, map[string]any{"by": how, "askedAt": asked, "opensAt": opened})
}

// recordRecovery writes what happened to a key into the audit log. It names the key by its id,
// and nobody besides its person.
func (w *accountAccessWriter) recordRecovery(ctx context.Context, key *recoveryKeyHeld, action string, at time.Time, sourceIP, userAgent string, detail map[string]any) error {
	return w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
		"occurredAt": storedTime(at), "category": "identity", "action": action, "outcome": "success", "failureReason": "",
		"actorUserId": conceptIdentityUser + ":" + key.person, "actorEmail": stringFromAny(key.theirs["primaryEmail"]), "actorRole": stringFromAny(key.theirs["role"]),
		"actorIdentityId": "", "targetType": "identity", "targetId": conceptIdentityIdentity + ":" + key.id, "targetEmail": "",
		"detail": detail, "sourceIP": sourceIP, "userAgent": userAgent, "correlationId": w.correlationId, "prevEventHash": "",
	})
}

// UseRecoveryKey spends a key: it ends all by which somebody was its person, and registers
// their new passkey, in one write (the file header).
func (e *MemQLEngine) UseRecoveryKey(ctx context.Context, in RecoveryKeyUse, passkey NewPasskey) error {
	return e.whileKeyHeld(ctx, in, "recoveryKeyUsed", func(ctx context.Context, w *accountAccessWriter, key *recoveryKeyHeld) error {
		day, err := key.day(ctx, w.tx, in)
		if err != nil {
			return err
		}
		if !day.opens {
			if day.calledOff.IsZero() && (day.runs() || stringFromAny(key.holds["calledOffAt"]) == "") {
				return ErrRecoveryWaits
			}
			return ErrRecoveryCalledOff
		}
		now := storedTime(in.Now)
		key.holds["redeemedAt"], key.holds["redeemedFromIP"], key.row["active"] = now, in.SourceIP, false
		if err := w.appendRow(ctx, conceptIdentityIdentity, key.id, key.row); err != nil {
			return err
		}
		epoch, _ := intWithOkFromAny(key.theirs["revocationEpoch"])
		key.theirs["revocationEpoch"] = epoch + 1
		if err := w.appendRow(ctx, conceptIdentityUser, key.person, key.theirs); err != nil {
			return err
		}
		keys, sessions, connections, err := w.endAllAccess(ctx, key.person, now)
		if err != nil {
			return err
		}
		if err := w.endWaysBackOf(ctx, key.person, "recovered", WayBackAct{Actor: key.person, Now: in.Now, SourceIP: in.SourceIP, UserAgent: in.UserAgent}); err != nil {
			return err
		}
		detail := map[string]any{
			"passkeyId": conceptIdentityIdentity + ":" + BareShortId(passkey.ID), "waited": !day.until.IsZero(),
			"signInKeys": keys, "sessions": sessions, "connections": connections,
		}
		if invitation, err := w.cancelOwnerInvitation(ctx, key.person, ""); err != nil {
			return err
		} else if invitation != "" {
			detail["ownerInvitation"] = invitation
		}
		if err := w.appendRow(ctx, conceptIdentityIdentity, passkey.ID, map[string]any{
			"userId": conceptIdentityUser + ":" + key.person, "identityType": "passkey", "label": passkey.Label, "active": true,
			"credentials": map[string]any{
				"credentialId": passkey.CredentialID, "publicKey": passkey.PublicKey, "signCount": passkey.SignCount, "aaguid": passkey.AAGUID,
				"transports": append([]string{}, passkey.Transports...), "backupEligible": passkey.BackupEligible, "backupState": passkey.BackupState,
				"registeredBy": conceptIdentityUser + ":" + key.person, "lastUsedAt": "",
			},
		}); err != nil {
			return err
		}
		return w.recordRecovery(ctx, key, "recovery_key_used", in.Now, in.SourceIP, in.UserAgent, detail)
	})
}

// CallOffRecovery is for a sign-in of somebody for whom a way back waits, before anything
// is made for it. It takes back whatever waits, also once its day is over, and ends a way back
// that the Manager started for them (way_back.go). An error means that
// the sign-in must not go on: whoever signed in would think that they had stopped it.
func (e *MemQLEngine) CallOffRecovery(ctx context.Context, by RecoverySignIn) error {
	db := e.database()
	if db == nil {
		return errors.New("recovery key: this node has no database")
	}
	person := BareShortId(by.Person)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var written []memorynodes.Node
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		theirs, err := holdPerson(ctx, tx, person)
		if err != nil {
			return err
		}
		if by.Passkey != "" {
			// Whoever has a passkey that was removed is not the person any more.
			passkey, _, err := authorityRow(ctx, tx, conceptIdentityIdentity, by.Passkey)
			if err != nil {
				return err
			}
			if !boolFromAny(accountRowPayload(passkey)["active"]) {
				return ErrSignInEnded
			}
		}
		keys, err := holdRecoveryKeys(ctx, tx, person)
		if err != nil {
			return err
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, &accountAccessState{users: map[string]memorynodes.MemoryNode{person: theirs}}, person, accountAuthorityMutation{}, "recoveryKeyCalledOff")
		for _, row := range keys {
			if !recoveryIsWaiting(row) {
				continue
			}
			if err := w.callOff(ctx, recoveryKeyOf(row, theirs), by.Now, by.How, by.SourceIP, by.UserAgent); err != nil {
				return err
			}
		}
		if err := w.endWaysBackOf(ctx, person, "signed-in", WayBackAct{Actor: person, Now: by.Now, SourceIP: by.SourceIP, UserAgent: by.UserAgent}); err != nil {
			return err
		}
		written = w.written
		return nil
	})
	if err != nil {
		return err
	}
	e.announceAccountAccessWrites(ctx, person, written)
	return nil
}

// endRecoveryKeysOf ends the recovery keys of somebody who has handed the instance on, with
// whatever waits for one. by is whoever took it over. The caller holds the lock of all authority.
func (w *accountAccessWriter) endRecoveryKeysOf(ctx context.Context, former, by string, now time.Time) error {
	keys, err := holdRecoveryKeys(ctx, w.tx, former)
	if err != nil {
		return err
	}
	taker := accountRowPayload(w.s.users[by])
	for _, row := range keys {
		key := recoveryKeyOf(row, memorynodes.MemoryNode{})
		key.row["active"] = false
		if err := w.appendRow(ctx, conceptIdentityIdentity, key.id, key.row); err != nil {
			return err
		}
		if err := w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
			"occurredAt": storedTime(now), "category": "admin", "action": "recovery_key_revoked", "outcome": "success",
			"actorUserId": conceptIdentityUser + ":" + by, "actorEmail": taker["primaryEmail"], "actorRole": taker["role"],
			"targetType": "user", "targetId": former, "correlationId": w.correlationId,
			"detail": map[string]any{"recoveryKeyId": conceptIdentityIdentity + ":" + key.id, "madeBy": stringFromAny(key.holds["mintedBy"]), "reason": "ownership_accept"},
		}); err != nil {
			return err
		}
	}
	return nil
}

// recoveryKeyOf is a key as its row is stored, with its person's row.
func recoveryKeyOf(row, theirs memorynodes.MemoryNode) *recoveryKeyHeld {
	key := &recoveryKeyHeld{id: BareShortId(row.ID), row: accountRowPayload(row), theirs: accountRowPayload(theirs)}
	key.person = personOfRecoveryKey(key.row)
	key.holds, _ = key.row["credentials"].(map[string]any)
	return key
}

// recoveryIsWaiting reports whether somebody asked to use the key and nobody called it off.
func recoveryIsWaiting(row memorynodes.MemoryNode) bool {
	return recoveryKeyOf(row, memorynodes.MemoryNode{}).waits()
}

// recoveryKeys are all recovery keys that are still good, by id.
func recoveryKeys(ctx context.Context, db bun.IDB) (rows []memorynodes.MemoryNode, err error) {
	keys := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).DistinctOn("id").Column("id", "concept", "createdAt", "payload").
		Where("concept = ?", conceptIdentityIdentity).Where("payload->>'identityType' = 'recovery_key'").OrderExpr(`id ASC, "createdAt" DESC`)
	err = db.NewSelect().TableExpr("(?) AS newest", keys).ColumnExpr("*").Where("payload->>'active' = 'true'").OrderExpr("id").Scan(ctx, &rows)
	return rows, err
}

// recoveryKeysOf are those of one person.
func recoveryKeysOf(ctx context.Context, db bun.IDB, person string) ([]memorynodes.MemoryNode, error) {
	rows, err := recoveryKeys(ctx, db)
	return slices.DeleteFunc(rows, func(row memorynodes.MemoryNode) bool { return personOfRecoveryKey(accountRowPayload(row)) != person }), err
}

// holdRecoveryKeys are those of one person, read again once nobody else can change them.
func holdRecoveryKeys(ctx context.Context, tx bun.Tx, person string) ([]memorynodes.MemoryNode, error) {
	keys, err := recoveryKeysOf(ctx, tx, person)
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	ids := make([]string, len(keys))
	for i, row := range keys {
		ids[i] = row.ID
	}
	if err := lockVersionsOfRows(ctx, tx, ids); err != nil {
		return nil, err
	}
	return recoveryKeysOf(ctx, tx, person)
}
