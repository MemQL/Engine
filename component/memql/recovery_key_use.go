package memql

// recovery_key_use.go -- A RECOVERY KEY GETS ITS PERSON BACK IN.
//
// With no way in left it opens at once. While one is on record nobody here can know that it is
// lost, so the key opens a day after somebody asked, the owners are told, and whoever still
// comes in calls it off.
//
// The day is on the row of the key: it outlasts every node and is the same at each of them. A
// request waits while the row is active and has opensAt.
//
//   - Asked for: askedAt and opensAt are set. Asking again changes neither.
//   - Called off, by any sign-in of the person: opensAt is cleared, and calledOffAt says when.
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
// here, the time, and from where they come.
type RecoveryKeyUse struct {
	KeyID               string
	Ways                WaysIn
	Now                 time.Time
	SourceIP, UserAgent string
}

// RecoveryKeyAsked is the answer to whoever wants to use a recovery key. Opens says that they
// can now. Otherwise OpensAt is when they can. The call that began the day, and no other, says
// in Tell who has to hear of it, and in Owns what the person of the key owns, the "instance",
// its "organization" or nothing. CalledOffAt is when an earlier request was called off, if one
// was.
type RecoveryKeyAsked struct {
	Opens       bool
	OpensAt     time.Time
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

// opens reports whether the key opens now. If it does not, until is when it will, and zero
// while nobody waits, or where the day does not count (suspendedSince). calledOff is a sign-in
// since the request that did not take it back itself: at a node of the release before, or where
// that could not be stored.
func (key *recoveryKeyHeld) opens(ctx context.Context, tx bun.IDB, in RecoveryKeyUse) (opens bool, until, calledOff time.Time, err error) {
	wayIn, _, err := hasWayInBesides(ctx, tx, key.person, key.theirs, "", in.Ways)
	if err != nil || !wayIn {
		return err == nil, until, calledOff, err
	}
	if stringFromAny(key.holds["opensAt"]) == "" {
		return false, until, calledOff, nil
	}
	if until, err = key.time("opensAt"); err != nil {
		return false, until, calledOff, err
	}
	asked, err := key.time("askedAt")
	if err != nil {
		return false, until, calledOff, err
	}
	if away, err := suspendedSince(ctx, tx, key.person, asked); err != nil || away {
		return false, time.Time{}, calledOff, err
	}
	touched, err := lastTouchOf(ctx, tx, key.person)
	if err != nil {
		return false, until, calledOff, err
	}
	if touched.After(asked) {
		return false, time.Time{}, touched, nil
	}
	return !in.Now.Before(until), until, calledOff, nil
}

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
		opens, until, touched, err := key.opens(ctx, w.tx, in)
		if err != nil {
			return err
		}
		if out = (RecoveryKeyAsked{Opens: opens, OpensAt: until}); opens {
			return nil
		}
		if out.CalledOffAt, err = key.time("calledOffAt"); err != nil {
			return err
		}
		if !until.IsZero() {
			return nil
		}
		if !touched.IsZero() {
			out.CalledOffAt = touched
			// From where that sign-in came is not known here: whoever brings the key is another.
			if err := w.callOff(ctx, key, touched, "passkey", "", ""); err != nil {
				return err
			}
		}
		if out.Tell, out.Owns, err = toldOfRecovery(ctx, w.tx, key.person); err != nil {
			return err
		}
		last, err := lastTouchOf(ctx, w.tx, key.person)
		if err != nil {
			return err
		}
		asked := in.Now
		if last.After(asked) { // the clock of another node is ahead: that use was before this
			asked = last
		}
		out.OpensAt = in.Now.Add(recoveryWait)
		key.holds["askedAt"], key.holds["opensAt"] = storedTime(asked), storedTime(out.OpensAt)
		if err := w.appendRow(ctx, conceptIdentityIdentity, key.id, key.row); err != nil {
			return err
		}
		return w.recordRecovery(ctx, key, "recovery_key_asked", in.Now, in.SourceIP, in.UserAgent, map[string]any{"opensAt": storedTime(out.OpensAt)})
	})
	if err != nil {
		return RecoveryKeyAsked{}, err
	}
	return out, nil
}

// storedTime is a time as a row holds it.
func storedTime(at time.Time) string { return at.UTC().Format(time.RFC3339Nano) }

// toldOfRecovery is the person of a key and the owners, each of them once, and what the person
// owns.
func toldOfRecovery(ctx context.Context, tx bun.IDB, person string) (tell []ToldOfRecovery, owns string, err error) {
	organization, err := organizationOwner(ctx, tx)
	if err != nil {
		return nil, "", err
	}
	people, err := authorityRows(ctx, tx, conceptIdentityUser)
	if err != nil {
		return nil, "", err
	}
	for _, row := range people {
		who, p := BareShortId(row.ID), accountRowPayload(row)
		if who == person {
			owns = whatIsOwned(who, p, organization)
		}
		address := strings.TrimSpace(stringFromAny(p["primaryEmail"]))
		if address != "" && (who == person || whatIsOwned(who, p, organization) != "") {
			tell = append(tell, ToldOfRecovery{Address: address, Own: who == person})
		}
	}
	return tell, owns, nil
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
//     key opens and what its person owns, and names nobody.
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
		if opens == "" || !own && owns == "" {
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
		opens, until, touched, err := key.opens(ctx, w.tx, in)
		if err != nil {
			return err
		}
		if !opens {
			if touched.IsZero() && (!until.IsZero() || stringFromAny(key.holds["calledOffAt"]) == "") {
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
		detail := map[string]any{
			"passkeyId": conceptIdentityIdentity + ":" + BareShortId(passkey.ID), "waited": !until.IsZero(),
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

// CallOffRecovery is for a sign-in of somebody with a recovery key that waits, before anything
// is made for it. It takes back whatever waits, also once its day is over. An error means that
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
	return stringFromAny(recoveryKeyOf(row, memorynodes.MemoryNode{}).holds["opensAt"]) != ""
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
