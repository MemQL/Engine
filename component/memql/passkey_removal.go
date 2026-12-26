package memql

// passkey_removal.go -- A PASSKEY IS REMOVED, by its person or by the Instance Owner.
//
// It opens nothing from then on. Its row stays, ended, so that its credential id stays taken:
// the authenticator still has the key, and must not come back as another passkey.
//
// What somebody signed in or connected with it ends in the same write: sessions, an
// assistant's connections, and the codes, tickets and approvals that would still turn into
// one. So does the open invitation to an owner role that was sent with it, and each link for
// another passkey that the person made for themselves and nobody used yet. Whoever removes a
// passkey may do it because somebody else has it.
//
// # Which sign-ins go on
//
// The ones that the person made with another passkey that they still have. A device that is lost
// may be signed in by a letter as well, often as its passkey was made there, and nobody can
// tell. So every other sign-in ends too, and with somebody's last passkey that is every one.
// When the owner of the instance removes one of somebody else's, every sign-in ends as well. An
// assistant's connection signs nobody in, and goes by the passkey that made it.
//
// # Who may
//
// Their own: everybody, but not the last way in. Whoever removed that could not come back, so
// they are told to add another passkey first. Another one's: whoever has the owner's role on
// the instance, the last one as well, because they can give that person a new way in. That is
// asked here, under the lock that a change of owner holds.
//
// # A sign-in at the same moment
//
// Whoever writes a session or a code that names a passkey holds the write to that passkey's
// row (component/identity, Store.letIn). This takes the lock of that row before it looks
// for them. So such a write is stored before, and is found here, or it is refused.
//
// The locks are taken in the order of address_shown.go: the person, all authority, the rows.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// PasskeyRemoval is a passkey to be removed: whose it is, who removes it, and from where.
type PasskeyRemoval struct {
	PasskeyID, Person, By string
	Ways                  WaysIn
	SourceIP, UserAgent   string
}

// WaysIn is what lets people in here besides a passkey, as the settings of the sign-in node
// have it: whether it sends sign-in emails, and whether people come through a company's
// directory.
type WaysIn struct{ Letters, Directory bool }

// PasskeyRemoved is what a removal did. AlreadyRemoved says that the passkey was removed
// before, and that nothing was written. EverySignIn says that no sign-in of the person goes on.
type PasskeyRemoved struct {
	AlreadyRemoved, EverySignIn bool
	Sessions, Connections       int
}

var (
	// ErrNoSuchPasskey is the answer for an id that is no passkey of that person.
	ErrNoSuchPasskey = &BuiltinRefusal{
		Status: 5, // NotFound
		Code:   "unknown_passkey", Sentence: "there is no such passkey of this person",
	}
	// ErrLastWayIn refuses somebody who would shut themselves out.
	ErrLastWayIn = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "last_way_in", Sentence: "this passkey is the only way in that the person has. They add another one first, and then remove this one",
	}
	// ErrPasskeyOfAnother refuses whoever is neither the person nor the owner of the instance.
	ErrPasskeyOfAnother = &BuiltinRefusal{
		Status: 7, // PermissionDenied
		Code:   "instance_owner_required", Sentence: "somebody else's passkey is removed by the owner of the instance and by nobody else",
	}
)

// RemovePasskey removes a passkey (the file header). A refusal is a BuiltinRefusal. Any other
// error leaves everything as it was, and whoever asked tries again.
func (e *MemQLEngine) RemovePasskey(ctx context.Context, in PasskeyRemoval) (PasskeyRemoved, error) {
	var out PasskeyRemoved
	db := e.database()
	if db == nil {
		return out, errors.New("passkey removal: this node has no database")
	}
	person, by, passkey := BareShortId(in.Person), BareShortId(in.By), BareShortId(in.PasskeyID)
	if person == "" || by == "" || passkey == "" {
		return out, ErrNoSuchPasskey
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var written []memorynodes.Node
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		theirs, err := holdPerson(ctx, tx, person)
		if err != nil {
			return err
		}
		remover, _, err := authorityRow(ctx, tx, conceptIdentityUser, by)
		if err != nil {
			return err
		}
		removes := accountRowPayload(remover)
		if by != person && !activeOwner(removes) || !activeAuthorityUser(removes) {
			return ErrPasskeyOfAnother
		}
		if err := lockRowVersions(ctx, tx, conceptIdentityIdentity, passkey); err != nil {
			return err
		}
		row, found, err := authorityRow(ctx, tx, conceptIdentityIdentity, passkey)
		if err != nil {
			return err
		}
		holds := accountRowPayload(row)
		if !found || holds["identityType"] != "passkey" || BareShortId(stringFromAny(holds["userId"])) != person {
			return ErrNoSuchPasskey
		}
		if !boolFromAny(holds["active"]) {
			out.AlreadyRemoved = true
			return nil
		}
		comesBack, others, err := hasWayInBesides(ctx, tx, person, accountRowPayload(theirs), row.ID, in.Ways)
		if err != nil {
			return err
		}
		if by == person && !comesBack {
			return ErrLastWayIn
		}

		now := time.Now().UTC().Format(time.RFC3339Nano)
		ctx, w := e.newAccountAccessWriter(ctx, tx, &accountAccessState{users: map[string]memorynodes.MemoryNode{}}, by, accountAuthorityMutation{}, "passkeyRemoval")
		holds["active"] = false
		if err := w.appendRow(ctx, conceptIdentityIdentity, passkey, holds); err != nil {
			return err
		}
		if by != person {
			others = nil
		}
		out.EverySignIn = len(others) == 0
		if out.Sessions, out.Connections, err = w.endSignIns(ctx, person, passkey, by, now, others); err != nil {
			return err
		}
		detail := map[string]any{"userId": conceptIdentityUser + ":" + person, "own": by == person, "sessions": out.Sessions, "connections": out.Connections}
		if invitation, err := w.cancelOwnerInvitation(ctx, person, passkey); err != nil {
			return err
		} else if invitation != "" {
			detail["ownerInvitation"] = invitation
		}
		if err := w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
			"occurredAt": now, "category": "identity", "action": "passkey_removed", "outcome": "success", "failureReason": "",
			"actorUserId": conceptIdentityUser + ":" + by, "actorEmail": stringFromAny(removes["primaryEmail"]), "actorRole": stringFromAny(removes["role"]),
			"actorIdentityId": "", "targetType": "passkeyIdentity", "targetId": conceptIdentityIdentity + ":" + passkey, "targetEmail": "",
			"detail": detail, "sourceIP": in.SourceIP, "userAgent": in.UserAgent, "correlationId": w.correlationId, "prevEventHash": "",
		}); err != nil {
			return err
		}
		written = w.written
		return nil
	})
	if err != nil {
		return PasskeyRemoved{}, err
	}
	e.announceAccountAccessWrites(ctx, by, written)
	return out, nil
}

// hasWayInBesides reports whether somebody can sign in, leaving one passkey out: with another
// one, by an email that this instance would send them, or through the directory that they have
// come by. An address that was verified once is none of these. others are the passkeys that they
// have besides it. It is asked before a passkey is removed, and before a recovery key opens
// (recovery_key_use.go), which leaves none out.
func hasWayInBesides(ctx context.Context, tx bun.IDB, person string, row map[string]any, passkey string, ways WaysIn) (comesBack bool, others []string, err error) {
	theirs := func(kind string) (ids []string, err error) {
		err = tx.NewRaw(`SELECT id FROM (
				SELECT DISTINCT ON (id) id, payload FROM "MemoryNodes" WHERE concept = ? AND payload->>'userId' IN (?) ORDER BY id, "createdAt" DESC
			) newest WHERE id <> ? AND payload->>'active' = 'true' AND payload->>'identityType' = ?`,
			conceptIdentityIdentity, bun.In([]string{person, conceptIdentityUser + ":" + person}), passkey, kind).Scan(ctx, &ids)
		return ids, err
	}
	if others, err = theirs("passkey"); err != nil {
		return false, nil, err
	}
	directory, err := theirs("oidc")
	return len(others) > 0 || ways.Letters && letterSignsIn(row) || ways.Directory && len(directory) > 0, others, err
}

// letterSignsIn reports whether a sign-in email to the address on somebody's row would let
// them in, going by the row alone. Whether the instance sends any is for its settings to say.
func letterSignsIn(person map[string]any) bool {
	return activeAuthorityUser(person) && strings.TrimSpace(stringFromAny(person["primaryEmail"])) != "" &&
		(addressNotShown(person) || strings.TrimSpace(stringFromAny(person["signInPolicy"])) != "passkey_only")
}

// endSignIns ends every good row by which somebody is signed in, or is about to be, but for what
// they opened with one of the passkeys in goOn. Of an assistant's connections it ends the ones
// that this passkey made, and of the links for another passkey the person's own (the file
// header). The passkey's own row is not among them.
func (w *accountAccessWriter) endSignIns(ctx context.Context, person, passkey, by, now string, goOn []string) (sessions, connections int, err error) {
	reason := "admin"
	if by == person {
		reason = "user_action"
	}
	for _, access := range accessOfPeople {
		if access.concept == conceptIdentityIdentity {
			continue
		}
		if access.concept == conceptIdentityAuthSession {
			access.end = func(row map[string]any, now string) { row["revokedAt"], row["revokedReason"] = now, reason }
		}
		ended, err := w.endAccess(ctx, access, person, now, func(row map[string]any) bool {
			with := BareShortId(stringFromAny(row["identityId"]))
			switch {
			case access.concept == conceptIdentityEnrolmentToken:
				return BareShortId(stringFromAny(row["issuedBy"])) == person
			case row["source"] == "assistant":
				return with == passkey
			}
			return !slices.ContainsFunc(goOn, func(other string) bool { return BareShortId(other) == with })
		})
		if err != nil {
			return 0, 0, err
		}
		for _, row := range ended {
			switch {
			case access.concept == conceptIdentityAuthSession && stringFromAny(row["source"]) == "assistant":
				connections++
			case access.concept == conceptIdentityAuthSession:
				sessions++
			}
		}
	}
	return sessions, connections, nil
}
