package memql

// address_not_shown.go -- UNTIL THEIR ADDRESS IS SHOWN SOMEBODY WORKS, MANAGES NOBODY, AND
// LEAVES NOTHING THAT LASTS.
//
// Whoever came in by the link of an invitation may be another than the one it was for
// (address_shown.go). They work, and what lets them in ends when the address is shown: a
// passkey, a session, an assistant's connection. What would go on without any of those they do
// not do (refuseUntilAddressIsShown):
//
//   - They make no personal token, badge, account token or recovery key, for themselves or for
//     anybody, and they do not ask for their account to be deleted.
//   - They let nobody in. They invite nobody, give nobody a link for a passkey, and approve
//     nothing that a machine asks: what it gets for that may have no end.
//   - They change nothing about others: no place, role, group, app or account, and nobody's
//     access. The operations that do are refused to them before they begin (startForPerson).
//   - They get nothing from an app that goes on after their session. Which of its operations
//     give that, the app says itself (IntegrationCapability.Outlasts).
//
// What only takes away stays possible (onlyTakesAway): they leave a group or an account
// themselves, and call an invitation off.
//
// They sign in once by email or through the directory first.
//
// It goes by who asks for it, also where the server writes it in its own name. What an
// administrator does for such a person or to them is done, and what lets them in by it ends
// with the rest when the address is shown.
//
// Of what does end they have only so much at a time (limitWaysIn), whoever makes it for them:
// the first letter waits until all of it has ended.
//
// # When the address is shown at the same moment
//
// The mark goes once and never comes back, and the write that takes it away ends all by which
// somebody was that person until then. So their row is read here first. While it has the mark,
// nothing is stored. When it had one, their credential is asked about once more: whoever was
// asked about it before the row was read may have had their access ended in between. After that
// there is nothing left that could end it.

import (
	"context"
	"fmt"
	"sync"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
)

// ErrOwnAddressNotShown is what somebody with the mark is refused with. The code is the one of
// a handover to them (ErrAddressNotShown), and a client keys its own words on it.
var ErrOwnAddressNotShown = &BuiltinRefusal{
	Status: 9, // FailedPrecondition
	Code:   ErrAddressNotShown.Code,
	Sentence: "nobody has shown yet that the address of whoever asks is theirs. Until then they manage nobody, and make nothing that outlasts their session. " +
		"They came in by the link of an invitation, and sign in once by email or through the directory first",
}

// errMarkUnread is the answer where that could not be read. Nobody was refused, so whoever asks
// tries again. Its code is that of an account that could not be read (accountUnread).
var errMarkUnread = &BuiltinRefusal{
	Status:   14, // Unavailable
	Code:     CodeAccountAccessUnavailable,
	Sentence: "whether whoever asks has shown their address could not be read just now; try again",
}

// mostWaysIn is how many ways in somebody has at a time while they have the mark: passkeys,
// sessions, connections, and codes that become one of them. It is far more than a person needs,
// and few enough to be ended in a moment by the first letter (AddressShown).
const mostWaysIn = 300

// ErrTooManyWaysIn refuses one more.
var ErrTooManyWaysIn = &BuiltinRefusal{
	Status: 8, // ResourceExhausted
	Code:   ErrAddressNotShown.Code,
	Sentence: "nobody has shown yet that this person's address is theirs, and they are signed in too many times. " +
		"They sign in once by email or through the directory first, or end a session",
}

// limitWaysIn is asked where a row is stored that lets somebody in, when it comes to name them.
// Two that are stored at the same moment may both find room for the last one.
func (e *MemQLEngine) limitWaysIn(ctx context.Context, concept string, stored, row map[string]any) error {
	if kind := stringFromAny(row["identityType"]); concept == conceptIdentityIdentity && kind != "passkey" && !lastingKeys[kind] {
		return nil // a letter's, or the directory's: whoever has it has shown the address
	}
	who := ""
	for _, access := range accessOfPeople {
		if access.concept != concept {
			continue
		}
		for _, field := range access.names {
			if id := BareShortId(stringFromAny(row[field])); id != "" && id != BareShortId(stringFromAny(stored[field])) {
				who = id
			}
		}
	}
	if who == "" {
		return nil
	}
	db := e.database()
	if db == nil {
		return fmt.Errorf("%s: whether they have shown their address could not be read: %w", concept, errNoAccountDatabase)
	}
	read, _, err := authorityRow(ctx, db, conceptIdentityUser, who)
	if err != nil {
		return fmt.Errorf("%s: whether they have shown their address could not be read: %w", concept, err)
	}
	if !addressNotShown(accountRowPayload(read)) {
		return nil
	}
	have := 0
	for _, access := range accessOfPeople {
		rows, err := access.goodRows(ctx, db, who, nil)
		if err != nil {
			return fmt.Errorf("%s: how often they are signed in could not be read: %w", concept, err)
		}
		if have += len(rows); have >= mostWaysIn {
			return ErrTooManyWaysIn
		}
	}
	return nil
}

// lastingKeys are the kinds of v1:identity:identity that go on without whoever made them.
var lastingKeys = map[string]bool{"api_key": true, "badge": true, "account_token": true, "recovery_key": true}

// makesLasting is whether a write makes a key of one of these kinds good.
func makesLasting(concept string, stored, row map[string]any) bool {
	return concept == conceptIdentityIdentity && lastingKeys[stringFromAny(row["identityType"])] && boolFromAny(row["active"]) && !boolFromAny(stored["active"])
}

// callersPersonKey is where the context of an operation has the person who called it.
type callersPersonKey struct{}

// callersPerson is a person who called an operation, and with outer whoever called the one
// that this one was called from. They are asked about once, and the answer holds for the rest
// of the operation.
type callersPerson struct {
	id    string
	ctx   context.Context // as they called
	outer *callersPerson
	takes bool // onlyTakesAway: they are asked nothing for what it stores

	once    sync.Once
	refused error
}

func callerOf(ctx context.Context) *callersPerson {
	caller, _ := ctx.Value(callersPersonKey{}).(*callersPerson)
	return caller
}

// asked is refuseIfNotShown for the caller and for whoever called before them.
func (c *callersPerson) asked(ctx context.Context, db bun.IDB) error {
	c.once.Do(func() {
		if c.outer != nil {
			c.refused = c.outer.asked(ctx, db)
		}
		if c.refused == nil {
			c.refused = refuseIfNotShown(ctx, db, c.id, c.ctx)
		}
	})
	return c.refused
}

// onlyTakesAway is whether an operation of the list does nothing but take away: somebody's own
// place in a group or an account, or an invitation that nobody has accepted yet. Whoever may do
// it may do it also while they have the mark.
func onlyTakesAway(executor string, args map[string]any) bool {
	switch executor {
	case "integration.identity.personInvitationCallOff":
		return true
	case "accountAccessUpdate":
		operation := stringFromAny(args["operation"])
		return operation == "leave" || operation == "revokeInvitation"
	}
	return false
}

// startForPerson is asked before an operation's handler runs, as startOperation is: an
// operation of its list is refused to a person with the mark, and so is one of an app that says
// that what it gives lasts (IntegrationCapability.Outlasts). The context that it answers has
// who called, for what the handler stores in the server's name or in the system's.
func (e *MemQLEngine) startForPerson(ctx context.Context, executor string, args map[string]any) (context.Context, error) {
	caller := callerOf(ctx)
	if ac, _ := auth.AccessFromContext(ctx); actorIsAPerson(ac) {
		caller = &callersPerson{id: BareShortId(ac.UserId), ctx: ctx, outer: caller, takes: onlyTakesAway(executor, args)}
		ctx = context.WithValue(ctx, callersPersonKey{}, caller)
	}
	db := e.database()
	asks := authorityOperations[executor] || e.builtinOutlasts[executor]
	if caller == nil || caller.takes || !asks || db == nil { // without rows there is nobody
		return ctx, nil
	}
	return ctx, caller.asked(ctx, db)
}

// refuseIfNotShown refuses somebody who has the mark, and asks about the credential that they
// came with where they had one.
func refuseIfNotShown(ctx context.Context, db bun.IDB, uid string, came context.Context) error {
	read, _, err := authorityRow(ctx, db, conceptIdentityUser, uid)
	if err != nil && ctx.Err() != nil { // they have left, and are told that they did
		return fmt.Errorf("whether whoever asks has shown their address was not read: %w", err)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errMarkUnread, err)
	}
	person := accountRowPayload(read)
	if addressNotShown(person) {
		return ErrOwnAddressNotShown
	}
	if stringFromAny(person["letInBy"]) != "" {
		return auth.CredentialStands(came)
	}
	return nil
}

// refuseUntilAddressIsShown is asked where a row is stored that says who may do what, with the
// row as it was and as it will be. Whoever asks for it is the actor, whoever called the
// operation that stores it, and whom the row names as the one it comes from: the server writes
// some in its own name.
func (e *MemQLEngine) refuseUntilAddressIsShown(ctx context.Context, concept, id string, stored, row map[string]any, meta writeMeta) error {
	db := e.database()
	if db == nil && authorityKinds[concept] {
		return fmt.Errorf("%w: %w", errMarkUnread, errNoAccountDatabase)
	}
	return refuseWriteUntilShown(ctx, db, concept, id, stored, row, meta)
}

func refuseWriteUntilShown(ctx context.Context, db bun.IDB, concept, id string, stored, row map[string]any, meta writeMeta) error {
	if !authorityKinds[concept] {
		return nil
	}
	theirs := func(uid string) bool { return theirOwn(uid, concept, id, stored, row, meta) }
	var err error
	seen := map[string]bool{"": true}
	for caller := callerOf(ctx); caller != nil && err == nil; caller = caller.outer {
		if seen[caller.id] = true; caller.takes {
			break // whoever called before them asked for that too
		}
		if !theirs(caller.id) {
			err = caller.asked(ctx, db)
		}
	}
	if ac, _ := auth.AccessFromContext(ctx); err == nil && actorIsAPerson(ac) {
		if uid := BareShortId(ac.UserId); !seen[uid] && !theirs(uid) {
			seen[uid] = true
			err = refuseIfNotShown(ctx, db, uid, ctx)
		}
	}
	for _, uid := range comesFrom(concept, stored, row) {
		if err == nil && !seen[uid] {
			err = refuseIfNotShown(ctx, db, uid, ctx)
		}
	}
	if err != nil && err != ErrOwnAddressNotShown {
		return fmt.Errorf("%s: %w", concept, err)
	}
	return err
}

// comesFrom is whom a new row names as the one it comes from: who made a key that lasts, who
// invites, who gave a link for a passkey, and who approved what a machine asks.
func comesFrom(concept string, stored, row map[string]any) []string {
	named := func(from map[string]any, fields ...string) (who []string) {
		for _, field := range fields {
			who = append(who, BareShortId(stringFromAny(from[field])))
		}
		return who
	}
	switch {
	case makesLasting(concept, stored, row):
		key, _ := row["credentials"].(map[string]any)
		return named(key, "registeredBy", "mintedBy")
	case concept == conceptIdentityInvitation && stored == nil:
		return named(row, "inviterId")
	case concept == conceptIdentityEnrolmentToken && stored == nil:
		return named(row, "issuedBy")
	case approvesMachine(concept, stored, row):
		return named(row, "approvedBy")
	}
	return nil
}

// approvesMachine is whether a write is somebody's yes to what a machine asks. An assistant's
// request names whose assistant it is.
func approvesMachine(concept string, stored, row map[string]any) bool {
	return concept == conceptIdentityApproval && stringFromAny(row["userId"]) == "" &&
		stringFromAny(row["approvedBy"]) != "" && stringFromAny(stored["approvedBy"]) == ""
}

// theirOwn is whether a write is about nobody else than this person and nothing that lasts: who
// they are, and what lets them in, which ends with the mark. The end of an invitation is
// anybody's who may call it off. A link for a passkey is made for
// them, and they only use it. A request for a letter, one that a machine makes, and what
// answers either say nothing about anybody until it is theirs.
func theirOwn(uid, concept, id string, stored, row map[string]any, meta writeMeta) bool {
	are := func(nobodyToo bool, fields ...string) bool {
		named := nobodyToo
		for _, version := range []map[string]any{stored, row} {
			for _, field := range fields {
				switch BareShortId(stringFromAny(version[field])) {
				case "":
				case uid:
					named = true
				default:
					return false
				}
			}
		}
		return named
	}
	switch concept {
	case conceptIdentityUser:
		return BareShortId(id) == uid && !meta.asksForDeletion
	case conceptIdentityIdentity:
		return are(false, "userId") && !makesLasting(concept, stored, row)
	case conceptIdentityAuthSession:
		return are(false, "userId", "subject")
	case conceptIdentityAuthCode, conceptIdentityConnectTicket:
		return are(false, "userId")
	case conceptIdentityEnrolmentToken:
		return are(false, "userId") && stored != nil
	case conceptIdentityDeviceCode:
		return are(true, "approvedByUserId")
	case conceptIdentityApproval:
		return are(true, "userId") && !approvesMachine(concept, stored, row)
	case conceptIdentityInvitation:
		return boolFromAny(stored["active"]) && !boolFromAny(row["active"])
	case "v1:identity:magicLinkRequest", "v1:identity:approvalLink":
		return true
	}
	return false
}
