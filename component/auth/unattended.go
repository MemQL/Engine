package auth

import (
	"context"
	"strings"
)

// UNATTENDED WORK.
//
// The client boundary (component/memql/client_boundary.go) lets primary staff
// reach a client account's rows only when that account admitted them. It
// judges a PERSON reading or writing. Some work is not a person at all: the
// server acts for a row of one account with nobody watching, and borrows the
// authority of the row's owner to do it. Nothing changes a row's owner, so that
// owner can be a primary person the account removed or never placed. Judged as
// that owner, the server's own work for the row would be refused because the
// client never admitted the person who happens to own it, and the work would
// stop for a decision nobody made about it. The instance's own account is such
// an account too once its ownership is separate: the Instance Owner, who owns
// its older rows, may hold no role in it.
//
// The key below marks such work, with the account it is done for, so the
// boundary can tell "the owner is reading" from "the server is acting for this
// account's row in the owner's name". For a person it judges, the boundary adds
// the marked account to the accounts they reach, exempts it from the role test
// on a write, and answers a capability decision about it as it did before
// client approval (client_boundary.go, account_access_policy.go). Of anybody
// else only a Viewer of the instance's own account is held back, and work marked
// for that account is not a Viewer's (primary_viewer.go). Who marks, and who does
// not on purpose, is ContextWithUnattendedAccount's doc comment.
//
// # Why a context key and not an AccessContext field
//
// For the reason the call's account is one (call_account.go): the
// AccessContext is rebuilt many times beneath one call, and a field on it would
// be dropped at each rebuild. The mark is a fact about the call.
//
// # What it is not
//
// It is not the call's account (ContextWithCallAccount). A person's own call
// states an account too, and must still be judged. The two keys are separate so
// that stating an account never implies that nobody is reading.
//
// It opens nothing by itself: who may read or write a row is still the
// concept's @rowAuthz, decided from the actor. The mark only answers the
// boundary's narrower question.

// unattendedAccountKey is its own key, distinct from callAccountKey, for the
// reason in the file note.
const unattendedAccountKey contextKey = "unattendedAccount"

// ContextWithUnattendedAccount marks work the server does for a row of one
// account with nobody reading, in the name of the person whose authority it
// borrows, usually the row's owner. A blank account marks nothing.
//
// WHY. Nothing changes a row's owner, so a row built in a client account can
// name a primary person the account has removed, or one nobody has placed yet.
// The client boundary refuses that person the account's rows, so unmarked, the
// server's own work for such a row would stop. The mark changes no owner and
// makes the owner no reader: the same person in their own session reads none
// of it.
//
// WHO MARKS. A component whose own work borrows a row's owner marks in ONE
// unexported function that makes the borrow and the mark in one call, the
// borrow first. Such a function's doc comment is the component's record: every
// caller, the row it acts for, where its account comes from, and which callers
// pass "" because their borrow is a person's wish. A new caller is a new way
// around the client boundary, so each one is a decision. The account is always
// the server's own word, read off a row in the same call or carried inside a
// link this server signed, never taken from a request.
//
// WHO DOES NOT MARK, ON PURPOSE. Work that exists because one person asked for
// it for themselves is that person's wish, and is judged as that person: its
// borrow passes "" to its component's function, or borrows without one.
//
// THE MARK BELONGS TO ONE BORROW: mark the context that already carries the
// borrowed person. The mark records who the actor is at this moment and holds
// only while that person is still the actor (UnattendedMarkFromContext), so a
// mark set before the borrow marks nothing, and a second person borrowed
// inside the marked work needs a mark of their own.
//
// The value is stored as the BARE id, whichever spelling it arrives in, as
// ContextWithCallAccount stores it. A BLANK id returns ctx unchanged: a site
// with no account is outside every account's boundary, and stating nothing must
// not erase what an outer frame marked.
func ContextWithUnattendedAccount(ctx context.Context, accountId string) context.Context {
	bare := bareAccountId(accountId)
	if bare == "" {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, unattendedAccountKey, unattendedMark{account: bare, actor: bareActorId(ctx)})
}

// unattendedMark is what the key holds: the account the work is for, and the
// person whose borrow was marked.
//
// The person is kept because the boundary gives a marked actor the marked
// account. Without it a mark set for a site's owner would also widen any other
// person borrowed later in the same request, who inherits the context and with
// it the key.
type unattendedMark struct {
	// account is the bare account id.
	account string
	// actor is the bare id of the actor the context carried when it was
	// marked, or "" when it carried none.
	actor string
}

// ContextWithoutUnattendedAccount drops inherited row-processing authority when
// server code starts acting on a person's instruction. Cancellation and deadlines
// remain attached to the outer work.
func ContextWithoutUnattendedAccount(ctx context.Context) context.Context {
	return context.WithValue(ctx, unattendedAccountKey, unattendedMark{})
}

// UnattendedAccountFromContext returns the bare account id the work on ctx was
// marked for, and whether the context carries a mark that holds for its actor.
// False means somebody may be reading, and the boundary judges the actor as it
// is. A mark set for one person answers false once the context's actor is
// anybody else (see UnattendedMarkFromContext).
func UnattendedAccountFromContext(ctx context.Context) (string, bool) {
	account, _, ok := UnattendedMarkFromContext(ctx)
	return account, ok
}

// UnattendedMarkFromContext is UnattendedAccountFromContext with the person the
// mark was set for, as a bare id, for a memo key that must tell two marked
// borrows of one request apart.
//
// THE TEST IS MADE HERE, WHERE THE MARK IS READ, and not where the actor
// changes: ContextWithUserActor, ContextWithSystemActor, ContextWithAccess and
// every helper built on them replace the actor without knowing the mark exists,
// and a rule that each of them had to remember would be broken by the next one
// written. The actor on ctx is compared, bare, with the one recorded at marking.
// A second borrow of the SAME person keeps the mark; anybody else reads none,
// and the first person reads it again when they are the actor again.
func UnattendedMarkFromContext(ctx context.Context) (account, actor string, ok bool) {
	if ctx == nil {
		return "", "", false
	}
	mark, marked := ctx.Value(unattendedAccountKey).(unattendedMark)
	if !marked || mark.account == "" || mark.actor != bareActorId(ctx) {
		return "", "", false
	}
	return mark.account, mark.actor, true
}

// bareActorId is the id of the actor on ctx with the canonical user prefix
// stripped, so a person borrowed under either spelling is one person. Empty
// when the context carries no actor.
func bareActorId(ctx context.Context) string {
	ac, ok := AccessFromContext(ctx)
	if !ok || ac == nil {
		return ""
	}
	return strings.TrimPrefix(strings.TrimSpace(ac.UserId), canonicalUserIdPrefix)
}
