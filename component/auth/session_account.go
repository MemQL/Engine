package auth

import (
	"context"
	"strings"
)

// THE ACCOUNT A CONTEXT ACTS IN (account switching).
//
// A person in several accounts signs in once and acts in one of them at a time:
// the engine keeps that account per sign-in session, and the stream binds it to
// the context of every request that comes over it. This file is only the carrier:
// the key, the binding and the read. Choosing, storing and switching the account
// live elsewhere.
//
// # What goes by it
//
// No rule on rows reads it: a person reads and changes by their role, their
// grants and their memberships, in all of their accounts. A row they create
// records this account where nothing nearer names one (component/memql
// call_account.go). What asks for it itself goes by it, and never opens more than
// the person's places do. Read it only through SessionAccountFromContext, never by
// comparing the key, so the actor test below cannot be skipped.
//
// # Why a context key and not an AccessContext field
//
// About a hundred call sites rebuild the AccessContext beneath one call, and a
// field on it would be dropped at each rebuild (the same reason as
// call_account.go and unattended.go). The account is a fact about the call.
//
// # Bound to one person
//
// Like the unattended mark, the binding records which person was the actor when
// it was made and answers only while that person is still the actor. Borrowing
// another person's authority inside the call (server code acting as a site's owner)
// replaces the actor without knowing this key exists; without the actor test
// that person would act in the first person's account, by a choice they never
// made. The test is made where the key is read, so every way of changing the
// actor is covered.

// sessionAccountKey is its own key, distinct from callAccountKey and
// unattendedAccountKey: stating an account, marking unattended work and acting
// in an account are three separate facts.
const sessionAccountKey contextKey = "sessionAccount"

// The values of SessionAccount.SetBy.
const (
	// SessionAccountDefault: the engine picked the account when the session
	// started.
	SessionAccountDefault = "default"
	// SessionAccountChosen: the person chose it, at sign-in or by switching.
	SessionAccountChosen = "chosen"
	// SessionAccountDoor: the account's own front door the person came through
	// named it (its reserved hosts); an invitation is not a door and only sets
	// the person's last account.
	SessionAccountDoor = "door"
	// SessionAccountWork: work done in the person's name for something that
	// records an account, so a later switch moves none of it.
	SessionAccountWork = "work"
	// SessionAccountForwarded: stated by the originating node on a forwarded
	// request.
	SessionAccountForwarded = "forwarded"
	// SessionAccountConnection: the one account an assistant's connection was
	// made for, which its credential names. It is stored nowhere and cannot be
	// switched.
	SessionAccountConnection = "connection"
)

// SessionAccount is the one account a context acts in: the account a person's
// sign-in session chose, or the account of the work done in their name.
type SessionAccount struct {
	// Account is the bare account id. Empty means no account, a real answer
	// (a person in no account acts in none) and not the same as "not bound".
	Account string
	// SetBy is "default", "chosen", "door", "work", "forwarded" or
	// "connection".
	SetBy string
}

// validSessionAccountSetBy is the closed set of SetBy values.
func validSessionAccountSetBy(v string) bool {
	switch v {
	case SessionAccountDefault, SessionAccountChosen, SessionAccountDoor,
		SessionAccountWork, SessionAccountForwarded, SessionAccountConnection:
		return true
	}
	return false
}

// sessionAccountBinding is what the key holds.
type sessionAccountBinding struct {
	value SessionAccount
	// actor is the bare, non-empty id of the person it was bound for.
	actor string
}

// ContextWithSessionAccount binds a to ctx for the person actorUserID, in
// either id spelling. The innermost binding wins.
//
// An empty actorUserID, or a SetBy outside the six values, binds nothing and
// returns ctx unchanged, as ContextWithUnattendedAccount does for a blank
// account. Both are caller mistakes, and the safe reading of a mistake is "not
// bound", never an account nobody can vouch for. A refusal here would turn a
// caller's typo into either a panic on a request path or a context that silently
// acts in no account, and an outer binding must survive an inner call that stated
// nothing usable. An empty actor in particular must never bind, because a context
// carrying no actor would then match it.
//
// The account is stored bare, whichever spelling it arrives in.
func ContextWithSessionAccount(ctx context.Context, actorUserID string, a SessionAccount) context.Context {
	actor := strings.TrimPrefix(strings.TrimSpace(actorUserID), canonicalUserIdPrefix)
	if actor == "" || !validSessionAccountSetBy(a.SetBy) {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	a.Account = bareAccountId(a.Account)
	return context.WithValue(ctx, sessionAccountKey, sessionAccountBinding{value: a, actor: actor})
}

// SessionAccountFromContext answers only while the context's actor is the person
// it was bound for, so a borrow of somebody else's authority never inherits it.
// False means "not bound": nothing says in which of their accounts the person
// acts. A binding with an empty Account answers true.
func SessionAccountFromContext(ctx context.Context) (SessionAccount, bool) {
	if ctx == nil {
		return SessionAccount{}, false
	}
	b, ok := ctx.Value(sessionAccountKey).(sessionAccountBinding)
	if !ok || b.actor == "" || b.actor != bareActorId(ctx) {
		return SessionAccount{}, false
	}
	return b.value, true
}
