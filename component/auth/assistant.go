package auth

import (
	"context"
	"strings"
)

// AN ASSISTANT'S CALL.
//
// A person can connect an assistant that works for them in one account. Its
// credential opens one door of an app and nothing else, and a call the app runs
// for it has the person as its actor: their role, their rows. The key below is
// how code beneath such a call can still tell that the person is not the one
// asking, and which connection is.
//
// IT OPENS NOTHING. RequirePersonSession refuses an assistant by the class of
// its credential, whatever this key says, so an operation that insists on the
// person stays shut until its own provider reads this and admits assistants.
//
// It is a context key and not a field of the AccessContext for the reason the
// session's account is one (session_account.go), and it stays on this node: a
// call forwarded to another node carries the class of the credential in its
// assertion, and not this.

// assistantSessionKey is its own key: that a call came in through a door, and
// the account it acts in, are two facts.
const assistantSessionKey contextKey = "assistantSession"

// AssistantCaller is whom a call that came in through an assistant's door runs
// for, as the assistant's verified token names them.
type AssistantCaller struct {
	// UserID is the person the assistant works for.
	UserID string
	// SessionID is the session of the connection the person approved.
	SessionID string
	// Label is the assistant's label in the instance's settings.
	Label string
	// Account is the one account the connection works in.
	Account string
	// Approval is the request that the person approved for this very call, as the bare
	// id of its row, or "". The app says it with app.Approvals.With, which marks a call only with an
	// approval that was given out to it on this node. It names the request and proves
	// nothing about it: whoever goes by it reads the row
	// (component/identity/approval_link.go). An answer that has the caller in it leaves
	// it out.
	Approval string `json:"-"`
}

// ContextWithAssistantSession marks ctx as a call that came in through an
// assistant's door, for a. Only the stream sets it, from a token it verified on
// a line that nothing but a door can reach; a test may.
//
// A caller that names no person marks nothing and returns ctx unchanged, as
// ContextWithSessionAccount does for a blank person.
func ContextWithAssistantSession(ctx context.Context, a AssistantCaller) context.Context {
	if strings.TrimSpace(a.UserID) == "" {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, assistantSessionKey, a)
}

// AssistantSession answers whom the call on ctx runs for when it came in
// through an assistant's door, and false for every other call.
//
// It answers only while that person is the actor, as SessionAccountFromContext
// does: server code that borrows another person's authority inside the call, or
// acts as the cluster, is not that connection acting. A context with no actor
// yet answers what was set.
//
// Nor is work restored in that person's name (ContextWithPersistedOwner), with
// or without a recorded grant: it goes on for them, and the assistant is not
// the one asking. Its actor is the person, so only its mark tells
// (restoredWork).
//
// It is for an operation that lets assistants in. One that keeps them out calls
// RequirePersonSession, which refuses every other credential as well.
func AssistantSession(ctx context.Context) (AssistantCaller, bool) {
	if ctx == nil {
		return AssistantCaller{}, false
	}
	a, ok := ctx.Value(assistantSessionKey).(AssistantCaller)
	if !ok || restoredWork(ctx) {
		return AssistantCaller{}, false
	}
	if ac, resolved := AccessFromContext(ctx); resolved && bareUserId(ac.UserId) != bareUserId(a.UserID) {
		return AssistantCaller{}, false
	}
	return a, true
}
