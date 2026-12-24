package adminops

import (
	"context"
	"strings"
)

// THE SESSION AN ADMIN ACTION IS ASKED FROM.
//
// The access context says who asks, and not from which of their sessions. A link
// that adds a passkey to one's own account goes by the session: whoever has a
// passkey gets one right after signing in (IssueEnrolmentLink,
// identity.MayAddAnotherPasskey).
//
// The transport puts the id on the context beside the address (source_ip.go), once,
// from the credential it verified. It is never taken from a message, where a caller
// could name whichever session they liked. A credential that has no session, as a
// personal access token, leaves it empty.

type sessionIdKey struct{}

// ContextWithSessionId returns ctx carrying the id of the session that asks for an
// admin action.
func ContextWithSessionId(ctx context.Context, sessionId string) context.Context {
	return context.WithValue(ctx, sessionIdKey{}, strings.TrimSpace(sessionId))
}

// sessionIdFrom is the id ContextWithSessionId put on ctx, or "".
func sessionIdFrom(ctx context.Context) string {
	sessionId, _ := ctx.Value(sessionIdKey{}).(string)
	return sessionId
}
