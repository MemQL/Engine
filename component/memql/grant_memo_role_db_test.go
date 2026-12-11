package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// TestOneRequestKeepsAPersonsSessionAndTheirWriterApart: the grant memo is
// keyed with the subject's role. Server code can put a writer it built for the
// request's own caller over that caller's session, so one request resolves
// capabilities for one person under two roles. Which of their groups bind a
// decision about the cluster depends on that role (GroupsBinding leaves a
// client account's group out for primary staff and keeps it for a writer), so
// each must read grants of its own: the client's deny on its group does not
// bar the cluster owner's session, and binds the writer the server built for
// them, in either order, on one request's memos. Keyed on the person, the
// account and the groups alone, the memo would hand the first answer to both.
func TestOneRequestKeepsAPersonsSessionAndTheirWriterApart(t *testing.T) {
	a, b := clientGroupWorld(t)
	admit(t, a, "primary-owner")
	requireInGroup(t, b, "primary-owner", "acct-client")
	writeGrant(t, a, auth.SubjectKindGroup, "acct-client", auth.VerbRead, clientGroupApp, auth.GrantDeny)

	decide := func(ctx context.Context) bool {
		t.Helper()
		subject, ok := auth.SubjectFromContext(ctx)
		require.True(t, ok)
		return auth.CapableFor(ctx, subject, auth.VerbRead, clientGroupApp)
	}
	for _, sessionFirst := range []bool{true, false} {
		session := requestOn(b, "primary-owner", auth.RoleOwner)
		// A writer the server builds for them: the same person, the writer
		// role, no stand-in flag, on the same request's context and memos.
		writer := auth.ContextWithAccess(session, &auth.AccessContext{UserId: "primary-owner", Role: auth.RoleWriter})
		var sessionHeld, writerHeld bool
		if sessionFirst {
			sessionHeld = decide(session)
			writerHeld = decide(writer)
		} else {
			writerHeld = decide(writer)
			sessionHeld = decide(session)
		}
		require.True(t, sessionHeld, "session asked first=%v: the client group's deny barred the cluster owner's own session on the cluster", sessionFirst)
		require.False(t, writerHeld, "session asked first=%v: the client group's deny did not bind the writer built for the cluster owner", sessionFirst)
	}
}
