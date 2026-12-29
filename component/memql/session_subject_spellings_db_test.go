package memql

// session_subject_spellings_db_test.go -- a session row's `subject` names its
// person in one of two spellings, and every read of a person's sessions finds
// both.
//
// # Where the two spellings come from
//
// `v1:identity:authSession.subject` is a plain string: it declares no
// @relationship, so neither the write nor a filter canonicalizes it, and the
// row keeps exactly what the writer passed. The identity service passes the
// signed-in person's user id, and for every sign-in of an existing person that
// id comes off a stored row, so it is canonical (`v1:identity:user:<id>`). A
// person's FIRST sign-in is the exception: the magic-link verifier and OIDC
// registration mint the new person's id bare and hand that to the session
// seam, so the session that created an account stores a BARE subject. A
// person therefore holds one bare row, their first, and canonical rows after
// it.
//
// # How each read finds both
//
// A read that compared `subject` with one spelling would miss rows. A client
// sends the bare id (clients never compose a canonical one), so
// sessionsForSubjectAdmin, compared literally, would list the one bare row and
// none of the canonical ones. It asks for the canonical AND the bare spelling
// of the id it is given.
//
// authSessionsForSelfIncludingRevoked compares `userId` with actor.userId,
// which is canonical once a sign-in resolves its user row and bare for a first
// session's first token (the claims fallback). `userId` declares a
// @relationship, so the engine stores it canonical and compares it with either
// spelling: "sign out everywhere" ends the first session too, and is asked for
// from it.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/id"
)

// writeSessionSpelledAs writes a live session for person whose `subject` is
// spelled exactly as given, with `userId` canonical, as the identity service
// writes one (userId declares a @relationship, so the engine stores it
// canonical whichever spelling arrives).
func writeSessionSpelledAs(t *testing.T, eng *MemQLEngine, person, subject string) string {
	t.Helper()
	sessionID := "v1:identity:authSession:" + id.NewShortId()
	ctx := auth.ContextWithInternalOrigin(auth.ContextWithUserActor(nil, person))
	_, err := eng.Execute(ctx, fmt.Sprintf(
		`createAuthSession(sessionId: %s, subject: %s, userId: %s, tokenHash: %s, source: "oidc_cookie", expiresAt: %s)`,
		langparser.QuoteString(sessionID), langparser.QuoteString(subject), langparser.QuoteString(person),
		langparser.QuoteString(id.NewShortId()), langparser.QuoteString(time.Now().Add(time.Hour).UTC().Format(time.RFC3339)),
	))
	require.NoError(t, err, "createAuthSession must persist a row with subject %q", subject)
	return sessionID
}

// sessionIDsOf runs a session read and returns the ids it answered.
func sessionIDsOf(t *testing.T, eng *MemQLEngine, ctx context.Context, query string) map[string]bool {
	t.Helper()
	res, err := eng.Execute(ctx, query)
	require.NoError(t, err, "%s", query)
	require.NotNil(t, res)
	require.NotNil(t, res.Bundle, "the read must return a bundle for Go callers to walk")
	got := map[string]bool{}
	for _, node := range res.Bundle.Nodes {
		if node != nil {
			got[node.Id] = true
		}
	}
	return got
}

// The operator's read of another person's sessions. A client sends the BARE
// id it was given; the canonical spelling is asked for too, because a server
// caller holds that one.
func TestSessionsForSubjectAdmin_ListsEverySessionOfThePersonInBothSpellings(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	eng, _, _ := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}

	short := id.NewShortId()
	person := "v1:identity:user:" + short
	other := "v1:identity:user:" + id.NewShortId()

	later := writeSessionSpelledAs(t, eng, person, person) // every sign-in of an existing person
	first := writeSessionSpelledAs(t, eng, person, short)  // the sign-in that created the account
	theirs := writeSessionSpelledAs(t, eng, other, other)  // somebody else, live, in the same table

	// An operator holding `update principal`, as the read requires.
	operator := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "v1:identity:user:" + id.NewShortId(),
		Role:   auth.RoleOwner,
	})

	for _, asked := range []struct{ name, subject string }{
		{"the bare id a client sends", short},
		{"the canonical id a server caller holds", person},
	} {
		t.Run(asked.name, func(t *testing.T) {
			got := sessionIDsOf(t, eng, operator, fmt.Sprintf(`query sessionsForSubjectAdmin(subject: %s)`, langparser.QuoteString(asked.subject)))
			require.True(t, got[later],
				"session %s stores the canonical subject and was not listed for %q: an operator "+
					"would see only the session that created the account, and no current one", later, asked.subject)
			require.True(t, got[first],
				"session %s stores the bare subject (the sign-in that created the account) and was not listed for %q",
				first, asked.subject)
			require.False(t, got[theirs],
				"session %s belongs to %s and was listed for %q", theirs, other, asked.subject)
		})
	}
}

// The read the revoke handlers resolve against: "sign out everywhere" revokes
// what it answers, and "end this session" refuses an id it does not answer.
// The actor is canonical for every resolved sign-in; a token whose `sub` is
// bare (the first session's, until its first refresh) resolves through
// auth.FallbackFromClaims to a bare actor, so the read is made as both.
func TestAuthSessionsForSelfIncludingRevoked_FindsTheCallersSessionsInBothSpellings(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}

	short := id.NewShortId()
	person := "v1:identity:user:" + short
	other := "v1:identity:user:" + id.NewShortId()

	later := writeSessionSpelledAs(t, eng, person, person)
	first := writeSessionSpelledAs(t, eng, person, short)
	theirs := writeSessionSpelledAs(t, eng, other, other)
	theirsBare := writeSessionSpelledAs(t, eng, other, BareShortId(other))

	for _, actor := range []struct{ name, userID string }{
		{"a resolved sign-in (canonical actor)", person},
		{"a token whose sub is bare (claims fallback actor)", short},
	} {
		t.Run(actor.name, func(t *testing.T) {
			got := sessionIDsOf(t, eng, auth.ContextWithUserActor(nil, actor.userID), `query authSessionsForSelfIncludingRevoked()`)
			require.True(t, got[later], "the caller's canonical-subject session %s must come back", later)
			require.True(t, got[first],
				"the caller's bare-subject session %s (the sign-in that created the account) must come back: "+
					"sign out everywhere revokes only what this read answers", first)
			require.False(t, got[theirs], "session %s belongs to %s", theirs, other)
			require.False(t, got[theirsBare], "session %s belongs to %s", theirsBare, other)
		})
	}
}
