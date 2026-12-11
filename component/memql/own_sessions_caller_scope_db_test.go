package memql

// own_sessions_caller_scope_db_test.go -- the caller scope of
// authSessionsForSelfIncludingRevoked, against a real engine and database.
//
// `authSessionsForSelfIncludingRevoked` takes NO argument and filters
// `subject==actor.userId`. A read filtered on a caller-supplied `subject` and
// nothing else -- no role gate, not @serverOnly -- would let any signed-in
// caller read anyone's sessions.
//
// That no argument reaches the read can be checked statically. What a static
// check cannot see is whether the filter MATCHES.
//
// That is the dangerous half, and it fails silently in both directions:
//
//   - If `actor.userId` does not line up with the stored `subject`, the query
//     returns nothing, and "revoke all my sessions" reports revoking zero on a
//     healthy account. No error, no log line, and an empty session list is a
//     completely plausible answer.
//   - If the filter were dropped or mis-bound, it returns EVERYONE, which is
//     the hole the self-scoped read exists to close and which a "did I get my
//     rows back" assertion alone would pass.
//
// So both directions are asserted here, against a real engine and database,
// with two subjects in the table at once. A test with one subject in it cannot
// tell a working filter from an absent one.

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/core/id"
)

func TestAuthSessionsForSelf_IsScopedToTheCallerAndMatchesRows(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}

	// Two people, both with live sessions, both in the table at the same
	// time. The second one is the whole point: it is what makes a passing
	// result evidence of a filter rather than of an empty neighbourhood.
	mine := "v1:identity:user:" + id.NewShortId()
	theirs := "v1:identity:user:" + id.NewShortId()

	writeSession := func(subject string) string {
		t.Helper()
		sessionID := "v1:identity:authSession:" + id.NewShortId()
		// Written under the row's own subject as actor, the way the identity
		// service writes one.
		ctx := auth.ContextWithInternalOrigin(auth.ContextWithUserActor(nil, subject))
		call := fmt.Sprintf(
			`createAuthSession(sessionId: %q, subject: %q, tokenHash: %q, source: "bff_exchange", expiresAt: %q)`,
			sessionID, subject, id.NewShortId(), time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		)
		_, err := eng.Execute(ctx, call)
		require.NoError(t, err, "createAuthSession must persist a row for %s", subject)
		return sessionID
	}

	mineA := writeSession(mine)
	mineB := writeSession(mine)
	theirsA := writeSession(theirs)

	read := func(actor string) map[string]bool {
		t.Helper()
		res, err := eng.Execute(
			auth.ContextWithUserActor(nil, actor),
			`query authSessionsForSelfIncludingRevoked()`,
		)
		require.NoError(t, err)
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

	// THE POSITIVE CONTROL. Without this, "I saw none of theirs" would be
	// satisfied by a query that returns nothing at all -- which is exactly the
	// silent failure mode this whole file exists for.
	got := read(mine)
	require.True(t, got[mineA], "the caller's own session %s must come back", mineA)
	require.True(t, got[mineB], "the caller's own session %s must come back", mineB)

	// THE SECURITY ASSERTION. Somebody else's row is in the table, live, and
	// must not be in this answer.
	require.False(t, got[theirsA],
		"session %s belongs to %s and came back for %s -- the caller scope is not holding",
		theirsA, theirs, mine)

	// And symmetrically, so a filter accidentally pinned to one id is caught.
	theirGot := read(theirs)
	require.True(t, theirGot[theirsA], "%s must see their own session", theirs)
	require.False(t, theirGot[mineA], "%s must not see %s's session", theirs, mine)
}

// The read is scoped by the AccessContext, not by claims.
//
// `actor.*` binds from the AccessContext (`resolveActorReference` ->
// `auth.AccessFromContext`). A system actor that replaces claims + TokenInfo
// and does NOT touch the AccessContext therefore leaves a caller-scoped read
// resolving to the CALLER, even under claims that say somebody else -- which
// is what makes a caller's read/write split under elevated claims defence
// rather than a repair.
//
// Pinning it matters in both directions. If it ever became false, such a
// split would be load-bearing after all; and anyone tempted to "simplify" one
// needs the coupling it rests on written down as something a test noticed.
func TestAuthSessionsForSelf_ScopeComesFromTheAccessContextNotClaims(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}

	subject := "v1:identity:user:" + id.NewShortId()
	sessionID := "v1:identity:authSession:" + id.NewShortId()
	writeCtx := auth.ContextWithInternalOrigin(auth.ContextWithUserActor(nil, subject))
	_, err := eng.Execute(writeCtx, fmt.Sprintf(
		`createAuthSession(sessionId: %q, subject: %q, tokenHash: %q, source: "bff_exchange", expiresAt: %q)`,
		sessionID, subject, id.NewShortId(), time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	))
	require.NoError(t, err)

	// The caller's AccessContext, then claims naming somebody else entirely --
	// the shape a claims-only system actor produces.
	ctx := auth.ContextWithUserActor(nil, subject)
	ctx = auth.ContextWithClaims(ctx, map[string]any{
		"sub":  "grpc-system-actor",
		"role": "system",
	})

	res, err := eng.Execute(ctx, `query authSessionsForSelfIncludingRevoked()`)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotNil(t, res.Bundle)

	found := false
	for _, node := range res.Bundle.Nodes {
		if node != nil && node.Id == sessionID {
			found = true
		}
	}
	require.True(t, found,
		"the caller's own session did not come back under claims naming another subject.\n"+
			"If this fails, actor.* resolves from claims rather than from the AccessContext -- "+
			"which makes a read/write split under elevated claims load-bearing rather than "+
			"defence.")
}

// The projection a CLIENT receives carries no credential digests.
//
// # THE BUNDLE AND THE SHAPE ARE DIFFERENT VIEWS, AND ONLY ONE GOES ON THE WIRE
//
// This is the trap. A shape does NOT narrow `ExecuteResult.Bundle`: `applyPlanProjection` projects the bundle
// from the query PLAN, while the shape template produces `output`, and
// `maybeClearBundle` then nils the bundle out of the API response entirely.
//
// So the two views differ on purpose:
//
//   - `result.Bundle` -- what in-process Go walks. Unprojected by the shape,
//     still carries every field. Fine: it never leaves the process.
//   - `result.OutputPayload()` -- what a client receives. Shaped, and the ONLY
//     thing on the wire.
//
// Asserting the bundle here would fail on a correctly-protected query and
// invite somebody to "fix" it by widening the shape. Asserting the shape
// source instead would prove nothing about what is served. So this executes
// the query and reads the output payload, which is exactly what a client
// gets.
func TestAuthSessionsForSelf_ClientPayloadCarriesNoTokenDigests(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}

	subject := "v1:identity:user:" + id.NewShortId()
	sessionID := "v1:identity:authSession:" + id.NewShortId()
	writeCtx := auth.ContextWithInternalOrigin(auth.ContextWithUserActor(nil, subject))
	_, err := eng.Execute(writeCtx, fmt.Sprintf(
		`createAuthSession(sessionId: %q, subject: %q, tokenHash: %q, source: "bff_exchange", expiresAt: %q)`,
		sessionID, subject, id.NewShortId(), time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	))
	require.NoError(t, err)

	res, err := eng.Execute(
		auth.ContextWithUserActor(nil, subject),
		`query authSessionsForSelfIncludingRevoked()`,
	)
	require.NoError(t, err)
	require.NotNil(t, res)

	rows := shapedRows(t, res.OutputPayload())
	require.NotEmpty(t, rows,
		"the row just written must come back -- otherwise the assertions below hold vacuously")

	for _, row := range rows {
		for _, banned := range []string{"tokenHash", "refreshTokenHash", "previousRefreshTokenHash"} {
			_, present := row[banned]
			require.False(t, present,
				"the client payload projects %s -- a read reachable from a client must not "+
					"carry the digests the auth hot path looks rows up by", banned)
		}
	}

	// And the fields the revoke handlers filter on ARE there. A projection
	// that dropped these would stop the handlers skipping dead rows, which is
	// a correctness bug the "no digests" half would happily pass.
	for _, needed := range []string{"expiresAt", "revokedAt"} {
		_, present := rows[0][needed]
		require.True(t, present,
			"the projection dropped %s, which both revoke handlers filter on", needed)
	}
}

// shapedRows unwraps the shaped output payload into row maps.
func shapedRows(t *testing.T, payload any) []map[string]any {
	t.Helper()
	list, ok := payload.([]any)
	if !ok {
		t.Fatalf("shaped output is %T, want []any -- a shaped query returns row maps", payload)
	}
	out := make([]map[string]any, 0, len(list))
	for _, entry := range list {
		row, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("shaped row is %T, want map[string]any", entry)
		}
		out = append(out, row)
	}
	return out
}
