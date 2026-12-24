// Package memql session-revocation handlers.
//
// Three gRPC handlers live here plus the row helpers they share:
//
//   - handleRevokeCurrentSession: per-device sign-out. Names the session by
//     the `sid` of the credential the stream runs on, resolves it among the
//     caller's own session rows, and stamps it revoked. Idempotent: if no row
//     is found we still succeed so the frontend can clear local state without
//     a retry loop.
//   - handleRevokeAllSessions: cross-device sign-out. Lists every session row
//     owned by the caller and revokes every row that isn't already revoked /
//     past expiresAt, and looks again until none is left.
//   - handleRevokeSession: one named session of the caller's.
//
// A SESSION IS NAMED BY ITS ID, NEVER BY A TOKEN'S HASH. The row records the
// hash of the session's first access token and a refresh never rewrites it,
// so a hash finds the row for that one token only. The per-device sign-out
// used to look the row up by the bearer's hash and so did nothing, silently,
// on any stream whose token had ever been refreshed or rotated. The check
// that a session still stands had the same fault and reads the row by id for
// the same reason (component/identity/verifier/standing.go).
//
// AN ENDING GOES TO ITS END. A person may close the tab right after they pressed the
// button, and the stream's context is over with it. So each of the three works on one
// made from it that is not (identity.ContextToItsEnd), as POST /auth/logout does, and
// what is asked before it is asked on one like that (contextOfQuestion).

package memql

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/publicerror"
)

// authSessionSummary is the minimal projection the session handlers read
// back from a session row.
type authSessionSummary struct {
	ID             string
	UserId         string
	IdentityId     string
	Subject        string
	TokenHash      string
	Source         string
	ClientLabel    string
	ExpiresAt      time.Time
	LastActivityAt time.Time
	RevokedAt      time.Time
	RevokedReason  string
	CreatedAt      time.Time
}

// live reports whether the session can still be used at that time.
func (sess *authSessionSummary) live(now time.Time) bool {
	return sess != nil && sess.RevokedAt.IsZero() && (sess.ExpiresAt.IsZero() || !now.After(sess.ExpiresAt))
}

// listOwnSessions returns every session row belonging to the CALLER of ctx
// (revoked and expired included). The revoke handlers iterate the result:
// revoke-all skips rows already dead, and revoke-one and revoke-current
// resolve an id against this set, which IS the ownership check.
//
// # IT TAKES NO SUBJECT, AND ctx MUST CARRY THE CALLER (memql#4768)
//
// It was listAuthSessionsForSubject(ctx, engine, subject), running
// `authSessionsForSubject(subject: ...)` -- a query filtered on that argument
// and nothing else, with no role gate and no @serverOnly, so any signed-in
// caller could point it at anyone. Both call sites here only ever passed the
// caller's own verified JWT `sub`, so the argument was pure enumeration
// surface on the wire.
//
// The query is now caller-scoped (`userId==actor.userId`), so the context
// handed in is what decides the answer. The handlers reach this through
// ownSessions, which passes the caller's (callerContextOn), and keep their
// elevated context for the WRITES.
//
// # "CARRIES THE CALLER" MEANS AN AccessContext, AND THE STREAM CONTEXT HAS NONE
//
// `actor.*` binds from the AccessContext (`resolveActorPath` ->
// `auth.AccessFromContext`). The verifier interceptor stamps CLAIMS on the
// stream context and nothing else; the AccessContext is resolved per stream by
// ensureAccess and attached per call, as handleExecuteQuery does.
//
// When this read became caller-scoped, its callers passed the bare stream
// context, on the belief (recorded here at the time) that it would "resolve to
// the caller under either context". It resolves to nobody: with no
// AccessContext the engine refuses to bind actor.userId into a filter at all
// (memql#3620), so both handlers answered an internal error to every caller,
// from that change on. Nothing noticed, because the test beside this file
// checked the source text of the call and no test drove a handler over a real
// engine. callerContext() is the stream context plus the caller's own
// AccessContext, which is what the read needed all along;
// revoke_handlers_db_test.go drives the three handlers end to end.
//
// It is still NOT the elevated context, and that still matters:
// `contextWithSystemActor` replaces claims + TokenInfo and leaves the
// AccessContext alone, so passing the elevated context derived from
// callerContext() would also resolve to the caller -- by which fields that
// helper happens not to touch. The day somebody makes the system actor real
// by attaching an AccessContext to it, a caller-scoped read under it would
// match nothing, and "revoke all my sessions" would report revoking zero on a
// healthy account. Taking the caller's context for a caller-scoped read costs
// nothing and does not depend on that coupling holding.
//
// # EVERY PAGE, NOT THE FIRST ONE
//
// The read pages at 50 rows, newest first, and holds dead rows too, because
// the handlers skip those rather than revoke them twice. This took its first
// page as the whole set, so a person whose 50 newest rows were all newer than
// a live session kept that session through "sign out everywhere" (the reply
// still said success), and "end this session" answered not_found for it. A
// person's history grows by a row per sign-in, so a long-used account is
// exactly the one that crosses a page. It now walks the cursor to the end
// (memqlengine.WalkQueryPages), and a walk that cannot finish is an error,
// never a shorter list: the handlers answer it as a failed lookup and revoke
// nothing on it. revoke_handlers_db_test.go writes 55 ended rows over a live
// one and checks that both sign-outs reach it.
//
// # AND THE ONES THAT ONLY NAME THE CALLER
//
// A row may name its person by `subject` alone. It has no owner then, so the
// read above leaves it out, and the identity service finds it for the caller of
// the same ctx (identity.Store.OwnSessionsBySubject).
func listOwnSessions(ctx context.Context, engine *memqlengine.MemQLEngine) ([]*authSessionSummary, error) {
	if engine == nil {
		return nil, fmt.Errorf("engine not configured")
	}
	var out []*authSessionSummary
	err := memqlengine.WalkQueryPages(ctx, engine.Execute, `query authSessionsForSelfIncludingRevoked()`, ownSessionPageBudget, func(result *memqlengine.ExecuteResult) error {
		if result.Bundle == nil {
			return nil
		}
		for _, node := range result.Bundle.Nodes {
			if summary := parseAuthSessionNode(node); summary != nil {
				out = append(out, summary)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("query own auth sessions: %w", err)
	}
	bySubject, err := (&identity.Store{Engine: engine}).OwnSessionsBySubject(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range bySubject {
		out = append(out, &authSessionSummary{ID: row.ID, Subject: row.Subject, ExpiresAt: row.ExpiresAt, RevokedAt: row.RevokedAt})
	}
	return out, nil
}

// ownSessionPageBudget bounds listOwnSessions' walk: 10,000 pages of 50 rows,
// the budget the engine's other full traversals use. It is a guard against a
// cursor that never ends, not a working limit, since a person's history holds
// one row per sign-in; running out of it fails the read instead of shortening
// it.
const ownSessionPageBudget = 10000

// ownSessions is listOwnSessions for this stream's caller: the one place the
// revoke handlers read from, so the context that read runs under is decided
// once. It is callerContextOn(ctx) -- a context made from the stream's, carrying
// the caller's own AccessContext -- for the reasons listOwnSessions gives.
func (s *streamSession) ownSessions(ctx context.Context) ([]*authSessionSummary, error) {
	caller, _ := s.callerContextOn(ctx)
	return listOwnSessions(caller, s.service.engine)
}

// parseAuthSessionNode turns a graph-bundle node into the typed
// projection used by handlers + middleware.
func parseAuthSessionNode(node *memqlv1.MemoryNode) *authSessionSummary {
	if node == nil || node.Payload == nil {
		return nil
	}
	fields := node.Payload.GetFields()
	if fields == nil {
		return nil
	}
	getStr := func(key string) string {
		v, ok := fields[key]
		if !ok || v == nil {
			return ""
		}
		return strings.TrimSpace(v.GetStringValue())
	}
	parseTime := func(key string) time.Time {
		s := getStr(key)
		if s == "" {
			return time.Time{}
		}
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}
		}
		return t
	}
	id := getStr("id")
	if id == "" {
		id = node.Id
	}
	return &authSessionSummary{
		ID:             id,
		UserId:         getStr("userId"),
		IdentityId:     getStr("identityId"),
		Subject:        getStr("subject"),
		TokenHash:      getStr("tokenHash"),
		Source:         getStr("source"),
		ClientLabel:    getStr("clientLabel"),
		ExpiresAt:      parseTime("expiresAt"),
		LastActivityAt: parseTime("lastActivityAt"),
		RevokedAt:      parseTime("revokedAt"),
		RevokedReason:  getStr("revokedReason"),
		CreatedAt:      parseTime("createdAt"),
	}
}

// contextOfQuestion is the context on which handleMessage asks whether the credential of
// a restricted message still stands. It is the stream's: nobody waits for a caller who has
// left, and what they asked for is not begun. For the three that end a session it is one
// that goes on without them, as the ending does.
func (s *streamSession) contextOfQuestion(envelope *memqlv1.MemqlClientMessage) (context.Context, context.CancelFunc) {
	if endsASession(envelope) {
		return identity.ContextToItsEnd(s.stream.Context())
	}
	return s.stream.Context(), func() {}
}

// endsASession reports whether a message ends a session of the caller's own.
func endsASession(envelope *memqlv1.MemqlClientMessage) bool {
	switch envelope.GetPayload().(type) {
	case *memqlv1.MemqlClientMessage_RevokeCurrentSession,
		*memqlv1.MemqlClientMessage_RevokeAllSessions,
		*memqlv1.MemqlClientMessage_RevokeSession:
		return true
	}
	return false
}

// handleRevokeCurrentSession revokes only the session this stream runs on.
// Idempotent: no-session / no-row flows succeed silently so the frontend's
// "clear local state then redirect" path doesn't need to retry. A session that
// is over before the message comes is answered as for every restricted message
// (refuseForStanding): the code says that it is over, and the stream ends.
//
// # Which session is "this one"
//
// The `sid` of the stream's CURRENT credential (currentSessionId). It was the
// SHA-256 of the bearer in the stream's metadata, looked up against the row's
// tokenHash, and that matched only when the stream had been opened with the
// session's very first access token and never rotated: the row keeps the
// first token's hash for good, and the metadata keeps the stream-open token
// for good. Every other stream answered "no_session" and revoked nothing,
// while reporting success.
//
// # The ownership check is the same one handleRevokeSession makes
//
// The id is resolved against the caller's OWN session rows rather than read
// by id, for two reasons. The write that ends a session is the server's and
// takes whichever id it is given (revokeAuthSession, @serverOnly), so
// membership in the caller's own list is what stops a session id from being a
// handle on somebody else's row; and a by-id read of a session is a
// @serverOnly construct this package may not call (it may not stamp internal
// origin, see RevokeAuthSessionRow). The claim comes from a token the verifier
// accepted, so the membership test should always pass; it is still made,
// because "should" is not a gate. The list is every page of that read
// (listOwnSessions), so an old session is found however many newer rows the
// account holds.
//
// # The stream ends afterwards
//
// The session it runs on is now revoked, so the standing re-check is run at
// once and ends the stream after this reply is sent, instead of leaving it
// open until its next timer tick.
func (s *streamSession) handleRevokeCurrentSession(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.RevokeCurrentSessionMsg) error {
	if msg == nil {
		return nil
	}
	requestId := s.normalizeRequestId(envelope, msg.GetRequestId())
	correlate := envelope.GetMessageId()

	send := func(result *memqlv1.RevokeCurrentSessionResult) error {
		result.RequestId = requestId
		return s.sendServerMessage(correlate, &memqlv1.MemqlServerMessage{
			Payload: &memqlv1.MemqlServerMessage_RevokeCurrentSessionResult{
				RevokeCurrentSessionResult: result,
			},
		})
	}

	if s.service.engine == nil {
		return send(&memqlv1.RevokeCurrentSessionResult{
			ErrorCode:    "unavailable",
			ErrorMessage: "engine not configured",
		})
	}

	current := s.currentSessionId()
	if current == "" {
		return send(&memqlv1.RevokeCurrentSessionResult{
			ErrorCode:    "unauthenticated",
			ErrorMessage: "this connection's credential carries no session",
		})
	}

	ctx, cancel := identity.ContextToItsEnd(s.stream.Context())
	defer cancel()

	// THE READ RUNS AS THE CALLER; THE WRITE RUNS ELEVATED (see
	// handleRevokeAllSessions and listOwnSessions).
	sessions, err := s.ownSessions(ctx)
	if err != nil {
		return s.sendAuthSessionError(requestId, correlate, codes.Internal, "revoke current: lookup", err)
	}
	session := pickOwnedSession(sessions, current)
	if session == nil {
		// The frontend still wants to clear local state. Surface
		// "no_session" so it can log the no-op for diagnostics
		// without treating it as a retryable failure.
		return send(&memqlv1.RevokeCurrentSessionResult{
			Success:   true,
			ErrorCode: "no_session",
		})
	}
	if !session.RevokedAt.IsZero() {
		// Already revoked, since the stream asked about it (handleMessage).
		// Still report success, and still end the stream: it is running on a
		// revoked session.
		err := send(&memqlv1.RevokeCurrentSessionResult{
			Success:   true,
			SessionId: session.ID,
		})
		s.recheckStandingNow()
		return err
	}

	if _, err := s.endSession(ctx, session, "user_action"); err != nil {
		return s.sendAuthSessionError(requestId, correlate, codes.Internal, "revoke current: persist", err)
	}
	err = send(&memqlv1.RevokeCurrentSessionResult{
		Success:   true,
		SessionId: session.ID,
	})
	s.recheckStandingNow()
	return err
}

// handleRevokeAllSessions revokes every session row owned by the
// caller. Skips rows already revoked or past expiresAt -- those are
// no-ops and a wasted write. Returns the count of rows newly stamped
// revoked by this call.
//
// It says "success" for every one of them or not at all. A row that could not
// be written does not keep the others alive, and a person who is told that they
// are signed out everywhere has to be. So it is said only once a look at their
// sessions has found none that is live (endEverySession).
func (s *streamSession) handleRevokeAllSessions(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.RevokeAllSessionsMsg) error {
	if msg == nil {
		return nil
	}
	requestId := s.normalizeRequestId(envelope, msg.GetRequestId())
	correlate := envelope.GetMessageId()

	send := func(result *memqlv1.RevokeAllSessionsResult) error {
		result.RequestId = requestId
		return s.sendServerMessage(correlate, &memqlv1.MemqlServerMessage{
			Payload: &memqlv1.MemqlServerMessage_RevokeAllSessionsResult{
				RevokeAllSessionsResult: result,
			},
		})
	}

	if s.service.engine == nil {
		return send(&memqlv1.RevokeAllSessionsResult{
			ErrorCode:    "unavailable",
			ErrorMessage: "engine not configured",
		})
	}

	// The JWT subject is the admission check and the log field, nothing more:
	// a credential with no subject is not a person's and has no sessions to
	// end. It does NOT scope the read. That is the caller's AccessContext
	// (ownSessions), and the read goes by the row's userId, which is stored
	// canonical whichever spelling the sign-in and this token use
	// (authSessionsForSelfIncludingRevoked).
	subject := ""
	if claims, ok := auth.ClaimsFromContext(s.stream.Context()); ok {
		if v, ok := claims["sub"].(string); ok {
			subject = strings.TrimSpace(v)
		}
	}
	if subject == "" {
		return send(&memqlv1.RevokeAllSessionsResult{
			ErrorCode:    "unauthenticated",
			ErrorMessage: "caller has no resolved subject",
		})
	}

	ctx, cancel := identity.ContextToItsEnd(s.stream.Context())
	defer cancel()

	// THE READ RUNS AS THE CALLER; THE WRITES RUN ELEVATED. The read's scope
	// comes from its own context now, so it takes the one that defines it
	// rather than the elevated one (see listOwnSessions for why that is
	// deliberate even though both happen to work today).
	revoked, standing, err := s.endEverySession(ctx, subject)
	if err != nil && revoked == 0 {
		return s.sendAuthSessionError(requestId, correlate, codes.Internal, "revoke all: list", err)
	}

	result := &memqlv1.RevokeAllSessionsResult{Success: err == nil && standing == 0, RevokedCount: revoked}
	if !result.Success {
		// One of those that stand may be the one the person wants to be rid
		// of, so they have to hear that it was not all of them.
		result.ErrorCode = "persist_failed"
		result.ErrorMessage = fmt.Sprintf("%d of the caller's sessions are still live", standing)
		if err != nil {
			result.ErrorMessage = fmt.Sprintf("whether one of the caller's sessions is still live could not be read: %v", err)
		}
	}
	err = send(result)
	// "All" includes the session this stream runs on. The reply goes first;
	// then the stream ends, now rather than at its next timer tick.
	s.recheckStandingNow()
	return err
}

// signOutRounds is how often endEverySession goes through the caller's sessions. A
// session that has ended makes no other, so a second round is rare. Whoever still signs
// in after this many is told that not all of them are over.
//
// WHAT IS NO SESSION YET IS NOT AMONG THEM. A sign-in or a connection that was approved
// before can still become one after the answer, while what was given for it works: a
// code for a minute, the ticket of a connect page for five, the code of a device until
// it is used or expires.
const signOutRounds = 5

// endEverySession ends the caller's sessions, round after round, until it finds none
// that is live. The list is read page by page, newest first, and a session that is made
// or refreshed meanwhile is in it only by chance. The next round finds that one. A
// connection of an assistant is one of them, though a sign-out leaves it alone
// (POST /auth/logout).
//
// revoked counts the sessions that ended by this call. standing is how many were live
// when it stopped, and nobody knows that when err is not nil. ctx has a limit, so it may
// stop before a very long list is done. Whoever asks again goes on with the rest.
func (s *streamSession) endEverySession(ctx context.Context, subject string) (revoked int32, standing int, err error) {
	for round := 0; ; round++ {
		sessions, err := s.ownSessions(ctx)
		if err != nil {
			return revoked, 0, err
		}
		now := time.Now().UTC()
		live := slices.DeleteFunc(sessions, func(sess *authSessionSummary) bool { return !sess.live(now) })
		if len(live) == 0 || round == signOutRounds {
			return revoked, len(live), nil
		}
		for _, sess := range live {
			ended, err := s.endSession(ctx, sess, "all_sessions")
			if err != nil {
				// Log + keep going. A partial revoke is still better than ending
				// nothing over one bad row, and the next look finds it standing.
				if s.logger != nil {
					s.logger.Warn("revoke all: per-row revoke failed",
						"error", err, "session_id", sess.ID, "subject", subject)
				}
				continue
			}
			if ended {
				revoked++
			}
		}
	}
}

// endSession ends one session of the caller's, picked from ownSessions. It
// names the person the stream's credential was resolved to, the same one
// ownSessions reads for, so the write can be held against them. ended is false when
// somebody else ended it since it was read.
//
// A session that it ended is on the audit trail when it returns, by the event that
// POST /auth/logout writes. One that somebody else ended is theirs to record.
func (s *streamSession) endSession(ctx context.Context, sess *authSessionSummary, reason string) (ended bool, err error) {
	_, caller := s.callerContextOn(ctx)
	if caller == nil {
		return false, fmt.Errorf("the stream has no resolved caller")
	}
	asServer := contextWithSystemActor(ctx)
	ended, err = RevokeAuthSessionRow(asServer, s.service.engine, caller.UserId, sess, reason)
	if ended {
		s.auditTrail().Log(asServer, identity.AuditEvent{
			Category: identity.AuditCategoryAuth, Action: "session_revoked",
			TargetType: "session", TargetId: sess.ID, ActorUserId: caller.UserId,
			Outcome: identity.AuditOutcomeSuccess, Detail: map[string]any{"reason": reason},
			SourceIP: streamSourceAddress(ctx),
		})
	}
	return ended, err
}

// RevokeAuthSessionRow persists a single revocation, for the person the
// session signs in.
//
// A session row is the server's own to write, and this package may not say
// that it is the server: every context here descends from a request
// (auth.ContextWithInternalOrigin). So the write is the identity service's,
// which reads the row itself and refuses one that is not person's
// (identity.Store.RevokeOwnAuthSession). That does not replace the handlers'
// own check, which is what tells a caller "not yours" without a write tried.
func RevokeAuthSessionRow(ctx context.Context, engine *memqlengine.MemQLEngine, person string, sess *authSessionSummary, reason string) (ended bool, err error) {
	if sess == nil || strings.TrimSpace(sess.ID) == "" {
		return false, fmt.Errorf("session summary required")
	}
	if engine == nil {
		return false, fmt.Errorf("engine not configured")
	}
	if ended, err = (&identity.Store{Engine: engine}).RevokeOwnAuthSession(ctx, sess.ID, person, reason); err != nil {
		return false, fmt.Errorf("revoke auth session: %w", err)
	}
	return ended, nil
}

// sendAuthSessionError answers a session operation the node could not finish:
// it logs the stage and the error under a reference of its own, then sends the
// QueryError through the seam with that reference (answerQueryError).
func (s *streamSession) sendAuthSessionError(requestId, correlate string, code codes.Code, message string, err error) error {
	ref := publicerror.NewRef()
	publicerror.Record(s.streamContext(), s.logger, ref, kindOf(code),
		"request_id", requestId, "grpc_code", code.String(), "message", message, "error", fmt.Sprint(err))
	return s.answerQueryError(requestId, correlate, code, ref, message, nil)
}

// handleRevokeSession revokes ONE named session belonging to the caller
// (memql#4319).
//
// # Why this is not a thin pass-through to the mutation
//
// `revokeAuthSession` declares (sessionId, revokedReason) and nothing else.
// A mutation cannot carry an owner predicate -- `filter` is a read construct
// -- so the DSL has no way to say "only if this row is yours". It is the
// server's to call, and the server is who decides whose session it may be
// called for.
//
// So the ownership check is here, and it is a MEMBERSHIP test rather than a
// comparison: the caller's own live rows are listed (listOwnSessions, as the
// caller), and an id that is not among them is refused.
//
// # not_found covers both misses on purpose
//
// "that id is not yours" and "that id does not exist" return the same
// error_code. Separating them would answer, for any id an attacker cares to
// try, whether it names a real session -- and session ids are exactly the
// thing a sessions list puts in front of somebody.
func (s *streamSession) handleRevokeSession(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.RevokeSessionMsg) error {
	if msg == nil {
		return nil
	}
	requestId := s.normalizeRequestId(envelope, msg.GetRequestId())
	correlate := envelope.GetMessageId()

	send := func(result *memqlv1.RevokeSessionResult) error {
		result.RequestId = requestId
		return s.sendServerMessage(correlate, &memqlv1.MemqlServerMessage{
			Payload: &memqlv1.MemqlServerMessage_RevokeSessionResult{
				RevokeSessionResult: result,
			},
		})
	}

	if s.service.engine == nil {
		return send(&memqlv1.RevokeSessionResult{
			ErrorCode:    "unavailable",
			ErrorMessage: "engine not configured",
		})
	}

	target := strings.TrimSpace(msg.GetSessionId())
	if target == "" {
		return send(&memqlv1.RevokeSessionResult{
			ErrorCode:    "invalid",
			ErrorMessage: "session_id is required",
		})
	}

	// The JWT subject is the admission check, as in handleRevokeAllSessions:
	// it does not scope the read below.
	subject := ""
	if claims, ok := auth.ClaimsFromContext(s.stream.Context()); ok {
		if v, ok := claims["sub"].(string); ok {
			subject = strings.TrimSpace(v)
		}
	}
	if subject == "" {
		return send(&memqlv1.RevokeSessionResult{
			ErrorCode:    "unauthenticated",
			ErrorMessage: "caller has no resolved subject",
		})
	}

	ctx, cancel := identity.ContextToItsEnd(s.stream.Context())
	defer cancel()

	// The caller's own sessions, every page of them
	// (listOwnSessions, authSessionsForSelfIncludingRevoked): the same set
	// handleRevokeAllSessions fans out over. It used to stop at the first
	// page of 50, so an old session of the caller's answered not_found.
	// Same split as handleRevokeAllSessions: the read is the caller's, the
	// write is elevated.
	sessions, err := s.ownSessions(ctx)
	if err != nil {
		return s.sendAuthSessionError(requestId, correlate, codes.Internal, "revoke session: list", err)
	}

	owned := pickOwnedLiveSession(sessions, target, time.Now().UTC())
	if owned == nil {
		return send(&memqlv1.RevokeSessionResult{
			ErrorCode:    "not_found",
			ErrorMessage: "no live session of yours has that id",
		})
	}

	// Whether this is the row backing THIS connection.
	//
	// FROM THE `sid` OF THE STREAM'S CURRENT CREDENTIAL, not from hashing the
	// bearer. The obvious version -- the SHA-256 of the bearer in the stream's
	// metadata -- reads the ORIGINAL stream metadata, which RotateAuth does not
	// update: after a rotation the hash compares against a credential this
	// stream no longer holds, so the row that IS current reports false and the
	// client stays on a page it can no longer read from. It is the same
	// session id MyAccessResult.session_id carries, so the server and the
	// client agree on which row is "this device" by construction.
	//
	// COMPARED BARE. A session's first token carries the bare id identity
	// minted; every refreshed token carries the id as the row reads back,
	// which is the canonical spelling; and the row read here is canonical. A
	// plain == was therefore false for any stream still on a first token.
	wasCurrent := sameSessionId(s.currentSessionId(), owned.ID)

	if _, err := s.endSession(ctx, owned, "user_action"); err != nil {
		return s.sendAuthSessionError(requestId, correlate, codes.Internal, "revoke session: persist", err)
	}
	err = send(&memqlv1.RevokeSessionResult{
		Success:    true,
		SessionId:  owned.ID,
		WasCurrent: wasCurrent,
	})
	if wasCurrent {
		// This stream's own session: it ends now, after the reply.
		s.recheckStandingNow()
	}
	return err
}

// sameSessionId reports whether two spellings name one session. A session id
// travels bare in a first token's `sid` and canonical everywhere a row is
// read back, so the two are compared by their short ids.
func sameSessionId(a, b string) bool {
	a, b = memqlengine.BareShortId(a), memqlengine.BareShortId(b)
	return a != "" && a == b
}

// pickOwnedSession returns the caller's own session with the given id,
// WHATEVER ITS STATE, or nil. pickOwnedLiveSession below is the same test
// narrowed to a live row; this one is for the per-device sign-out, which has
// to tell "already revoked" (still a success) from "not yours".
func pickOwnedSession(sessions []*authSessionSummary, id string) *authSessionSummary {
	for _, sess := range sessions {
		if sess != nil && sameSessionId(sess.ID, id) {
			return sess
		}
	}
	return nil
}

// pickOwnedLiveSession is the ownership check, as a decision rather than a
// side effect: it returns the caller's own LIVE session with the given id, or
// nil.
//
// A separate function because it is the security-relevant half of
// handleRevokeSession and the only half worth testing directly -- the rest is
// transport. `sessions` is the caller's own set, read as the caller by
// listOwnSessions; nothing outside this file may pass it anything else.
//
// nil for three distinct situations, deliberately collapsed:
//
//   - the id is not the caller's,
//   - it names a row that is already revoked,
//   - it names one that has already expired.
//
// The first is the security case. The other two are not failures a client
// needs distinguished: there is no live session to end, so a success would
// tell it a write happened that did not, and separate codes would give an
// attacker a way to ask whether an arbitrary id names a real row.
func pickOwnedLiveSession(sessions []*authSessionSummary, id string, now time.Time) *authSessionSummary {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	for _, sess := range sessions {
		if sess == nil || !sameSessionId(sess.ID, id) {
			continue
		}
		if !sess.live(now) {
			return nil
		}
		return sess
	}
	return nil
}
