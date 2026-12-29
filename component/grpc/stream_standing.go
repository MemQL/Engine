package memql

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"time"

	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
)

// stream_standing.go -- an OPEN stream keeps being asked whether the
// credential it runs on still stands.
//
// # Why an open stream needs asking at all
//
// The verifier checks a credential when a stream opens. A person's stream then
// stays open for as long as the client stays connected, also past the end of
// the token it was opened with. Were it not asked again, a session revoked a
// second later, a role taken away or a person deactivated would change nothing
// for it, for hours, as long as the socket held. The role the stream acts with
// is the other half of the same fact. It is the one that the stream resolved:
// at its first message, at its last rotation, or at the request that could read
// the person's row at last (ensureAccess).
//
// # What is checked, and when
//
// The stream's CURRENT credential, by the same decision stream open uses
// (verifier.Verifier.CheckStanding): its session row is not revoked, its
// person is active, and its token is not older than the person's last change
// of role.
//
//   - on a timer, every standingInterval (DefaultStandingRecheckInterval),
//     from a random point inside the first interval so the streams a deploy
//     reconnects together do not all read at the same instant afterwards, and
//     for a program at the moment its token ends (below);
//   - at every in-stream rotation, for the token being rotated in
//     (handleRotateAuth), and at once for the credential in place when a
//     rotation is refused;
//   - before every restricted message, in one place (handleMessage). Which
//     those are stands in message_kinds.go. What one of them changes is still
//     changed when the stream is over, so whoever was suspended a moment ago
//     does not wait for the timer there;
//   - at every operation and every write of a request that changes who may do
//     what, for the same reason. The engine knows which those are
//     (component/memql/authority_changes.go), and the question is on the
//     context of each request (bindStanding). A badge, and an app that runs for
//     somebody, are refused before it is asked (auth.MayChangeAuthority).
//
// "Current" matters. Rotation replaces the credential and cannot touch the
// stream context, so a check that kept asking about the stream-open token
// would end every correctly rotated stream a few minutes after a role
// change: the open-time token is behind the counter and the rotated one is
// not. The session holds the credential for that reason (streamSession
// .credential), and this file is the only reader.
//
// An app that runs for somebody (class app_session) has neither a session nor
// a counter in its token, which says for whom it runs and lasts for hours. So
// that person is what is asked about: whether they are active, and, because no
// counter tells of it, whether their role is still the one that the stream
// acts with (standingOf). So it is with a personal token, which has a row that
// says whether somebody ended it, and that is asked first.
//
// # A program's stream ends with its token
//
// A person's stream goes on past the token it was opened with, because their
// client renews it on the stream. The stream of an app that runs for somebody,
// and of a service account, takes no other token (handleRotateAuth), so the one
// it was opened with says how long it lasts. Once that token opens no stream any
// more, by this node's clock, the open one ends too, with what a new one is told
// (verifier.ErrTokenExpired). The program goes on with a new token on a new
// stream.
//
// # What happens when it fails
//
//   - The rows say the credential no longer stands: the stream ENDS, with the
//     same Unauthenticated status a new stream would get. Ending it is the
//     point for a role change too: the client refreshes, dials again, and the
//     new stream resolves the person's role from the row. Clients reconnect to
//     pick up role changes, and this is what makes them.
//   - The rows could not be read: the stream is NOT ended on the first
//     failure. At stream open there is nothing to fall back on, so an
//     unreadable row refuses. Here there is: this stream was checked at most
//     one interval ago. Ending every open stream because one read failed
//     would turn a slow database into every client redialing at once, each
//     redial costing more reads than the check that failed. So it is retried
//     after standingRetryDelay, and only after standingUncheckedLimit
//     consecutive failures is the stream ended, as Unavailable. That bounds
//     how long a stream can run unchecked to one interval plus the retries.
//
//   - Neither a restricted message nor a change of who may do what is carried
//     out in either case. A verdict ends the stream as above, once the answer
//     is out. A check that could not be made leaves it open and spends none of
//     the timer's retries, and the caller may ask again.
//
//   - One thing is carried out all the same: whoever ends a session of their own
//     while their role has changed and nothing else (standingBeforeAdministration).
//
// # The cost
//
// Two one-row reads per open stream per interval, both by id
// (component/identity/session_standing.go). At the default interval that is
// two reads every five minutes for each open stream, and two for each
// restricted message and each change of who may do what. An app that runs for
// somebody may do neither, so for its stream only the timer reads, and both
// times its person's row. A personal token's stream takes three: the token's
// row, and its person's twice.
//
// A key or a link that somebody makes for themselves takes two reads more, right
// where it is stored (component/memql/lasting_hold.go).
//
// # What survives a retry, a pause or a replica change
//
// Nothing is kept here. The verdict is read from the rows each time, on
// whichever replica holds the stream, so a revocation made through any node
// reaches a stream held by any other at that stream's next check. A stream
// that reconnects to another replica is checked at open there.

// DefaultStandingRecheckInterval is how often an open stream re-checks its
// credential. It is the bound on how long a revocation, a role change or a
// deactivation can go unnoticed by a stream that simply stays connected. Five
// minutes is the value memql#106 set for the counter's periodic re-check; it
// is a third of an access token's life, and short enough that "end their
// sessions" is true within a coffee rather than within a working day.
const DefaultStandingRecheckInterval = 5 * time.Minute

const (
	// standingRetryDelay is how soon a check that could not be made is tried
	// again.
	standingRetryDelay = 30 * time.Second
	// standingUncheckedLimit is how many consecutive checks may fail to be
	// made before the stream is ended as Unavailable.
	standingUncheckedLimit = 3
)

// currentCredential returns the credential this stream currently runs on, or
// nil when the verifier admitted none: a stream admitted by the operator or
// the anonymous interceptor, or on a node with no verifier.
func (s *streamSession) currentCredential() *verifier.VerifiedClaims {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	return s.currentCredentialLocked()
}

// currentCredentialLocked is currentCredential for a caller holding accessMu.
// The stream-open credential is read off the stream context once; every later
// one arrives through rotation, which sets it directly.
func (s *streamSession) currentCredentialLocked() *verifier.VerifiedClaims {
	if !s.credentialLoaded {
		s.credentialLoaded = true
		if s.stream != nil {
			if vc, ok := verifier.VerifiedFromContext(s.stream.Context()); ok {
				s.credential = vc
			}
		}
	}
	return s.credential
}

// bindCredentialOf puts the stream's current credential on a request of ac's,
// and with it the question whether it still stands.
//
// The stream's context still holds the one it opened with, and says by its
// token who wrote what the request writes, and by its claims whether this is a
// person's own session or a badge. A request that ac made before a rotation
// keeps the credential it has, as does a stream that no verifier admitted.
func (s *streamSession) bindCredentialOf(ctx context.Context, ac *auth.AccessContext) context.Context {
	s.accessMu.Lock()
	vc, current := s.currentCredentialLocked(), s.access == ac
	s.accessMu.Unlock()
	if opened, _ := verifier.VerifiedFromContext(ctx); vc != nil && vc != opened && current {
		ctx = verifier.AttachToContext(ctx, vc)
	}
	return s.bindStanding(ctx, ac)
}

// bindStanding puts on a request the question whether its credential still
// stands, for the engine to ask where the request changes who may do what
// (auth.CredentialStands). It is about the credential of the request and the
// actor that it was made as, not about the stream's current ones: a request that
// was under way when the person's role changed goes on with the old role. It is
// asked with the stream's context, so that nothing the request has put on its own
// takes part in the reads.
func (s *streamSession) bindStanding(ctx context.Context, ac *auth.AccessContext) context.Context {
	vc, admitted := verifier.VerifiedFromContext(ctx)
	if !admitted || s.service == nil || s.service.verifier == nil {
		return ctx
	}
	return auth.ContextWithCredentialStanding(ctx, vc.UserId, func() error {
		return s.standingOf(s.stream.Context(), vc, ac)
	})
}

// standingOf asks whether a credential of this stream still stands for the actor
// that it acts as, which is nil while nothing has asked for one.
//
// The end of a program's token is looked at first. The clock says when that is,
// so rows that cannot be read do not keep its stream open.
//
// Where the token has no counter to say that its person was given another role or
// place, the role that they act with is compared.
func (s *streamSession) standingOf(ctx context.Context, vc *verifier.VerifiedClaims, ac *auth.AccessContext) error {
	if end, ends := endsWithItsToken(vc); ends && !time.Now().Before(end) {
		return verifier.ErrTokenExpired
	}
	if err := s.service.verifier.CheckStanding(ctx, vc); err != nil || ac == nil || !verifier.HasNoCounter(vc) {
		return err
	}
	now, err := s.accessNow(ctx, vc, ac)
	if err != nil || now.Role == ac.Role {
		return err
	}
	// Whoever was suspended between the two reads acts as less by now, and is told that they
	// are suspended.
	if err := s.service.verifier.CheckStanding(ctx, vc); err != nil {
		return err
	}
	return verifier.ErrTokenSuperseded
}

// endsWithItsToken reports whether a stream lasts only as long as the token that
// it runs on, and until when: from then on that token opens no stream either. It
// is so for the two classes that isMachineCredentialClass knows, whose stream
// takes no other token. A token that names no end has ended.
func endsWithItsToken(vc *verifier.VerifiedClaims) (end time.Time, ends bool) {
	if vc == nil || !isMachineCredentialClass(vc.Class) {
		return time.Time{}, false
	}
	return vc.ExpiresAt.Add(verifier.TokenLeeway), true
}

// nextCheckIn is how long the timer runs until the next check: wait, or less
// where the stream ends with its token before that.
func (s *streamSession) nextCheckIn(wait time.Duration) time.Duration {
	if end, ends := endsWithItsToken(s.currentCredential()); ends {
		return min(wait, time.Until(end))
	}
	return wait
}

// accessNow is ac, whom the credential vc acts as, with what their row says at this
// moment. A stream goes on with what it read when it opened (ensureAccess), and this is
// for what may not go by that. Whoever is known by no row stays who they are: the
// operator's key, a machine, a node without a resolver.
func (s *streamSession) accessNow(ctx context.Context, vc *verifier.VerifiedClaims, ac *auth.AccessContext) (*auth.AccessContext, error) {
	if vc == nil || ac == nil || s.service.identityResolver == nil || !strings.HasPrefix(ac.UserId, "v1:identity:user:") {
		return ac, nil
	}
	now, err := s.service.identityResolver.LoadFromClaims(memqlengine.ContextWithFreshRead(ctx), vc.ClaimsMap)
	switch {
	case errors.Is(err, auth.ErrUserNotProvisioned):
		return nil, verifier.ErrPersonInactive
	case err != nil:
		return nil, &verifier.StandingUnavailableError{Err: err}
	}
	return now, nil
}

// standingOfCurrentCredential asks whether the stream's current credential
// still stands. Nil when it does, and when there is nothing to ask about.
func (s *streamSession) standingOfCurrentCredential(ctx context.Context) error {
	if s == nil || s.service == nil || s.service.verifier == nil {
		return nil
	}
	s.accessMu.Lock()
	vc, ac := s.currentCredentialLocked(), s.access
	s.accessMu.Unlock()
	if vc == nil {
		return nil
	}
	return s.standingOf(ctx, vc, ac)
}

// endForStanding ends the stream with the status a failed check maps to. It
// never blocks: the channel holds one verdict, and a stream needs only one.
func (s *streamSession) endForStanding(err error) {
	if s == nil || err == nil {
		return
	}
	verifier.RecordStandingReject(metrics.SurfaceGRPC, err)
	if s.logger != nil {
		vc := s.currentCredential()
		subject, sessionId := "", ""
		if vc != nil {
			subject, sessionId = vc.UserId, vc.SessionId
		}
		s.logger.Info("grpc auth: open stream ended, its credential no longer stands",
			"subject", subject,
			"session_id", sessionId,
			"reason", verifier.DescribeStanding(err))
	}
	select {
	case s.standingLost <- verifier.StandingStatus(err):
	default:
	}
}

// recheckStandingNow re-checks the current credential outside the timer and
// ends the stream on a refusal. A check that could not be made is left to the
// timer, which owns the retry budget.
func (s *streamSession) recheckStandingNow() {
	if s == nil || s.stream == nil {
		return
	}
	if err := s.standingOfCurrentCredential(s.stream.Context()); verifier.StandingRefused(err) {
		s.endForStanding(err)
	}
}

// standingBeforeAdministration asks about the current credential for a
// restricted message, and ends the stream on a refusal.
//
// A CHANGE OF ROLE KEEPS NOBODY SIGNED IN. An ending goes by no role, and whoever
// sends one with a token from before the change could send it with a new one a
// moment later: their session stands. So it is carried out, and the stream ends
// after it. Every other refusal holds for an ending too, and none is hidden behind
// this one, because the counter is compared last (verifier.SessionStanding.Check).
func (s *streamSession) standingBeforeAdministration(ctx context.Context, envelope *memqlv1.MemqlClientMessage) error {
	err := s.standingOfCurrentCredential(ctx)
	switch {
	case verifier.StandingRefused(err):
		s.endForStanding(err)
	case err != nil:
		verifier.RecordStandingReject(metrics.SurfaceGRPC, err)
	}
	if endsASession(envelope) && errors.Is(err, verifier.ErrTokenSuperseded) {
		return nil
	}
	return err
}

// refuseForStanding answers a restricted message whose credential no longer
// stands, or could not be asked about: nothing was done, and why. What an
// administrator does to people is answered in its own words, as every refusal
// of it is, and each other message as the badge gate answers it.
func (s *streamSession) refuseForStanding(envelope *memqlv1.MemqlClientMessage, err error) error {
	code, sentence := status.Code(verifier.StandingStatus(err)), "nothing was done: "+verifier.DescribeStanding(err)
	if msg := envelope.GetIdentityAdmin(); msg != nil {
		return s.replyIdentityAdmin(envelope, &memqlv1.IdentityAdminResult{
			RequestId: msg.GetRequestId(), ErrorCode: int32(code), ErrorReason: verifier.StandingCode(err), ErrorMessage: "identity admin: " + sentence})
	}
	return s.sendQueryErrorWithMetadata(badgePayloadRequestId(envelope), envelope.GetMessageId(), code, sentence,
		map[string]string{"code": verifier.StandingCode(err)})
}

// standingAfterAnswer is given what a request failed with, once its answer is
// out. Where its credential no longer stands, the one that the stream runs on
// now is asked about at once, as after a refused rotation, and the stream ends
// with it.
func (s *streamSession) standingAfterAnswer(failed error) {
	if !verifier.StandingFailed(failed) {
		return
	}
	verifier.RecordStandingReject(metrics.SurfaceGRPC, failed)
	if verifier.StandingRefused(failed) {
		s.recheckStandingNow()
	}
}

// watchStanding re-checks the stream's credential until the stream closes.
// One goroutine and one timer per stream; it holds nothing between checks.
func (s *streamSession) watchStanding() {
	if s == nil || s.service == nil || s.service.verifier == nil || s.stream == nil {
		// No verifier: authentication is off on this node, or this is the
		// identity binary, which admits operators only. Nothing was checked
		// at open and there is nothing to re-check.
		return
	}
	interval := s.service.standingInterval
	if interval <= 0 {
		interval = DefaultStandingRecheckInterval
	}
	retry := standingRetryDelay
	if retry > interval {
		retry = interval
	}
	ctx := s.stream.Context()
	// The first check lands at a random point in (0, interval], so no stream
	// waits longer than one interval for it and streams opened together
	// spread out.
	timer := time.NewTimer(s.nextCheckIn(time.Duration(rand.Int64N(int64(interval))) + 1))
	defer timer.Stop()
	unchecked := 0
	for {
		select {
		case <-s.closeChan:
			return
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		err := s.standingOfCurrentCredential(ctx)
		switch {
		case err == nil:
			unchecked = 0
			timer.Reset(s.nextCheckIn(interval))
		case verifier.StandingRefused(err):
			s.endForStanding(err)
			return
		default:
			// The rows could not be read (or, on a node built without a
			// checker, there is none to ask). See "What happens when it
			// fails" above for why this is not an immediate end.
			unchecked++
			if unchecked >= standingUncheckedLimit {
				s.endForStanding(err)
				return
			}
			if s.logger != nil {
				s.logger.Warn("grpc auth: open stream could not be re-checked; retrying",
					"attempt", unchecked,
					"of", standingUncheckedLimit,
					"reason", verifier.DescribeStanding(err))
			}
			timer.Reset(s.nextCheckIn(retry))
		}
	}
}

// rotateStandingError maps a failed standing check to the RotateAuthResult a
// client receives: a stable code it can branch on, and the sentence a person
// can read.
func rotateStandingError(err error) (code, description string) {
	switch {
	case verifier.StandingRefused(err):
		description = verifier.DescribeStanding(err)
		switch description {
		case verifier.ErrSessionRevoked.Error():
			return "session_revoked", description
		case verifier.ErrSessionUnknown.Error():
			return "session_not_found", description
		case verifier.ErrPersonInactive.Error():
			return "account_not_active", description
		default:
			return "token_revoked", description
		}
	case errors.Is(err, verifier.ErrStandingNotConfigured):
		return "session_check_unconfigured", "this node cannot check whether a session still stands; cannot honor RotateAuth"
	default:
		// Not a verdict on the token: the rows could not be read. The client
		// keeps its stream and tries the rotation again.
		return "session_check_unavailable", "the session could not be checked just now; try again"
	}
}

// currentSessionId names the session this stream currently runs on: the `sid`
// of its current credential, bare or canonical as the token carried it. Empty
// for a credential that carries no session.
//
// From the CURRENT credential, for the reason the re-check reads it: rotation
// replaces the credential without touching the stream context. A stream that
// rotated onto another session's token is on that session.
func (s *streamSession) currentSessionId() string {
	if s == nil {
		return ""
	}
	if vc := s.currentCredential(); vc != nil {
		return vc.SessionId
	}
	if s.stream == nil {
		return ""
	}
	return sessionIdFromClaims(s.stream.Context())
}
