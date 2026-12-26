package verifier

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/metrics"
)

// standing.go -- whether a credential the verifier accepted STILL STANDS.
//
// # What a signature cannot say
//
// VerifyBearer proves a token was minted by identity and has not expired.
// It cannot say that, since the mint, the person signed out, an operator
// revoked the session, the person's role changed, or the person was
// deactivated. Those facts live in two rows, and a token names both:
//
//	sid  the v1:identity:authSession row. Its id is the same for every token
//	     of the session, so "is this session revoked" is asked by it.
//	sub  the v1:identity:user row. It carries revocationEpoch, a counter the
//	     store raises whenever the person's role changes
//	     (component/memql/account_authority_store.go). Every token carries
//	     the value it was minted at, as revocation_epoch.
//
// A user credential stands when its session exists and is not revoked, its
// person is active, and its counter is not behind the row's.
//
// # One decision, called from every place a session is accepted
//
// The session is looked up by its id, and not by the bearer's hash. The row
// records the hash of the session's first access token and a refresh never
// rewrites it, so every refreshed token would match no row.
//
// Both rows are asked about in one decision, so that no seam asks about one and
// leaves out the other. It is here once, and it is installed once, on the Verifier
// (SetStanding). Every seam that admits a person already holds the verifier
// and asks it (Verifier.CheckStanding): the stream interceptors at stream
// open, the HTTP middleware for the bff's HTTP routes, in-stream rotation, and an open stream
// that is asked again, every few minutes, before a restricted message and at a
// change of who may do what (component/grpc/stream_standing.go). A verifier
// with no checker REFUSES every person rather than skipping the check. The identity node verifies
// the tokens it is shown itself (its bearer routes, the badge grant among
// them), so it calls SessionStanding.Check with the claims
// it verified, after refusing every class that is not a person's own session
// (identity.ErrNotAPersonsSession, below).
//
// # What a failed check does, and why
//
// Three outcomes, on purpose:
//
//  1. The rows say NO (revoked, unknown session, inactive person, counter
//     behind): the credential is refused as Unauthenticated / 401. A client
//     answers that by refreshing. A refresh mints a token at the current
//     counter and role, so a person whose role changed is back in seconds
//     with the right authority, and a revoked or deactivated one is refused
//     at the refresh too and lands on sign-in.
//  2. The rows could not be READ: the request is refused as Unavailable /
//     503, never let through. Letting it through would make a revoked
//     session usable whenever the database is slow, and a saturated database
//     is exactly when a lookup times out. It is not Unauthenticated either:
//     that tells the client its credential is bad, and the client's answer is
//     to throw the session away, so one slow minute would sign everybody out.
//     Unavailable is what a client retries. (The node-token gate makes the
//     same choice for the same reason: component/node
//     node_token_revocation.go.)
//  3. A session nobody can find is refused like a revoked one (case 1). Every
//     mint writes the row before it hands out the token, and nothing deletes
//     a session row, so a signed token with no row means the row was lost (a
//     database restored behind live tokens) or the token names none. Neither
//     can be shown not to be revoked.
//
// # Which credentials it covers
//
// A person's own session token, a JWT of class "user", and an assistant's
// (class "assistant"), which carries the session of its connection and the
// counter of its person, and so ends when either of them moves.
//
// The token of an app that runs for a person (class "app_session") has no
// session row and does not say at which counter it was made. Its `sub` is that
// person, and it stands while they are active. That they were given another role
// does not show here: whoever acts under a role that it read before compares the
// two (an open stream does, component/grpc/stream_standing.go). When a link let
// the person in and nobody has shown yet that their address is theirs, the token
// names the counter at which it is over (over_at_epoch): showing the address
// raises the counter to it (component/memql, address_shown.go).
//
// A personal token (SourcePAT) acts for its person too, and has a row of its own,
// which says whether somebody ended it. It has no hour of its own at which it ends.
// It stands while that row is active and its person is. It carries no counter, so
// another role is found as it is for an app's run.
//
// The other machine classes (service_account, node), a badge grant and a role-test
// token have no session row and carry no counter either. On the nodes
// this verifier guards they pass untouched, bounded by their own short lifetimes
// and by the interceptors that pin each class to its surfaces.
//
// No row says when a token ends. The open stream of an app's run, and of a service
// account, ends with its token (ErrTokenExpired, component/grpc/stream_standing.go).
//
// The identity node has no such pinning in front of its routes, and every
// route there that asks this question acts for a person. So it refuses the
// other classes before asking (identity.IsPersonsOwnSession,
// component/identity/person_session.go) with identity.ErrNotAPersonsSession,
// which StandingRefused counts as a refusal: a caller that branches on
// StandingRefused refuses it rather than reading it as a check that could not
// be made. On the other nodes an assistant's token meets it, and one of a class
// the node does not know, from Verifier.VerifyBearer, before a session is asked
// about.

// Refusals: what the rows said. Each is a distinct reason so a log line, a
// metric and a person reading either can tell them apart.
var (
	// ErrSessionRevoked: the session row carries revokedAt.
	ErrSessionRevoked = errors.New("session revoked")
	// ErrSessionUnknown: the token carries no `sid`, or no row has that id.
	ErrSessionUnknown = errors.New("session not found")
	// ErrPersonInactive: no active person has the token's `sub`.
	ErrPersonInactive = errors.New("account not active")
	// ErrTokenSuperseded: the token was minted before the person's access
	// last changed (its revocation_epoch is behind the row's). The wire text
	// goes with the code that clients know it by, token_revoked (StandingCode).
	ErrTokenSuperseded = errors.New("token revoked")
	// ErrPersonalTokenEnded: somebody ended the personal token, or no row has
	// its id.
	ErrPersonalTokenEnded = errors.New("personal token ended")
	// ErrTokenExpired: the token has ended, TokenLeeway allowed for. A stream
	// that lasts as long as its token ends with this
	// (component/grpc/stream_standing.go). VerifyBearer refuses such a token in
	// words of its own, and nothing is asked about it.
	ErrTokenExpired = errors.New("token expired")
	// ErrStandingNotConfigured: the seam was built with no StandingChecker.
	ErrStandingNotConfigured = errors.New("session check not configured")
)

// StandingUnavailableError reports that the rows could not be read. It is
// never a verdict on the credential.
type StandingUnavailableError struct{ Err error }

func (e *StandingUnavailableError) Error() string {
	return "session check unavailable: " + e.Err.Error()
}

func (e *StandingUnavailableError) Unwrap() error { return e.Err }

// StandingRefused reports whether err is a verdict that the credential no
// longer stands, as opposed to a check that could not be made. A credential
// that is not a person's own session at all (identity.ErrNotAPersonsSession)
// is such a verdict too: nothing about it changes on a retry.
func StandingRefused(err error) bool {
	return errors.Is(err, ErrSessionRevoked) || errors.Is(err, ErrSessionUnknown) ||
		errors.Is(err, ErrPersonInactive) || errors.Is(err, ErrTokenSuperseded) ||
		errors.Is(err, ErrPersonalTokenEnded) || errors.Is(err, ErrTokenExpired) ||
		errors.Is(err, identity.ErrNotAPersonsSession)
}

// StandingFailed reports whether err is what a check says of a credential that may not be
// used: a refusal, or that the check could not be made. A seam asks it whose errors are
// not all a check's.
func StandingFailed(err error) bool {
	var unavailable *StandingUnavailableError
	return StandingRefused(err) || errors.Is(err, ErrStandingNotConfigured) || errors.As(err, &unavailable)
}

// StandingSource is the reads the decision is made from. *identity.Store
// provides them (component/identity/session_standing.go); the methods return
// plain values so that package does not have to import this one.
type StandingSource interface {
	// SessionRevocation reports the session row with this id. found is false
	// when the id is empty or no row has it.
	SessionRevocation(ctx context.Context, sessionId string) (found, revoked bool, reason string, err error)
	// PersonStanding reports whether an active person has this id, and their
	// current revocation counter.
	PersonStanding(ctx context.Context, userId string) (active bool, epoch int64, err error)
	// PersonalTokenStands reports whether the personal token whose row has this
	// id is there and nobody has ended it.
	PersonalTokenStands(ctx context.Context, tokenId string) (bool, error)
}

// StandingChecker is what a seam that admits credentials is built with.
type StandingChecker interface {
	// CheckStanding returns nil when vc may be admitted. A refusal satisfies
	// StandingRefused; any other error means the check could not be made.
	CheckStanding(ctx context.Context, vc *VerifiedClaims) error
}

// SessionCredential is the part of a verified user token the decision reads.
// It exists so a caller that verified a token by another route (identity's
// own cookie pages hold identity.AccessTokenClaims, not VerifiedClaims) asks
// the same question in the same words.
type SessionCredential struct {
	UserId          string // the token's sub
	SessionId       string // the token's sid, bare or canonical
	RevocationEpoch int64  // the token's revocation_epoch
}

// SessionStanding is the production StandingChecker: the decision, over a
// StandingSource.
type SessionStanding struct {
	Source StandingSource
}

// CheckStanding applies the decision to a verified credential. One that acts
// for nobody (actsForAPerson) passes: see "Which credentials it covers" above.
func (s SessionStanding) CheckStanding(ctx context.Context, vc *VerifiedClaims) error {
	if vc == nil {
		return &StandingUnavailableError{Err: errors.New("no verified claims")}
	}
	switch {
	case CarriesSession(vc):
		return s.Check(ctx, SessionCredential{UserId: vc.UserId, SessionId: vc.SessionId, RevocationEpoch: vc.RevocationEpoch})
	case runsForAPerson(vc):
		epoch, err := s.activePerson(ctx, vc.UserId)
		if err == nil && vc.OverAtEpoch > 0 && epoch >= vc.OverAtEpoch {
			return ErrTokenSuperseded
		}
		return err
	case isPersonalToken(vc):
		return s.checkPersonalToken(ctx, vc)
	}
	return nil
}

// checkPersonalToken is Check for a personal token: its own row first, and then
// its person's.
func (s SessionStanding) checkPersonalToken(ctx context.Context, vc *VerifiedClaims) error {
	if s.Source == nil {
		return &StandingUnavailableError{Err: errors.New("no standing source")}
	}
	stands, err := s.Source.PersonalTokenStands(ctx, vc.PATID)
	if err != nil {
		return &StandingUnavailableError{Err: err}
	}
	if !stands {
		return ErrPersonalTokenEnded
	}
	_, err = s.activePerson(ctx, vc.UserId)
	return err
}

// Check is the decision itself.
//
// The session is read first: a revoked session is the common refusal and the
// one a person asked for, so it is the reason they should be given. The
// person is read second, and both reads are always made for a credential
// that stands: there is no cheaper answer to "has anything changed" than
// reading the two rows that would have changed.
//
// The counter is compared last. So ErrTokenSuperseded says that the person's
// role has changed and that nothing else is wrong, and whoever signs out goes by
// that (component/grpc/stream_standing.go).
func (s SessionStanding) Check(ctx context.Context, c SessionCredential) error {
	if s.Source == nil {
		return &StandingUnavailableError{Err: errors.New("no standing source")}
	}
	if strings.TrimSpace(c.SessionId) == "" {
		// Every token identity mints for a person carries its session. One
		// that does not names nothing that could be revoked, so it is
		// refused rather than trusted for its whole life.
		return ErrSessionUnknown
	}
	found, revoked, _, err := s.Source.SessionRevocation(ctx, c.SessionId)
	if err != nil {
		return &StandingUnavailableError{Err: err}
	}
	if !found {
		return ErrSessionUnknown
	}
	if revoked {
		return ErrSessionRevoked
	}
	epoch, err := s.activePerson(ctx, c.UserId)
	if err != nil {
		return err
	}
	if c.RevocationEpoch < epoch {
		return ErrTokenSuperseded
	}
	return nil
}

// activePerson is the counter of the person with this id, who has to be active.
func (s SessionStanding) activePerson(ctx context.Context, userId string) (epoch int64, err error) {
	if s.Source == nil {
		return 0, &StandingUnavailableError{Err: errors.New("no standing source")}
	}
	active, epoch, err := s.Source.PersonStanding(ctx, userId)
	if err != nil {
		return 0, &StandingUnavailableError{Err: err}
	}
	if !active {
		return 0, ErrPersonInactive
	}
	return epoch, nil
}

// CarriesSession reports whether vc names a session, whose row the standing
// check reads: a person's own token does, and so does an assistant's.
func CarriesSession(vc *VerifiedClaims) bool {
	return vc != nil && vc.Source == SourceJWT && (vc.Class == ClassUser || vc.Class == ClassAssistant)
}

// runsForAPerson reports whether vc is the token of an app that runs for
// somebody, which names that person and no session.
func runsForAPerson(vc *VerifiedClaims) bool {
	return vc != nil && vc.Source == SourceJWT && vc.Class == ClassAppSession
}

// isPersonalToken reports whether vc is a personal token, which names its person
// and the row that says whether it was ended.
func isPersonalToken(vc *VerifiedClaims) bool {
	return vc != nil && vc.Source == SourcePAT
}

// actsForAPerson reports whether vc is a credential that the standing check
// reads rows for.
func actsForAPerson(vc *VerifiedClaims) bool {
	return CarriesSession(vc) || runsForAPerson(vc) || isPersonalToken(vc)
}

// HasNoCounter reports whether vc acts for a person and does not say at which
// counter it was made. Another role of theirs does not show in the check then,
// and whoever acts under a role that it read before compares the two.
func HasNoCounter(vc *VerifiedClaims) bool {
	return runsForAPerson(vc) || isPersonalToken(vc)
}

// StandingUnchecked admits every credential without reading anything.
//
// It exists so that leaving the check out is something a caller WRITES. A
// verifier with no checker refuses every person; one given this says, in the
// source that built it, that it accepts sessions it cannot revoke. Tests of
// the verifier's other behaviour use it. No node does.
var StandingUnchecked StandingChecker = uncheckedStanding{}

type uncheckedStanding struct{}

func (uncheckedStanding) CheckStanding(context.Context, *VerifiedClaims) error { return nil }

// checkStanding is Verifier.CheckStanding without the verifier.
//
// A NIL CHECKER REFUSES. If it let people pass, a node without one would look
// like any other, and neither an ended session nor a role change would mean
// anything there. A verifier with no checker admits no person at all, which a
// single request in any test or on any cluster shows at once. Credentials that
// act for no person are unaffected either way.
func checkStanding(ctx context.Context, checker StandingChecker, vc *VerifiedClaims) error {
	if checker == nil {
		if actsForAPerson(vc) {
			return ErrStandingNotConfigured
		}
		return nil
	}
	return checker.CheckStanding(ctx, vc)
}

// StandingStatus maps a failed check to what a stream caller is told. See
// "What a failed check does" above for why the two codes differ. The status
// carries StandingCode as its ErrorInfo reason: the gRPC server's outermost
// layer logs the sentence and sends the fixed message in its place,
// and the reason is what still tells the caller which refusal it was. The
// status of a token that has ended is the exception, and carries none.
func StandingStatus(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrTokenExpired):
		// What StreamInterceptor says of a token that has ended, which gives
		// no reason: a client learns one answer to it.
		return status.Error(codes.Unauthenticated, GenericRejectMessage)
	case StandingRefused(err):
		return standingStatus(codes.Unauthenticated, standingWireMessage(err), StandingCode(err))
	case errors.Is(err, ErrStandingNotConfigured):
		return standingStatus(codes.Internal, ErrStandingNotConfigured.Error(), StandingCode(err))
	default:
		return standingStatus(codes.Unavailable, "session check unavailable", StandingCode(err))
	}
}

// standingStatus is a status whose ErrorInfo reason is the refusal's code.
func standingStatus(code codes.Code, sentence, reason string) error {
	st, err := status.New(code, sentence).WithDetails(&errdetails.ErrorInfo{Reason: reason})
	if err != nil {
		// WithDetails fails only for a code of OK, which no refusal has.
		return status.Error(code, sentence)
	}
	return st.Err()
}

// StandingHTTPStatus is StandingStatus for an HTTP caller: the status code and
// the refusal's sentence, which the middleware logs under the reference its
// answer carries (StandingCode is the code it answers with).
func StandingHTTPStatus(err error) (int, string) {
	switch {
	case err == nil:
		return http.StatusOK, ""
	case StandingRefused(err):
		return http.StatusUnauthorized, standingWireMessage(err)
	case errors.Is(err, ErrStandingNotConfigured):
		return http.StatusInternalServerError, ErrStandingNotConfigured.Error()
	default:
		return http.StatusServiceUnavailable, "session check unavailable"
	}
}

// StandingCode is the protocol code a failed check is answered with: the
// vocabulary identity's own bearer routes and an in-stream rotation answer
// with, so a client learns one set of words for "this session is over".
func StandingCode(err error) string {
	switch {
	case errors.Is(err, identity.ErrNotAPersonsSession):
		return "caller_class_rejected"
	case errors.Is(err, ErrSessionRevoked):
		return "session_revoked"
	case errors.Is(err, ErrSessionUnknown):
		return "session_not_found"
	case errors.Is(err, ErrPersonInactive):
		return "account_not_active"
	case errors.Is(err, ErrTokenSuperseded), errors.Is(err, ErrPersonalTokenEnded):
		return "token_revoked"
	case errors.Is(err, ErrTokenExpired):
		return "invalid_token"
	case errors.Is(err, ErrStandingNotConfigured):
		return "session_check_unconfigured"
	default:
		return "session_check_unavailable"
	}
}

// standingWireMessage is the refusal's own sentence. It is specific where the
// verifier's own refusals are deliberately vague, and the difference is the
// caller: this one presented a token identity really signed, so naming what
// happened to its session tells an attacker nothing a forgery could use and
// tells the person holding it what to do next.
func standingWireMessage(err error) string {
	for _, known := range []error{ErrSessionRevoked, ErrSessionUnknown, ErrPersonInactive, ErrTokenSuperseded, ErrPersonalTokenEnded, ErrTokenExpired, identity.ErrNotAPersonsSession} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "session no longer valid"
}

// standingRejectLabels is the (reason, code) pair a failed check is counted
// under on memql_auth_rejects_total.
func standingRejectLabels(err error) (reason, code string) {
	switch {
	case errors.Is(err, ErrSessionRevoked):
		return metrics.ReasonSessionRevoked, metrics.CodeUnauthenticated
	case errors.Is(err, ErrSessionUnknown):
		return metrics.ReasonSessionUnknown, metrics.CodeUnauthenticated
	case errors.Is(err, ErrPersonInactive):
		return metrics.ReasonPersonInactive, metrics.CodeUnauthenticated
	case errors.Is(err, ErrTokenSuperseded), errors.Is(err, ErrPersonalTokenEnded):
		return metrics.ReasonTokenRevoked, metrics.CodeUnauthenticated
	case errors.Is(err, ErrTokenExpired):
		return metrics.ReasonInvalidToken, metrics.CodeUnauthenticated
	case errors.Is(err, identity.ErrNotAPersonsSession):
		return metrics.ReasonWrongClass, metrics.CodeUnauthenticated
	case errors.Is(err, ErrStandingNotConfigured):
		return metrics.ReasonRevocationCheckError, metrics.CodeInternal
	default:
		return metrics.ReasonRevocationCheckError, metrics.CodeUnavailable
	}
}

// RecordStandingReject counts one failed check on the given surface. Exported
// for the seams outside this package (in-stream rotation and the periodic
// re-check), so every surface counts the same refusal under the same labels.
func RecordStandingReject(surface string, err error) {
	if err == nil {
		return
	}
	reason, code := standingRejectLabels(err)
	metrics.AuthReject(surface, reason, code)
}

// describeStanding is the log field for a failed check: the refusal's name,
// or the read error when the check could not be made.
func describeStanding(err error) string {
	switch {
	case err == nil:
		return ""
	case StandingRefused(err):
		return standingWireMessage(err)
	case errors.Is(err, ErrStandingNotConfigured):
		return ErrStandingNotConfigured.Error()
	default:
		return fmt.Sprintf("unavailable: %v", err)
	}
}

// DescribeStanding is describeStanding for the seams outside this package.
func DescribeStanding(err error) string { return describeStanding(err) }
