package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// PersonSessionRequired is the code RequirePersonSession's every refusal begins
// with, followed by a colon and a sentence saying who may do this.
const PersonSessionRequired = "person_session_required"

// LocalDevSubject is the subject the no-auth troubleshooting interceptor stamps
// on every stream; component/grpc's LocalDevSubject is defined as this value.
// Its access context is an owner with neither the Synthetic nor the Unranked
// flag, so the subject is the only thing that says nobody signed in.
const LocalDevSubject = "local-dev"

// OperatorSubject is the subject the operator credential's interceptor stamps
// on a stream it admitted (component/grpc operator_stream_interceptor.go,
// whose OperatorSubject is defined as this value), and OperatorClaimKey the
// claim it stamps beside it once the presented key matched MEMQL_OPERATOR_KEY.
// No token the identity service mints carries either: its user ids never start
// `cluster:` (person_id.go), and it never signs this claim.
const (
	OperatorSubject  = "cluster:operator"
	OperatorClaimKey = "identity.operator"
)

// LocalDevClaimKey is the claim that the no-auth troubleshooting shim stamps. No token has
// it: the identity service never signs it.
const LocalDevClaimKey = forwardedClaimLocalDev

// isLocalDevShim reports whether id and claims are the no-auth troubleshooting
// shim's: its subject, or the claim a forwarded hop carries for it
// (ForwardedClaimsWithLocalDev). One recognition for both readers,
// RequirePersonSession and ServerMadeClusterOwner.
func isLocalDevShim(id string, claims map[string]any) bool {
	return strings.EqualFold(id, LocalDevSubject) || claims[forwardedClaimLocalDev] != nil
}

// ServerMadeClusterOwner reports whether the actor on ctx, named id, is a
// cluster owner the server itself made rather than a person: the no-auth
// troubleshooting shim (MEMQL_IDENTITY_ENABLED=false, which admits every stream
// as LocalDevSubject), or the operator credential's synthetic owner
// (OperatorSubject with the OperatorClaimKey its interceptor stamps). Both are
// owners by construction: they exist so a cluster can be reached when nobody
// can sign in, and they have no user row and so no stored role.
//
// IT READS ONLY WHAT THE SERVER STAMPS, never a role claim. Both shims claim
// role "owner", and so can any token; that claim decides nothing here, and a
// person's standing comes only from their stored role. The ids must match, as
// in ActsForNoPerson: a call naming somebody else under one of these contexts
// is not about the shim.
//
// A forwarded operator hop carries no OperatorClaimKey (ForwardedAuthority's
// class is chain-of-custody state, not an authorization input), so it is not
// recognised here and its caller decides as for anybody else.
func ServerMadeClusterOwner(ctx context.Context, id string) bool {
	ac, ok := AccessFromContext(ctx)
	if !ok || ac == nil || strings.TrimSpace(ac.UserId) != strings.TrimSpace(id) {
		return false
	}
	claims, _ := ClaimsFromContext(ctx)
	if isLocalDevShim(ac.UserId, claims) {
		return true
	}
	_, stamped := claims[OperatorClaimKey]
	return ac.UserId == OperatorSubject && stamped
}

var errPersonSessionRequired = errors.New(PersonSessionRequired)

// IsPersonSessionRequired reports whether err is a RequirePersonSession refusal.
func IsPersonSessionRequired(err error) bool { return errors.Is(err, errPersonSessionRequired) }

// RefuseWithoutApproval is RequirePersonSession's refusal for a change that a person can also make
// through a connection of theirs, with an approval, and that came without a good one.
func RefuseWithoutApproval() error { return refusePersonSession(approvalRefusal) }

// The reasons more than one path gives. A badge is a person signed in under a
// role ceiling someone granted them, not a machine, and is told so.
const (
	approvalRefusal   = "through a connection this needs an approval of its person for exactly this change, which is used once"
	badgeRefusal      = "a badge session acts under a ceiling granted to it, so sign in as yourself"
	appSessionRefusal = "a program that runs for a person acts for them and does not decide who may do what"
	continuedRefusal  = "work continued on a person's behalf is not that person's session"
	patRefusal        = "a personal access token is not a session; sign in"
	machineRefusal    = "a machine credential is not a person"
)

func refusePersonSession(why string) error {
	return fmt.Errorf("%w: Only a person signed in as themselves, in their own session, may do this; %s.", errPersonSessionRequired, why)
}

// RequirePersonSession answers the user id of a person's own signed-in session
// and refuses everything else.
//
// WHY A SEPARATE GATE, BELOW THE CAPABILITY. A part (`execute app:<id>/<part>`)
// says which rank may act; it does not say who is at the keyboard. The acts this
// gates -- role testing, exporting an account, moving rows between accounts --
// are a person's decision, and every other credential that can hold an owner's
// parts is refused here: the operator credential and the local-dev shim (an owner
// nobody signed in as), borrowed authority and every synthetic or unranked actor
// (the cluster acting), a connector, a machine credential of any class (service
// account, app session, node, a role-test persona's own token), and a personal
// access token.
//
// THE CLAIMS MUST NAME THE ACTOR. Borrowed authority and the system helpers each
// stamp claims of their own, so a context whose claims' subject differs from its
// access context's user was rebuilt on somebody's behalf, not opened by them.
//
// The ids are compared exactly. A subject or user id with stray whitespace is
// not trimmed into a match: the identity service mints neither with any, so a
// padded one was written by something other than a sign-in.
//
// An empty class is a user's: the identity service issues a user token with no
// class claim, and the verifier reads that as ClassUser.
//
// A FORWARDED HOP IS READ OFF ITS ASSERTION. A mesh receiver rebuilds the
// claims from the forwarded authority (BindForwardedContext), and those carry no
// class and no pat_id; the credential class travels on the
// assertion alone. So when an assertion is on the context it must be a user
// principal of class `user`, and a present but zero assertion -- what a refused
// binding leaves behind so an older one cannot be used -- is refused. A
// person's own direct stream carries a `user` assertion too, so this refuses
// nothing a sign-in opened.
//
// RESTORED WORK IS REFUSED BY ITS MARK. ContextWithPersistedOwner rebuilds a
// context for work carried on later on a person's behalf, and its assertion of a
// recorded `user` grant is indistinguishable from the person's own forwarded
// session, so that function marks what it returns (restoredWork) and a marked
// context is refused whatever its grant.
//
// WHAT THE MARK DOES NOT COVER. It is local to the node that restored the work
// and is never sent, so a restored context forwarded to another node arrives as
// a plain `user` assertion, which this gate cannot tell from a person's own
// forwarded session. The acts this gates are answered on the node a person's
// stream reached, which is what keeps a forwarded restoration from reaching
// them.
//
// INTERNAL ORIGIN IS NOT CONSULTED. Server code stamps it beneath a person's own
// request to open one row-tier write; the person is still the one asking, so the
// stamp does not change the answer. A context that is internal origin and nothing
// else carries no person's access context and is refused by the first check.
//
// Callers that need more (roletest re-reads the user, its rank, revocation epoch
// and expiry) ask that after this, so the shared part is decided once.
//
// WHAT IT DOES NOT PROVE: that the actor on ctx is the one the sign-in
// resolved. Server code builds actors for the request's own caller over that
// caller's sign-in, so a writer for the same person passes here with its own
// role. RoleIsOwnSession asks that second question.
func RequirePersonSession(ctx context.Context) (string, error) {
	ac, why := personSession(ctx)
	if why != "" {
		return "", refusePersonSession(why)
	}
	return ac.UserId, nil
}

// MayChangeAuthority refuses a change of who may do what to a call that has
// somebody's authority in part or for a while: a badge at a shared terminal, which
// acts under the terminal's ceiling and ends within minutes, a program that runs
// for a person, which acts with their role until its token ends, and work carried on
// without a recorded grant (AccessContext.RoleStandIn). A role, a place in an
// account, a grant, an invitation or a credential lasts longer than each of them.
//
// NARROWER THAN RequirePersonSession, whose words and code it uses: a personal
// access token and an assistant's token pass, because the rules about people say
// what their owner may change. So do the cluster's own work and a call with no
// actor. The marks of a badge and of a program travel with a forwarded hop, and a
// badge's with work that is carried on under its grant. A program's token leaves
// no grant to carry work on under (CaptureExecutionAuthority).
func MayChangeAuthority(ctx context.Context) error {
	ac, _ := AccessFromContext(ctx)
	switch {
	case ac == nil:
		return nil
	case ac.badgeCredential:
		return refusePersonSession(badgeRefusal)
	case ac.appSession:
		return refusePersonSession(appSessionRefusal)
	case ac.RoleStandIn:
		return refusePersonSession(continuedRefusal)
	}
	return nil
}

// personSession is RequirePersonSession's checks: the one implementation that
// it and RoleIsOwnSession share, so that the two can never disagree about what
// a person's own session is. It answers the session's actor and "", or the
// reason the call is not one (the sentence a refusal ends with). A reason
// rather than an error, so that RoleIsOwnSession, which the client boundary's
// judged test asks of every person it judges, allocates nothing to say no.
func personSession(ctx context.Context) (*AccessContext, string) {
	ac, ok := AccessFromContext(ctx)
	if !ok || ac == nil {
		return nil, "this call carries no signed-in person"
	}
	id := ac.UserId
	claims, hasClaims := ClaimsFromContext(ctx)
	switch {
	case ac.IsAnonymousActor():
		return nil, "nobody is signed in"
	case ac.IsConnector():
		return nil, "a connector is not a person"
	case ac.Synthetic || ac.Unranked || ActsForNoPerson(ctx, id):
		return nil, "this call is the cluster acting, not a person"
	case isLocalDevShim(id, claims):
		return nil, "sign-in is turned off on this cluster"
	case !hasClaims:
		return nil, "this call carries no sign-in"
	case ac.RoleStandIn || restoredWork(ctx):
		return nil, continuedRefusal
	}
	if sub, _ := claims["sub"].(string); sub != id || id != strings.TrimSpace(id) {
		return nil, "this call acts on somebody's behalf"
	}
	if a, forwarded := ForwardedAuthorityFromContext(ctx); forwarded {
		switch {
		case a.Version == "" || a.Kind != ForwardedPrincipalUser || a.Subject != id:
			return nil, "this call carries no person's assertion"
		case a.CredentialClass == ForwardedClassBadge:
			return nil, badgeRefusal
		case a.CredentialClass == ForwardedClassPat:
			return nil, patRefusal
		case a.CredentialClass != ForwardedClassUser:
			return nil, machineRefusal
		}
	}
	if claims["pat_id"] != nil {
		return nil, patRefusal
	}
	// A class claim that is not a string is malformed, and refused as one.
	if raw, present := claims["class"]; present {
		class, isString := raw.(string)
		switch {
		case isString && class == ForwardedClassBadge:
			return nil, badgeRefusal
		case !isString || (class != "" && class != ForwardedClassUser):
			return nil, machineRefusal
		}
	}
	return ac, ""
}

// RoleIsOwnSession reports whether the Role on ctx's actor is the person's
// own. Two things must both hold. First, the call is that person's own
// signed-in session (RequirePersonSession's checks, shared through
// personSession). Second, the actor is the one IdentityResolver.LoadFromClaims
// built for that sign-in: its mark (AccessContext.signIn) still names the
// actor's UserId, compared bare, and still holds the actor's Role.
//
// WHY THE FIRST IS NOT ENOUGH. RequirePersonSession proves that the call
// carries a sign-in whose subject is the actor's id. Server code builds actors
// for the request's own caller over that sign-in, and each passes it with a
// role that is not theirs. A server-side write may put a writer on the
// caller's stream context, and a procedure replay replaces ContextWithUserActor's stand-in with an actor
// holding no role (app/procedure_dispatch.go). The sign-in's mark tells them
// apart. A literal cannot carry it, and a copy whose UserId or Role changed
// no longer matches it, so a constructor written the same way later is
// covered without a change.
//
// FALSE, so the asker reads the stored role, for an actor FallbackFromClaims
// built (its role is the token's claim: a stream had no user row to go by) and
// for an actor a mesh receiver bound from a forwarded assertion (built from the
// origin node's actor). Both still pass RequirePersonSession.
//
// The subscription fan-out (component/memql subscriptionReadContext) decides
// each live event on a context of its own, which carries the stream's actor
// and no sign-in. A stream that a person's own sign-in opened carries that
// session there (CarryOwnSession, component/grpc rankScopeContext), so its
// events are answered as the person's own requests on it are. On that path
// the claims-based checks were made on the stream's request context and are
// not made again (carriedOwnSession).
//
// For the client boundary's judged test (component/memql client_boundary.go):
// is this person primary staff? It reads only the context, so the common
// case, a person's own stream, costs no read. It grants nothing.
func RoleIsOwnSession(ctx context.Context) bool {
	ac, why := personSession(ctx)
	if why != "" {
		ac, why = carriedOwnSession(ctx)
	}
	return why == "" && ac.RoleIsFromSignIn()
}

// RoleIsFromSignIn reports whether the actor's Role is the one a sign-in read
// off the person's user row: the actor is the one IdentityResolver.
// LoadFromClaims built (or a copy of it), and its mark (AccessContext.signIn)
// still names its UserId, compared bare, and still holds its Role. A copy
// whose UserId or Role was changed, a badge's Role clamped below the person's
// own, and every actor built any other way answer false.
//
// It reads the actor alone and says nothing about the call the actor is on: a
// run, a delegation, a personal access token or a machine class are
// RoleIsOwnSession's to weigh. It exists for a caller that holds an actor and
// no context to ask (component/memql boundaryMayJudge, which decides from the
// actor alone whether the client boundary needs their stored role at all). It
// can make nothing true that the sign-in did not record, and grants nothing.
func (ac *AccessContext) RoleIsFromSignIn() bool {
	return ac != nil && ac.signIn.role != "" && ac.signIn.role == ac.Role && bareUserId(ac.signIn.subject) == bareUserId(ac.UserId)
}

// carriedSessionKey holds the actor whose own session CarryOwnSession carried.
type carriedSessionKey struct{}

// CarryOwnSession returns dst carrying the fact that src is the person's own
// signed-in session (RoleIsOwnSession), for a context the server builds later
// for the same actor and that has no sign-in of its own. The one caller is
// the subscription fan-out: a stream's live events are decided on a context
// built from scratch (component/memql subscriptionReadContext), and without
// this a person's own stream would be judged as a context that is not their
// session, by a stored role read again and again.
//
// IT NEVER MINTS A SESSION. When RoleIsOwnSession(src) is false, dst comes
// back unchanged, so a context becomes a person's own session only by copying
// one that already was. What it records is src's actor itself, the pointer,
// and the fact holds on a context built from dst only while that context's
// actor is that very AccessContext with its sign-in mark intact, the context
// carries no sign-in or assertion of its own, and nothing it gained since
// makes it something other than the person's session: a run, a delegation,
// restored work (carriedOwnSession). A rotation installs a new actor, and a
// borrow or a mesh hop puts another, so none of them inherits it.
//
// It answers RoleIsOwnSession only. RequirePersonSession never reads it: a
// context carried this way may have its role taken as the person's own, but
// nothing may act on it as the person deciding.
func CarryOwnSession(dst, src context.Context) context.Context {
	if dst == nil {
		dst = context.Background()
	}
	if !RoleIsOwnSession(src) {
		return dst
	}
	ac, _ := AccessFromContext(src)
	return context.WithValue(dst, carriedSessionKey{}, ac)
}

// carriedOwnSession is the other way a context is a person's own session:
// CarryOwnSession carried one to it. It answers the actor and "", or the
// reason it is not one. The claims-based checks (the subject, the class, a
// personal access token, the forwarded assertion) were made on the source,
// so a context with a sign-in or an assertion of its own is decided by
// personSession alone; everything a context can gain after the carry is asked
// again here.
func carriedOwnSession(ctx context.Context) (*AccessContext, string) {
	if ctx == nil {
		return nil, "this call carries no signed-in person"
	}
	carried, _ := ctx.Value(carriedSessionKey{}).(*AccessContext)
	ac, ok := AccessFromContext(ctx)
	if carried == nil || !ok || ac != carried {
		return nil, "this call carries no sign-in"
	}
	if _, hasClaims := ClaimsFromContext(ctx); hasClaims {
		return nil, "this call carries a sign-in of its own"
	}
	if _, forwarded := ForwardedAuthorityFromContext(ctx); forwarded {
		return nil, "this call carries an assertion of its own"
	}
	switch {
	case ac.Synthetic || ac.Unranked || ac.RoleStandIn || restoredWork(ctx):
		return nil, continuedRefusal
	}
	return ac, ""
}

// bareUserId is a user id with the canonical prefix stripped, so that the two
// spellings of one person compare equal, as bareActorId does for the
// unattended mark. An id of another kind stays whole, and is nobody's.
func bareUserId(id string) string {
	return strings.TrimPrefix(strings.TrimSpace(id), canonicalUserIdPrefix)
}

// BareUserId is bareUserId for the engine's own rules about a person.
func BareUserId(id string) string { return bareUserId(id) }
