package http

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// standing_read.go -- GET /auth/standing: whether one sign-in still stands,
// and, while it does, the revision of its person's access.
//
// # Who asks, and why
//
// A server that keeps work for a signed-in person -- a read in flight, a
// result it holds for later -- has to drop it when the sign-in ends or when
// what the person may do changes. Nothing is pushed to it. It asks, with the
// sign-in's own access token, whenever it needs to know: after a call was
// refused, after its own writes to grants, on a timer.
//
// # Why on this node
//
// The question is about the token's sign-in, and this node verifies its own
// tokens: requireBearer does not ask whether a token's session still stands,
// so a token whose session has been signed out is still recognised here and
// can be answered "signed out". Every other node refuses such a token before
// any handler runs, which is right for every other route and would leave this
// one unable to say what happened.
//
// # The answers
//
//	200 {"signedOut": false, "revision": "<64 hex digits>"}   it stands
//	200 {"signedOut": true}                                   it has ended
//	401 unauthenticated            no token, not a token, or an expired one
//	401 caller_class_rejected      an assistant's token
//	403 caller_class_rejected      not a person's own session
//	503 session_check_unavailable  the answer could not be read
//
// The sign-in has ended when its session was signed out or revoked, when no
// session has the token's id, and when its person is no longer active: the
// refusals every node makes of the same token (verifier.SessionStanding),
// which here are the answer. A token minted before its person's role last
// changed is refused everywhere else until it is refreshed, but its sign-in
// has not ended, so it is answered with the revision of the access the
// person has now.
//
// AN ERROR IS NEVER A SIGN-OUT. An expired token is a 401, which its holder
// answers by refreshing and asking again; a refresh of an ended sign-in fails
// on its own. A read that failed is a 503: the holder keeps what it had and
// asks again. Neither says anything about the sign-in.
//
// # The revision
//
// auth.AccessRevision over the person's role, their revocation counter and
// what they hold across the instance and in each organization they are in,
// resolved for them by the engine (memql.MemQLEngine.AccessRevision). The
// same access gives the same revision: a refresh, a second tab or a re-read
// moves nothing. A change of role, a grant, a group membership or an
// organization's apps moves it.
//
// The route answers JSON to a server; it sends no CORS headers, so a page on
// another origin cannot read it.

// StandingPath is the route that answers whether a sign-in stands.
const StandingPath = "/auth/standing"

// AccessResolver resolves the revision of a named person's access for the
// standing read. A node wires its engine (memql.MemQLEngine.AccessRevision).
type AccessResolver interface {
	AccessRevision(ctx context.Context, userId string, role auth.Role, revocationEpoch int64) (string, error)
}

// standingAnswer is the body of a 200.
type standingAnswer struct {
	SignedOut bool   `json:"signedOut"`
	Revision  string `json:"revision,omitempty"`
}

// errNoAccessResolver is the read failing on a node that wired nothing to
// resolve access with: an error to ask again about, never an answer.
var errNoAccessResolver = errors.New("no access resolver is wired on this node")

// handleStandingRead answers GET /auth/standing for the sign-in the bearer
// token names.
//
// It calls requireBearer and asks sessionStands itself, rather than going
// through requireStandingBearer, because a sign-in that no longer stands is an
// answer here and not a refusal.
func (s *Server) handleStandingRead(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	claims, ok := s.requireBearer(w, r)
	if !ok {
		return
	}
	err := s.sessionStands(r.Context(), claims)
	switch {
	case err == nil, errors.Is(err, verifier.ErrTokenSuperseded):
		// The sign-in stands; its token may be older than the person's role.
	case errors.Is(err, identity.ErrNotAPersonsSession):
		code, message := standingRefusal(err)
		s.writeBearerError(w, r, standingRefusalStatus(err), code, message, standingLine(claims, nil)...)
		return
	case verifier.StandingRefused(err):
		writeJSON(w, http.StatusOK, standingAnswer{SignedOut: true})
		return
	default:
		s.standingUnavailable(w, r, claims, err)
		return
	}

	revision, ended, err := s.personAccessRevision(r.Context(), claims.Subject)
	switch {
	case err != nil:
		s.standingUnavailable(w, r, claims, err)
	case ended:
		writeJSON(w, http.StatusOK, standingAnswer{SignedOut: true})
	default:
		writeJSON(w, http.StatusOK, standingAnswer{Revision: revision})
	}
}

// personAccessRevision reads the person afresh and resolves the revision of
// their access. ended is true when they are no longer active: they were
// deactivated after their session was read, and the sign-in ended with them.
func (s *Server) personAccessRevision(ctx context.Context, userId string) (revision string, ended bool, err error) {
	if s.Access == nil {
		return "", false, errNoAccessResolver
	}
	user, err := s.Store.LookupUserById(memqlengine.ContextWithFreshRead(ctx), userId)
	if err != nil {
		return "", false, err
	}
	if user == nil || !user.Active {
		return "", true, nil
	}
	// The role as a slug: a row may carry it in another case, and a role in
	// another case is the same role.
	role := auth.Role(strings.ToLower(strings.TrimSpace(user.Role)))
	revision, err = s.Access.AccessRevision(ctx, userId, role, user.RevocationEpoch)
	if err == nil && revision == "" {
		err = errors.New("the access resolver answered no revision")
	}
	return revision, false, err
}

// standingUnavailable answers a read that could not be made: try again.
func (s *Server) standingUnavailable(w http.ResponseWriter, r *http.Request, claims *identity.AccessTokenClaims, err error) {
	w.Header().Set("Retry-After", "1")
	s.writeBearerError(w, r, http.StatusServiceUnavailable, codeSessionCheckUnavailable, standingUnavailableMessage,
		standingLine(claims, err)...)
}
