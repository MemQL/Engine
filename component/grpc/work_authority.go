package memql

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
)

// bindQueryAuthority gives a query the stream's post-RotateAuth credential
// ceiling. A resolved AccessContext alone cannot carry a badge's class,
// ceiling or expiry to the checks that read them (auth.RequirePersonSession,
// and any hop to another node).
func (s *streamSession) bindQueryAuthority(ctx context.Context) context.Context {
	principal, err := s.forwardedPrincipal()
	access, ok := auth.AccessFromContext(ctx)
	if err == nil && (!ok || access == nil || access.UserId != principal.Authority.Subject || access.Role != principal.Authority.Role) {
		// A concurrent rotation may have changed the session since the query
		// resolved its actor. Refuse forwarding instead of combining grants.
		err = fmt.Errorf("query actor changed while binding execution authority")
	}
	if err == nil {
		ctx = auth.ContextWithForwardedAuthority(ctx, principal.Authority)
	} else {
		// Do not leave an older assertion inherited from the stream usable.
		ctx = auth.ContextWithForwardedAuthority(ctx, auth.ForwardedAuthority{})
	}
	return auth.ContextWithExecutionAuthority(ctx, principal.Authority, err)
}

// forwardedPrincipal builds the mesh authority assertion from the session's
// POST-ROTATE state (memql#3205).
//
// The stream context is deliberately NOT consulted for class / ceiling /
// expiry. A gRPC stream context is fixed at stream-open while badge grants
// arrive MID-STREAM via RotateAuth, which swaps s.access, s.identity and the
// credential stamp without touching the context because it cannot. Sourced from
// the context, a mid-stream badge session forwards no class and no ceiling, the
// receiver cannot distinguish that from "not a badge session", and it resolves
// the operator's UNCLAMPED stored role -- memql#2876's measured escalation.
//
// LOCK DISCIPLINE, load-bearing: ensureAccess acquires accessMu itself, so it
// MUST be called before we take the lock (sync.Mutex is not reentrant). The
// credential stamp is then read in ONE critical section together with
// s.access, so a concurrent handleRotateAuth -- which swaps all of them inside
// a single accessMu section -- can never be observed half-applied. Reading them
// separately could pair a pre-rotate role with a post-rotate ceiling, which the
// receiver's proof-of-clamp would then refuse: a self-inflicted outage.
func (s *streamSession) forwardedPrincipal() (auth.ForwardedPrincipal, error) {
	s.ensureAccess(s.stream.Context()) // acquires accessMu; never call it holding the lock

	s.accessMu.Lock()
	s.ensureAuthorityStampedLocked()
	access := s.access
	class := s.credentialClass
	ceiling := s.credentialCeiling
	expiresAt := s.badgeExpiresAt
	if end, ends := endsWithItsToken(s.currentCredentialLocked()); ends {
		// A program acts for a while as a badge does, and says until when: as
		// long as its stream lasts.
		expiresAt = end
	}
	// The names come from the session IDENTITY, not from the AccessContext --
	// an AccessContext carries none. Read inside the same critical section as
	// the rest for the reason stated above: handleRotateAuth swaps s.identity
	// together with s.access, and a name paired with a different rotation's
	// subject would be a wrong attribution rather than a missing one.
	// Provenance only; nothing below turns them into a decision (memql#3221).
	firstName := s.identity.FirstName
	lastName := s.identity.LastName
	s.accessMu.Unlock()

	// The synthetic principals get NAMED classes rather than arriving
	// indistinguishable from an ordinary user session. local-dev and operator
	// both legitimately resolve to owner, so naming them is what keeps that
	// greppable and auditable on the receiving node; guest carries no `class`
	// claim at all, so without this it would be asserted as "user" -- an
	// actively wrong value in a field the contract declares is never empty.
	switch {
	case strings.EqualFold(s.identity.Subject, LocalDevSubject):
		class, ceiling, expiresAt = auth.ForwardedClassLocalDev, "", time.Time{}
	case strings.EqualFold(s.identity.Subject, OperatorSubject):
		class, ceiling, expiresAt = auth.ForwardedClassOperator, "", time.Time{}
	}

	authority, err := auth.ForwardedAuthorityForUser(access, class, auth.Role(ceiling), expiresAt, time.Now())
	if err != nil {
		return auth.ForwardedPrincipal{}, err
	}
	// THE ACCOUNT IS THE ONE THING HERE THAT DOES COME OFF THE STREAM CONTEXT,
	// and the rule above does not reach it. That rule is about what a rotation
	// swaps: class, ceiling, expiry and the actor all change mid-stream, and the
	// context cannot follow. The account the call acts in is not a property of
	// the credential and no rotation touches it. It is stated on the context by
	// whoever opened this stream's work (auth.ContextWithCallAccount).
	//
	// A person's own session states none today, so this sends none and the
	// receiver resolves it from the actor.
	authority = authority.WithCallAccount(s.stream.Context())
	return authority.WithDisplayName(firstName, lastName).Principal(), nil
}
