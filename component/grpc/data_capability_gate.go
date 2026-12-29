package memql

// data_capability_gate.go -- the request-path caller for the coarse
// data-resource capability check (memql#3179, carrying memql#2802).
//
// WHAT THIS IS. `data` is one of the resource types of the RBAC model. Without
// a caller nothing consulted the data-plane capability before executing a
// query or a mutation, and `reader` and `writer` were indistinguishable at the
// data plane: a reader could execute any mutation the DSL exposes. This file
// is the caller that stops that being true. The question is the ACTOR-SHAPED
// one, auth.CapableFor(ctx, subject, verb, auth.ResourceData): the subject is
// the verified caller plus their groups, so a grant naming them widens or
// narrows the answer exactly as it does at every other gate.
//
// WHAT THIS IS NOT. This is the COARSE half. CapableFor(ctx, subject,
// auth.VerbRead, auth.ResourceData) answers "may this actor read data at all"
// -- never "WHICH rows". Row visibility is the engine's row gate (@rowAuthz),
// a separate question. Nothing here narrows a result set by row.
//
// WHERE IT SITS, AND WHY. The handler layer, not the executor (memql#3179).
// Handlers see only client requests, so this needs NO system bypass list at
// all: whatever calls the engine in-process never sends an ExecuteQueryMsg.
// The executor placement would have needed each such caller enumerated on a
// bypass list; this placement sidesteps them entirely.
//
// The accepted cost, stated plainly: PARTIAL BY CONSTRUCTION. A DSL-callable
// surface not reached through this handler is not covered. The complete
// residual-bypass set is dataPlaneGateExemptions below -- enumerated, each
// with its reason, asserted by TestDataPlaneGateExemptions_AreEnumerated so it
// cannot grow silently. It is two calls: whoever is signed in as themselves and
// may read the cluster's data may ask for their own account to be deleted, and
// call that off. And two reads: whoever is signed in as themselves and has no
// place in the organization makes these and the two, and nothing else.
//
// SINGLE BUCKET. `data` is one resource, not one per concept.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// dataPlaneGateExemption names one principal, surface or call deliberately NOT
// covered by the coarse data-plane capability gate, and why.
type dataPlaneGateExemption struct {
	// Name identifies the exempt principal or wire surface. A call is named by
	// its mutation, with the domain that declares it.
	Name string
	// Enforced reports whether this file enforces the exemption (an explicit
	// skip in allowDataPlaneAccess) or whether it is simply a surface the gate
	// was never wired into.
	Enforced bool
	// Reason is why it is out. Not decoration: an exemption without a stated
	// reason is an exemption nobody can review.
	Reason string
}

// dataPlaneGateExemptions is THE list -- the complete residual-bypass set for
// the coarse data-plane capability gate, in one place. Anything a `reader` can
// still write through is here or it is a bug.
//
// TestDataPlaneGateExemptions_AreEnumerated pins it exactly, so a future
// exemption has to be added here (with a reason) and to that test, rather than
// appearing as an untracked `if` somewhere in a handler.
var dataPlaneGateExemptions = []dataPlaneGateExemption{
	{
		Name:     memqlengine.MutationScheduleMyAccountDeletion,
		Enforced: true,
		Reason: "a person asks for their own account to be deleted. It acts on nobody but whoever calls it, " +
			"and it only asks: until the cooldown has passed it can be called off",
	},
	{
		Name:     memqlengine.MutationCancelMyScheduledDeletion,
		Enforced: true,
		Reason: "a person calls off the deletion that they asked for. It acts on nobody but whoever calls it, " +
			"and takes back what they only asked, so whoever may ask may also do this",
	},
	{
		Name:     "identity.currentUser",
		Enforced: true,
		Reason:   "a person without a place in the organization reads their own row",
	},
	{
		Name:     "accounts.myAccounts",
		Enforced: true,
		Reason:   "a person without a place in the organization is told which accounts they are in, so that a client can say that there is none",
	},
}

// dataPlaneRole resolves the role the gate decides on. An absent or
// unrecognised role resolves to the least-privileged VALID role (reader), NOT
// to "holds no capability at all".
//
// Both halves of that matter. Coercing DOWN is fail-closed for writes: an
// unknown actor gets a reader's grants, which do not include create-on-data.
// Coercing to a valid role rather than to nothing keeps reads working, which
// is not hypothetical -- v1:identity:user.role carries a concept-level
// @default that is never applied on insert (memql#2960), so an empty role on a
// real user row is reachable, and auth.FallbackFromClaims already resolves an
// unusable role claim the same way. It also matches the model's own doctrine
// that an unknown slug ranks least-privileged (component/auth/rbac_model.go,
// roleRank).
func dataPlaneRole(access *auth.AccessContext) auth.Role {
	if access == nil {
		return auth.RoleReader
	}
	role := auth.Role(strings.ToLower(strings.TrimSpace(string(access.Role))))
	if !auth.IsValidRole(role) {
		return auth.RoleReader
	}
	return role
}

// allowDataPlaneAccess reports whether the actor on `ctx` may run `query`
// against the data plane, and the refusal message when it may not. `ctx` must
// be the context the query would execute under -- the classification re-parses
// the query exactly as the executor will, and reads the call origin and the
// ambient actor envelope off this context to do it.
//
// The check is the global one, excluding grants attached to organizations so
// a grant in one organization cannot authorize data outside it.
//
// A right that could not be read is not held. The refusal is then answered with a request to
// try again (refusedOrUnread).
func (s *streamSession) allowDataPlaneAccess(ctx context.Context, query string) (bool, string) {
	access, _ := auth.AccessFromContext(ctx)
	role := dataPlaneRole(access)

	// The subject is built FROM THE VERIFIED CALLER: role and id off the
	// AccessContext the interceptor resolved, groups from the installed
	// membership source. The role is the coerced one above -- an absent or
	// unrecognised role reads as reader here, and the subject must ask about
	// the role this gate decides on.
	subject, _ := auth.SubjectFromContext(ctx)
	subject.Role = role
	capable := func(verb string) bool {
		if s.service != nil && s.service.engine != nil {
			return s.service.engine.GlobalDataCapable(ctx, verb)
		}
		return auth.CapableFor(ctx, subject, verb, auth.ResourceData)
	}

	// The read half. Every role in the shipped model holds read-on-data, so
	// this refuses nobody today; it is here because "may this actor read at
	// all" is a real question the model answers, and a role authored without
	// the grant (custom roles, v1:rbac:role) must be refused here rather than
	// read silently.
	//
	// Somebody who is signed in and has no place in the organization keeps their own things.
	if !capable(auth.VerbRead) {
		if withoutAPlace(ctx) && s.service != nil && s.service.engine != nil && s.isAPersonsOwnSession(ctx) &&
			s.service.engine.AboutOwnThings(ctx, query) {
			return true, ""
		}
		return false, fmt.Sprintf("permission denied: role %q holds no read capability on the data plane", role)
	}

	// The write half -- the reason this file exists.
	// Where places decide, a text is let in as well that asks its own question of whoever
	// calls (WriteAdmitted).
	if s.service == nil || s.service.engine == nil {
		// No engine to classify against; the execute path reports the real
		// unavailability. Refusing here would report the wrong cause.
		return true, ""
	}
	if s.service.engine.WriteAdmitted(ctx, query) {
		return true, ""
	}
	if verb := s.service.engine.DataVerbFor(ctx, query); verb != auth.VerbRead && !s.isExemptCall(ctx, query) {
		return false, fmt.Sprintf(
			"permission denied: role %q holds no %s capability on the data plane; this request writes",
			role, verb)
	}
	return true, ""
}

// withoutAPlace reports whether whoever calls is signed in and stands, and has no place in the
// organization. It is false where their place could not be read.
func withoutAPlace(ctx context.Context) bool {
	return errors.Is(whoIsOut(ctx), memqlengine.ErrNoPlace)
}

// whoIsOut is why somebody without a place holds nothing where places decide: they are
// suspended, or their session has ended, or they are not on the team, and are told that instead
// of what they do not hold. Nil says that it is about a right, or that their place could not be
// read. It is asked only of whoever is refused, so it costs nobody else a read.
func whoIsOut(ctx context.Context) error {
	if who, known := auth.SubjectFromContext(ctx); !known || !who.GoesByPlace() || auth.HasAPlace(ctx, who) {
		return nil
	}
	if err := auth.CredentialStands(ctx); err != nil {
		return err
	}
	if _, err := auth.PlaceOnCall(ctx); err != nil {
		return nil
	}
	return memqlengine.ErrNoPlace
}

// isAPersonsOwnSession reports whether a person calls here signed in as themselves. The
// assertion is made anew because the one on ctx is empty for a person whose role nobody knows
// (bindQueryAuthority). They read here like a reader, and they ask like one.
func (s *streamSession) isAPersonsOwnSession(ctx context.Context) bool {
	principal, err := s.forwardedPrincipal()
	if err != nil {
		return false
	}
	_, err = auth.RequirePersonSession(auth.ContextWithForwardedAuthority(ctx, principal.Authority))
	return err == nil
}

// isExemptCall reports whether query is one of the calls in dataPlaneGateExemptions, with
// nothing beside it, made by a person in their own session. It is asked about whoever may
// read here and may not write: what either call gives back is a row.
//
// It goes by what the engine reads out of the query on this ctx, which is what it then runs
// (LoneMutation). A badge at a shared terminal, a program that runs for a person, a personal
// access token and a machine go the ordinary way: whether to leave is for the person to say
// (auth.RequirePersonSession). Neither question goes by a row, so no read that fails
// refuses anybody here. Whether they may read is asked before it.
//
// Nothing that comes beside the query is stored with the row. Its origin is taken from a
// node's message alone, and here the engine stores its own (contextWithEnvelopeProvenance).
func (s *streamSession) isExemptCall(ctx context.Context, query string) bool {
	if !s.isAPersonsOwnSession(ctx) {
		return false
	}
	call := s.service.engine.LoneMutation(ctx, query)
	return slices.ContainsFunc(dataPlaneGateExemptions, func(exempt dataPlaneGateExemption) bool {
		return exempt.Enforced && exempt.Name == call
	})
}
