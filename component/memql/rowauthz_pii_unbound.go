package memql

// Unbound-read PII admission.
//
// A concept that declares `@pii` fields and no `@rowAuthz` tier says what its
// rows hold and not who may read them. This file decides such a row on the one
// read path that has no filter and no shape of an author's either. A generic
// keyset browse, the kind any client may issue, sends a RAW query string
// (`sort(paginate(concept==<id>, N), "createdAt", "asc")`) and gets back the
// full nested wire row, payload and all.
//
// WHICH CONCEPTS THESE ARE. Every concept of the engine's own tree states who
// reads it, and TestPIIBearingConceptPopulation holds that for the ones with
// `@pii` fields. A bundle an operator mounts (MEMQL_DSL_PATH) is loaded with a
// warning where it says nothing, so that a node with an older bundle still
// starts. Its concepts are the ones decided here.
//
// The rule: on an UNBOUND read, a row whose concept declares `@pii`
// fields and declares NO `@rowAuthz` tier is admitted only to the row's
// own subject or to an owner/admin.
//
// Four properties, each load-bearing:
//
//  1. ENGINE-WIDE, not client-specific. It sits at row admission, which
//     every client and SDK caller reaches identically. A fix in one
//     client's view would close one window and leave the door open -- and
//     would break the deliberate property that a predefined view and a
//     generic browser read rows through ONE path. Nothing here touches
//     that path; both read through it and both are gated.
//
//  2. DECLARATION-DRIVEN, so it cannot rot. It reads `Concept.PIIFields()`
//     -- the same `x-pii` list the hard-delete PII scrub already consults --
//     so a concept that grows a `@pii` field tomorrow is covered tomorrow,
//     with no edit here, including concepts that do not exist yet.
//
//  3. SCOPED TO UNBOUND READS, deliberately and narrowly. A bound read
//     went through a named construct, which has a filter and a shape and
//     an author who chose them; re-deciding that here would be a second
//     authorization opinion competing with the first. The binding is
//     stamped onto the context at the one plan seam every read passes
//     through (engine.go), so "unbound" means what `enforceRowAuthzOnPlan`
//     means by it -- the two cannot disagree about which reads carry a
//     declared binding.
//
//  4. IT DEFERS TO A DECLARED TIER. When a concept DOES declare one, that
//     declaration is a deliberate authorization statement and wins
//     outright; this gate never fires.
//
// # WHAT THIS IS NOT
//
// Not a substitute for a tier. It bounds the generic browse of a concept
// nobody has classified, and leaves the rest of its reads as they are.
//
// Not a field-level redactor either. It DENIES the row rather than
// blanking fields, because a half-row on an inspector surface is a
// worse answer than no row: the caller cannot tell a redacted field from
// an empty one.

import (
	"context"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// rowAuthzBindingKey is the context key carrying the executing plan's
// declared concept binding.
//
// An unexported struct type, so no other package can set or read it: the
// value is an engine-internal statement about how THIS read was
// resolved, and a caller able to stamp it could turn the gate off by
// claiming a binding it does not have.
type rowAuthzBindingKey struct{}

// rowAuthzBinding is the stamped value. A struct rather than a bare
// string so "stamped, and the plan had no binding" is distinguishable
// from "never stamped" -- the empty string alone conflates them, and
// they must fail in opposite directions.
type rowAuthzBinding struct {
	// Concept is plan.BoundConcept: the concept the construct DECLARED a
	// binding to, empty for a raw client-supplied query string.
	Concept string
	// Gated is plan.RowAuthzGated: Concept leaves this read to the gate of
	// the query that makes it (rowauthz_gated_queries.go).
	Gated bool
}

// contextWithRowAuthzBinding records how the executing plan resolved its
// concept, for the row gate downstream.
//
// Called from the single plan seam in engine.go, next to
// refuseRowAuthzWithoutActor, so the stamp lands on every read the engine
// executes rather than on the subset some caller remembered to mark.
func contextWithRowAuthzBinding(ctx context.Context, boundConcept string) context.Context {
	return context.WithValue(ctx, rowAuthzBindingKey{}, rowAuthzBinding{
		Concept: strings.TrimSpace(boundConcept),
	})
}

// rowAuthzReadIsUnbound reports whether the executing read resolved no
// declared concept binding -- a raw client-supplied query string.
//
// UNSTAMPED READS ARE NOT UNBOUND. A context with no stamp never passed
// the engine's plan seam, which means it is not a client query at all:
// graph expansion re-enters the row gate through
// admitRowAuthzTraversal with the ambient context, and in-process callers
// that build a node set directly never reach a plan. Treating those as
// unbound would apply a rule about the CLIENT BROWSE to reads that are
// not it, on the strength of a missing value.
//
// That is fail-open for a read the seam does not cover, and it is the
// right direction here only because the seam demonstrably covers the
// surface this gate exists for: every client query string reaches Execute
// and the plan path, which stamps. The narrower risk -- a future read path
// that bypasses the seam AND accepts a client query string -- is asserted
// against directly by TestGenericBrowseIsStamped rather than left to
// this comment.
func rowAuthzReadIsUnbound(ctx context.Context) bool {
	binding, stamped := ctx.Value(rowAuthzBindingKey{}).(rowAuthzBinding)
	if !stamped {
		return false
	}
	return binding.Concept == ""
}

// rowAuthzIsOwnerOrAdmin reports whether the caller is the owner or an admin:
// whoever looks after the people of the node.
//
// Read through the actor envelope, the canonical resolver, so this cannot
// drift from the other surfaces that resolve `actor.role`. A missing
// AccessContext yields the empty role and therefore DENIES.
func rowAuthzIsOwnerOrAdmin(ctx context.Context) bool {
	if goesByPlace(ctx) {
		return isTheOwner(ctx)
	}
	ac, _ := auth.AccessFromContext(ctx)
	v, ok := auth.ActorEnvelopeValue(ac, "role")
	if !ok {
		return false
	}
	role, _ := v.(string)
	switch strings.TrimSpace(role) {
	case string(auth.RoleOwner), string(auth.RoleAdmin):
		return true
	default:
		return false
	}
}

// rowAuthzConceptCarriesPII reports whether a concept declares any `@pii`
// field.
//
// Resolved from the loaded concept registry via the same `memorynodes.Get`
// that rowAuthzDeclFor uses, and read off `PIIFields()` -- the accessor
// the hard-delete scrub already drives from the `x-pii` schema keyword.
// No second list, so a new `@pii` annotation reaches both at once.
func rowAuthzConceptCarriesPII(conceptName string) bool {
	name := strings.TrimSpace(conceptName)
	if name == "" {
		return false
	}
	c, err := memorynodes.Get(name)
	if err != nil || c == nil {
		return false
	}
	return len(c.PIIFields()) > 0
}

// rowAuthzPIIUnboundDenies decides whether to withhold one row from an
// unbound read because the row carries unmeasured PII.
//
// Every clause is a narrowing, and the order is the cheap tests first.
// Returning false means "this gate has no opinion", NOT "admit" -- the
// caller still applies the declared tier when there is one.
func rowAuthzPIIUnboundDenies(ctx context.Context, conceptName, id string) bool {
	// 1. Bound reads are the named surface's business. See property 3.
	if !rowAuthzReadIsUnbound(ctx) {
		return false
	}

	// 2. Trusted server-side Go, stamped for this call. Mirrors clause 1
	//    of rowAuthzWriteEscapeFor, for the same reason: auth.CallOrigin's
	//    zero value is OriginClient, so an unstamped context is untrusted,
	//    and the transport (component/grpc) never stamps it, so a client
	//    request cannot arrive carrying this.
	if auth.OriginFromContext(ctx).IsInternal() {
		return false
	}

	// 3. No PII declared, nothing to withhold.
	if !rowAuthzConceptCarriesPII(conceptName) {
		return false
	}

	// 4. Whoever looks after the people of the node.
	if rowAuthzIsOwnerOrAdmin(ctx) {
		return false
	}

	// 5. The subject themselves. Compared with sameRowAuthzOwner, the
	//    repo's single answer to "is this row this caller's", so the
	//    canonical-vs-bare id normalization cannot bite here differently
	//    than it does on the read and write gates.
	//
	//    `id` is the subject key: in a concept of people the row IS the
	//    subject. For one keyed some other way this clause simply
	//    does not match, and the row is withheld from the generic browse
	//    -- fail-CLOSED for a concept nobody has measured, which is the
	//    correct default and the one that makes declaring a tier the way
	//    to get finer access rather than an optional tidy-up.
	if caller := strings.TrimSpace(rowAuthzActorUserId(ctx)); caller != "" {
		if sameRowAuthzOwner(id, caller) {
			return false
		}
	}

	return true
}
