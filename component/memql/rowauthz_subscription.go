package memql

// Row authorization on GRAPH SUBSCRIPTIONS (memql#4309).
//
// THE FINDING. Subscriptions were the one egress of rows that never asked.
// A signed-in stream could subscribe to any concept's change feed and
// receive every user's rows: `handleBusEvent` matched the event topic
// against each subscription's patterns and sent the whole flattened
// payload, `handleSubscribe` had no gate, and the events bus has "no
// AccessContext and no authorization hook of any kind"
// (executor_mutation.go). For the concepts that declare a tier that is a
// real leak -- the read denies the row and the subscription delivers it.
// Nothing listed subscriptions as an egress at all, so the gap was
// UNRECORDED rather than accepted.
//
// THE SEAM IS THE EXISTING FUNCTION, NOT A NEW ONE. This file
// adapts rowAuthzAdmits to the fan-out's shape and does not decide
// anything itself. A subscription that is stricter or looser than a read is
// a second authorization implementation, and a second implementation drifts
// from the first -- which is the failure this whole area keeps being filed
// for. So: undeclared admits, declared enforces, exactly as on a read.
// The hole closes concept by concept as tiers are declared, and what a
// subscription can see is never a separate question from what a read can.
//
// A CONCEPT THE NODE DOES NOT KNOW IS NOT AN UNDECLARED ONE. An undeclared
// concept is a mounted bundle's, registered, and its reads answer. Of one that is
// not registered no statement reads a row, the owner's neither, so its events are
// told to nobody. They arrive from another node of the instance: the mesh carries
// the changes of the cluster's concepts to every node by one rule for all of them,
// and those an app names (app.WatchChanges) also to a node built without the app.
//
// WHY IT LIVES IN component/memql RATHER THAN BESIDE THE FAN-OUT.
// rowAuthzAdmits and the tier registry are unexported here, and the
// decision belongs next to the rule it defers to: a gate that can be moved
// away from its rule is one that will be. component/grpc holds the wiring
// and its own test that the wiring is live.

import (
	"context"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// SubscriptionAdmission is what the row gate concluded about one graph
// event on its way to one subscribed stream.
type SubscriptionAdmission int

const (
	// SubscriptionAdmit -- send the event as it stands.
	SubscriptionAdmit SubscriptionAdmission = iota
	// SubscriptionDeny -- drop it. The stream is not told, because being
	// told a row exists that you may not read is itself a disclosure.
	SubscriptionDeny
	// SubscriptionIdOnly -- send which row it is and what happened to it, with
	// payload_omitted set, and let the client re-read through the
	// authorized read path.
	//
	// This is the `granted` tier, whose predicate is a relationship spec:
	// deciding it needs the join a FILTER performs, and a row on its own
	// does not carry the answer. Silently dropping such an event instead
	// would make a future granted concept's live feed die without a trace
	// -- the failure mode where a feature stops working and nothing
	// anywhere says so.
	SubscriptionIdOnly
)

// String renders an admission for a log line or a test failure.
func (a SubscriptionAdmission) String() string {
	switch a {
	case SubscriptionAdmit:
		return "admit"
	case SubscriptionDeny:
		return "deny"
	case SubscriptionIdOnly:
		return "id-only"
	default:
		return "unknown"
	}
}

// subscriptionReadContext builds the context the row gate reads a
// subscription's admission from.
//
// TWO STAMPS, and both are load-bearing.
//
//  1. The stream's AccessContext, which is where rowAuthzActorUserId and
//     rowAuthzIsClusterOwner read the caller from. A nil access is passed
//     through as an EMPTY ACTOR rather than refused here: the owned tier
//     already answers "no identity, no rows" (memql#3172), and
//     letting one rule answer it keeps the fan-out from growing a second
//     opinion about anonymous callers.
//
//  2. An UNBOUND row-authz binding. A subscription is the generic-browse
//     shape -- a client reading a concept's rows with no named construct
//     behind it -- which is exactly what rowAuthzPIIUnboundDenies exists
//     for. Its first clause returns false for a read that is not unbound,
//     so WITHOUT this stamp a subscription to a bundle's concept that holds
//     @pii fields and declares no tier would hand them to any signed-in
//     stream, while a generic browse of the same rows is refused.
//
// The base context is deliberately the caller's own (Background at the
// fan-out) rather than the gRPC stream's: the only identity that may
// decide this is the one the stream RESOLVED, and inheriting an ambient
// actor or an internal-origin stamp from the transport context would let
// something other than the subscriber's identity answer the question. In
// particular a client egress must never read as OriginClient's opposite --
// internal origin skips the PII narrowing entirely.
func subscriptionReadContext(ctx context.Context, access *auth.AccessContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	// As given, for the reason above: the stream's resolved actor decides.
	ctx = auth.ContextWithAccess(ctx, access)
	return contextWithRowAuthzBinding(ctx, "")
}

// SubscriptionRankContext returns the context of one open stream, for a fan-out
// to reuse for every event on it: ctx with the memo that the events answer from
// (epic memql#4832).
//
// THE MEMO ITSELF HOLDS NO ANSWER. A stream lives for minutes or hours, and what
// is kept for that long says where its reader was and whom they outranked then.
// The memo has the receiving engine and a child, at most two seconds old
// (recentAccountScopeMemo), and AdmitSubscriptionRow says how each event uses
// it. So a place given or taken on another replica, and a role that somebody else
// is given, take effect without reconnecting the stream, whoever its reader is.
//
// WITHOUT IT AN EVENT SHOWS NO ROW BY RANK AND NONE BY ACCOUNT. Each of the two
// branches is a disjunct that declines to widen when no memo is installed -- the
// safe direction, and here the WRONG answer: a concept declaring `rankVisible`
// would serve a peer's row on a read and drop the live event for the same
// row: the "correct on load, frozen after" shape, where a list is right when
// the page opens and silently stale afterwards.
//
// ctx is the stream's base context. component/grpc puts the stream's own
// session on it when a person's own sign-in opened the stream
// (auth.CarryOwnSession), and every event's admission inherits it.
//
// The name says Rank because it is the CALLER's cached per-stream context and
// renaming it would touch every call site for no behaviour; what it carries is
// "everything this stream's events share about what its caller may see".
func (e *MemQLEngine) SubscriptionRankContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return contextWithAccountScopeMemo(ctx, e)
}

// standingMemoKey is where the memo of one window keeps what was read of the reader's
// standing.
type standingMemoKey struct{}

// AdmitSubscriptionRow decides whether one `graph.node.*` event may reach a
// stream whose resolved access context is access.
//
// It is called once per event per stream at fan-out, with the row's own
// concept, id and stored payload. `access` may be nil -- a stream that has
// not resolved an identity yet -- and is then treated as an empty actor.
//
// Non-graph topics do not come here: they carry no row to decide about, and go
// by the role of whoever listens instead (component/grpc, handleSubscribe and
// handleBusEvent; memql#4311).
func AdmitSubscriptionRow(ctx context.Context, access *auth.AccessContext, conceptName, id string, payload []byte) SubscriptionAdmission {
	if _, err := memorynodes.Get(strings.TrimSpace(conceptName)); err != nil {
		return SubscriptionDeny
	}
	ctx = subscriptionReadContext(eventContext(ctx, conceptName), access)
	if withoutAPlace(ctx) && !isTheReadersOwn(ctx, conceptName, id, payload) {
		return SubscriptionDeny
	}
	switch rowAuthzAdmits(ctx, conceptName, id, payload) {
	case rowAuthzAdmit:
		return SubscriptionAdmit
	case rowAuthzUndecided:
		return SubscriptionIdOnly
	default:
		// rowAuthzDeny, and anything a future admission value could add.
		// Defaulting to deny is the direction an authorization switch has
		// to fail in: a new outcome nobody taught this function about must
		// not become "send the row".
		return SubscriptionDeny
	}
}

// SubscriberHasNoPlace reports whether the reader of a stream is somebody whom a place decides
// about and who has none. It answers from the window of the stream, as the events do. An event
// that is no row goes to nobody like that.
func SubscriberHasNoPlace(ctx context.Context, access *auth.AccessContext) bool {
	return auth.PlacesDecide() && withoutAPlace(subscriptionReadContext(eventContext(ctx, ""), access))
}

// withoutAPlace is the same of whoever ctx acts for. Whoever comes without an id is no such
// person: what they are shown the rules of each kind say.
func withoutAPlace(ctx context.Context) bool {
	if !goesByPlace(ctx) {
		return false
	}
	subject, _ := auth.SubjectFromContext(ctx)
	return subject.UserId != "" && !auth.HasAPlace(ctx, subject)
}

// isTheReadersOwn reports whether the row rule of a kind names whoever ctx acts for as the one
// whose row this is.
func isTheReadersOwn(ctx context.Context, conceptName, id string, payload []byte) bool {
	decl := rowAuthzDeclFor(conceptName)
	if decl == nil || decl.Tier != langparser.RowAuthzOwned {
		return false
	}
	owner := id
	if field := strings.TrimSpace(decl.Owner); field != langparser.RowAuthzSelfOwnedField {
		owner, _ = rowAuthzOwnerValue(payload, field)
	}
	return sameRowAuthzOwner(owner, rowAuthzActorUserId(ctx))
}

// eventContext is the context of a stream for one event about this kind, with what the events of
// its window share.
func eventContext(ctx context.Context, conceptName string) context.Context {
	if ctx != nil {
		if memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo); memo != nil && memo.engine != nil {
			// AN EVENT ANSWERS FROM THE STREAM MEMO'S CHILD, at most two
			// seconds old, whoever the stream's reader is. Every memoised answer
			// about a person lives there: whom they outrank, where they are placed
			// (clientAccountRoles), the account scope, the lowered predicate and
			// the directory, and, for the client boundary, whether they are judged,
			// their stored role and a read of it that failed. So a place given or
			// taken on any replica reaches the stream within a window, and so does a
			// role that somebody else is given. A failed read binds one window,
			// never the stream's life. Per event instead would read all of it on
			// every graph event; subscriptionBoundaryMaxAge says why two seconds.
			//
			// Asked for every kind, not for the boundary kinds alone: a kind
			// outside the boundary that declares an account grant resolves the same
			// account scope. None ships today; a bundle may declare one. A kind that
			// asks the memo nothing costs a few small allocations and reads nothing.
			recent := recentAccountScopeMemo(memo, time.Now())
			ranks, _ := recent.access.LoadOrStore(rankScopeMemoKey{}, &rankScopeMemo{engine: memo.engine})
			ctx = context.WithValue(ctx, rankScopeMemoKey{}, ranks)
			if _, said := readersSaid(conceptName); HasOrganizationBoundary(conceptName) || said && auth.PlacesDecide() {
				// A tick can be taken, and organization membership can be revoked on a different replica
				// while this stream remains open. Resolve it for this event, on a
				// memo that all checks of this admission share, and not from what
				// the stream's other events share. Whom the reader outranks is no
				// part of it and stays the child's.
				recent = &accountScopeMemo{engine: memo.engine}
				ctx = auth.ContextWithGrantMemo(ctx)
			} else if auth.PlacesDecide() {
				// Who the reader is, their place and ticks, is one read for the window.
				kept, _ := recent.access.LoadOrStore(standingMemoKey{}, auth.ContextWithGrantMemo(context.Background()))
				ctx = auth.ContextSharingGrantMemo(ctx, kept.(context.Context))
			}
			ctx = context.WithValue(ctx, accountScopeMemoKey{}, recent)
		}
	}
	return ctx
}
