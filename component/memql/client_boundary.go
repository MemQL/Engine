package memql

// THE CLIENT BOUNDARY.
//
// A client's data belongs to the client. Without the boundary a person on the
// primary side (an unscoped role at admin rank or above) would reach every
// client account's rows by rule: the account scope answers "every account",
// the cluster-owner tier and the rank terms name no account at all. The
// boundary is the one rule that stops that: such a person reaches a row
// recorded under a client account only when that account admitted them.
//
// This file is what the boundary is made of. Three questions, each with one
// answer that every caller shares:
//
//   - WHO IS JUDGED (humanContentOperator). A person who is primary staff by
//     their stored role, or by the role on the context when that role is
//     their own session's or is no stand-in. Never the cluster acting for
//     itself and never the operator credential: for those every function here
//     answers exactly what the engine would answer without the boundary. A
//     client's own people are judged in two cases. One is when their context
//     carries an operator's role that is no stand-in (a token minted before a
//     demotion, a pinned session's role). The other is when their stored role
//     could not be read in a context whose role is not provably theirs (a
//     borrow, an actor the server built, a token's claims). Both fail closed.
//     One who carries the non-operator role their own sign-in resolved is
//     never judged and costs no read, in any context (boundaryMayJudge).
//     Otherwise the boundary changes nothing for them.
//   - WHAT THEY MAY REACH (approvedOperatorAccounts). The primary account, the
//     client accounts they are in (callerAccountRoles, read from rows on every
//     request), and the account the server's own work is marked for.
//   - WHICH ROWS THAT IS (contentPredicate). One expression per kind, compiled
//     to SQL for the scan and evaluated in Go by the row gate, so a page is
//     never cut after it was fetched and the two halves cannot disagree.
//
// It only ever takes away, and only from a judged person, and only rows that
// record an account. A row with no recorded account is untouched. So are the
// primary account's rows, for everybody but a person nobody could identify:
// when the read of a judged person's stored role failed, the allowed set is
// the account their work is marked for and nothing else, the primary account
// included (approvedOperatorAccounts).
//
// WHERE IT IS ENFORCED. A read is cut where it carries the boundary node
// (AccountScopeExpression.ContentConcept), which enforceRowAuthzOnPlan ANDs
// onto every bound read of a boundary kind, readableCondition puts into every
// other read that can reach one, and accountScopeComparison in
// rowauthz_account.go lowers to contentPredicate. A row is refused where a gate
// asks contentRowAllowed, which rowAuthzAdmitsMode does first for every row on
// its way out, graph expansion and the subscription gate
// included. A judged person's account scope is their allowed set
// (resolveAccountScope), and the result cache keys their reads by
// clientBoundaryFingerprint (planCacheSignature). An event hands an authored
// automation a row's fields only when the trigger gate admits the row for the
// automation's owner, because the fields reach it before anything runs under
// that owner.
//
// A write is judged twice (the write half, below). The stored row is asked the
// read's question first in the write guard, ahead of its escapes, and a Viewer
// changes nothing in the account that made them one (contentWriteAllowed). The
// row about to be stored is held, after the account stamp, to accounts the
// caller is in at Member or above (validateContentPlacement), and an account a
// write names is held to the same set (callerMayWriteAccount, and
// validateOrganizationOwnership and organizationDecision for the
// organization-owned kinds). Internal origin lifts none of it: it says trusted
// Go is writing, and the actor is still the person.
//
// INSIDE A CLIENT ACCOUNT the role it gave is all a judged person holds: on a
// row recorded under a client account the tier's cluster-owner read arm and
// the write guard's cluster-owner escape do not apply to them, so a primary
// owner a client placed reads and changes what its own member at that role
// does (client_boundary_cluster_owner.go). The boundary admits the row; that
// rule decides what the tier then gives.
//
// THE OWNER ROLE'S OPERATOR RECORDS are the one exception to both
// (ownerKeepsOperatorRecord). A kind of the pure cluster-owner tier (rows
// mirrored from a connector, the outbox) is not cut, held or placed for a
// person who acts in the owner role by their STORED role, in any account, with
// a place or without one, at any role: the read half, the write half, the
// Viewer's rule, placement, the stamp's own check and the cluster-owner rule
// all answer for it as for a row of the primary account, and the tier decides.
// Read as the boundary reads a stored role, once per request
// (primaryOwnerActs), so a demoted owner whose session still says owner gets
// nothing, and named in the cache key (clientBoundaryFingerprint).
//
// A row handed by the server from one person to another is asked about its
// recipient (PersonMayReadRow): the read's question for that person, on a memo
// of its own.
//
// EVERY ANSWER IS READ FROM ROWS, per request, and memoised only on the
// request's own memo (accountScopeMemo). A place given or taken on one
// replica is the answer on every other at its next request, with nothing to
// invalidate, because no node keeps an answer beyond the request it was read
// for. Two memos outlive a request, and each is only ever read through its
// child, at most two seconds old (recentAccountScopeMemo), so a place given or
// taken reaches them on every replica within seconds and a read that failed
// binds one window only. One is the subscription gate's:
// SubscriptionRankContext installs one per stream. Every event, other than an
// organization boundary kind's, is answered from that memo's child, whoever
// the stream's reader is; an organization boundary kind gets a fresh memo per
// event, and asks the child for one thing only, whom the reader outranks
// (AdmitSubscriptionRow). The other is the trigger gate's, one per owner of an
// authored automation, forgotten once its window has passed.
//
// Tests: client_boundary_test.go (no database) and
// client_boundary_stream_db_test.go (what an open stream receives).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// accountContentConcept reports whether concept is a BOUNDARY KIND: its rows
// record an account, and the boundary decides them for a judged person.
//
// Three kinds of concept are not:
//
//   - the account row itself. It is administration, not the account's data:
//     staff outside a client account still create it, rename it, archive it
//     and set its apps, and its own tier and the InAccount arm decide who
//     reads it;
//   - v1:rbac:role, whose absent account means a cluster-wide role and whose
//     rows the role catalog reads for everybody;
//   - a kind that declares the public tier, whose rows are everybody's by
//     declaration.
//
// A kind with no @rowAuthz at all IS one when it records an account. The
// boundary therefore cannot ride on a tier's own early returns: a caller has
// to ask this function before it asks for a declaration, or the kinds that
// declare nothing are never cut.
func accountContentConcept(concept string) bool {
	concept = strings.TrimSpace(concept)
	if concept == conceptAccountsAccount || concept == "v1:rbac:role" {
		return false
	}
	if !belongsToDeclFor(concept).AccountScoped() {
		return false
	}
	decl := rowAuthzDeclFor(concept)
	return decl == nil || decl.Tier != langparser.RowAuthzPublic
}

// subscriptionBoundaryMaxAge is how old the answers a stream's live events are
// judged by may be: who the stream's person is, whom they outrank, where they
// are placed, their account scope and the predicate lowered from it
// (recentAccountScopeMemo).
//
// WHY A WINDOW, AND WHY THIS ONE. A stream lives for minutes or hours, and an
// answer kept for that long says where its person was, not where they are.
// Reading them for every event instead costs a few small reads on every graph
// event of every kind that asks for them. An epoch bumped from events would not
// do either: it is memory one node holds, and a removal made on another replica
// would not reach it. So the answers are read from rows, as every request
// reads them, and kept for two seconds while events arrive: a removal reaches
// every open stream on every replica within that, and a busy stream pays one
// read of each per window. The trigger gate of authored automations keeps its
// answers per owner for the same window, for the same reasons.
const subscriptionBoundaryMaxAge = 2 * time.Second

// boundaryMayJudge answers, from the access context alone and with no read,
// whether the client boundary could judge this actor (humanContentOperator).
// False is exact: humanContentOperator then answers false too, reading
// nothing, in every context the actor is carried in. True only means the full
// test must be asked.
//
// False for everybody the boundary never judges, by steps 1 and 2 of
// humanContentOperator: no person, the cluster acting, the operator
// credential, the server's own actors and the local development shim
// (recognised here by their ids alone; a context's claims, which the full test
// also reads, can only turn a true here into not judged).
//
// Otherwise true for a person whose role is an operator's, and for a person
// whose role is not provably their own: a stand-in (borrowed authority, work
// restored without a grant), an unranked actor, a badge's ceiling, a role
// test's persona, or an actor that does not carry the role its own sign-in
// read off their user row (auth.AccessContext.RoleIsFromSignIn: a literal the
// server built, an actor built from a token's claims or from a forwarded
// assertion, a copy whose role was changed). The full test reads their stored
// role.
//
// FALSE THEREFORE MEANS: a person holding the non-operator role their own
// sign-in resolved. Such an actor reaches only what that role and their own
// account scope reach, so the boundary, which only ever takes away from
// primary staff, has nothing to take from it, and humanContentOperator answers
// false for it without the stored-role read it would make off the person's own
// session (inside a run, under a delegation, on a personal access token's
// stream), so a failure of that read cannot judge a client's own member with
// no account at all. Against reading the stored role, the one person answered
// differently is one promoted to primary staff whose sign-in still holds their
// old role: they keep reading what that role read before the promotion, and
// no more, until RotateAuth or a new sign-in resolves them again. The tiers
// give that role less than the new one.
//
// Why the sign-in's mark counts and not only the flags: the server builds
// writers and role-less actors for a person with no flag at all (a durable
// write reached from the wire, an automation run, a replay, a pinned session).
// Those must stay judged by the person's stored role, or a primary person's
// own automation would read a client's records they may not.
func boundaryMayJudge(ac *auth.AccessContext) bool {
	if !actorIsAPerson(ac) {
		return false
	}
	ctx := auth.ContextWithAccess(context.Background(), ac)
	if auth.ActsForNoPerson(ctx, ac.UserId) || auth.ServerMadeClusterOwner(ctx, ac.UserId) {
		return false
	}
	if auth.IsClusterOperator(ac.Role) {
		return true
	}
	return ac.Unranked || ac.RoleStandIn || auth.BadgeCredential(ctx) || ac.RoleTestSessionID != "" || !ac.RoleIsFromSignIn()
}

// recentAccountScopeMemo is memo's CHILD: a memo of its own, handed to every
// caller within one window and replaced once it is older than
// subscriptionBoundaryMaxAge. A holder that outlives a request (a stream's
// memo) puts the child, never itself, on the context of each event it decides,
// so every answer read through the child is at most one window old, a failed
// read included.
//
// The child is made at the first ask of a window and filled lazily, so a
// stream that receives nothing reads nothing. A time before the child's own
// is no age the child can vouch for, and it is replaced too. The child carries
// memo's engine and keeps everything it reads, the account directory included,
// and whom a stream's reader outranks (AdmitSubscriptionRow). Safe for
// concurrent callers, who share one child per window. Nil for a nil memo.
// Regression: TestTheStreamMemosChildLastsOneWindow.
func recentAccountScopeMemo(memo *accountScopeMemo, now time.Time) *accountScopeMemo {
	if memo == nil {
		return nil
	}
	memo.recentMu.Lock()
	defer memo.recentMu.Unlock()
	if windowPassed(memo, now) {
		memo.recent = &accountScopeMemo{engine: memo.engine}
		memo.recentAt = now
	}
	return memo.recent
}

// windowPassed reports whether memo's child no longer answers at now: none has
// been made, it is older than subscriptionBoundaryMaxAge, or now is before it
// was made. The caller holds memo.recentMu. recentAccountScopeMemo asks it
// before it renews the child.
func windowPassed(memo *accountScopeMemo, now time.Time) bool {
	return memo.recent == nil || now.Before(memo.recentAt) || now.Sub(memo.recentAt) > subscriptionBoundaryMaxAge
}

// ownRowField answers the owner field of an OWN-ROW KIND, and whether concept
// is one: a kind on the owned tier whose owner is a named field other than the
// row's own id, that is not an organization kind, and that is not the server's
// record of an organization row.
//
// It is the one definition of "a person's own row", for the predicate below
// and for the write rules: on such a kind the row whose owner field names the
// caller passes the boundary whatever account it records, because a person's
// own row is never hidden from them.
//
// NO ORGANIZATION KIND IS ONE, built or record (organizationKind, not
// builtKind). A site and the other organization rows are the account's rows
// whoever they name, and nothing changes that name: by this
// predicate a primary person who is not in the account does not pass on the
// ones that name them. What the server does for such a row in its owner's name
// is a different question, and the unattended mark answers it
// (approvedOperatorAccounts).
//
// NOR IS THE SERVER'S RECORD OF AN ORGANIZATION ROW (serverRecordOfAnOrganizationRow).
// Rows the server writes under a site, a visitor's access session among them,
// follow their site and name the site's owner only because the server wrote
// them under that owner's borrowed authority. They are the
// site's records, so a primary person outside the client account does not
// reach them by being named in them, as they do not reach the site itself.
// A row a person makes for themselves under a site stays theirs: a preview
// grant names the operator who asked for it, in their own session, and is not
// server-written.
func ownRowField(concept string) (field string, ok bool) {
	decl := rowAuthzDeclFor(concept)
	if decl == nil || decl.Tier != langparser.RowAuthzOwned {
		return "", false
	}
	owner := strings.TrimSpace(decl.Owner)
	if owner == "" || owner == langparser.RowAuthzSelfOwnedField || organizationKind(concept) || serverRecordOfAnOrganizationRow(concept) {
		return "", false
	}
	return owner, true
}

// serverRecordOfAnOrganizationRow reports whether concept's rows are the
// server's records of an organization row: the concept is @serverWritten, so
// no person writes its rows, and the parent its `via` follows
// (accountParentConcept, the engine's one resolution of a via parent) is an
// organization kind.
//
// @serverWritten is the declared marker that tells the two apart, and it is
// the honest one. A server-written row names a person only because a handler
// stamped whoever it was acting for. A row a person makes is written in their
// own call: a preview grant (v1:platform:sitePreviewGrant) and what the engine
// observed of the exercise they ran (sitePreviewObservation) are such rows,
// neither is server-written, and both stay their maker's.
//
// One step up only: every such kind follows its site directly. A grandchild
// would follow a record, which this does not classify.
func serverRecordOfAnOrganizationRow(concept string) bool {
	c, err := memorynodes.Get(strings.TrimSpace(concept))
	if err != nil || c == nil || !c.ServerWritten {
		return false
	}
	parent := accountParentConcept(c)
	return parent != "" && organizationKind(parent)
}

// contentEngine is the engine the package-level row gate reaches through the
// request's account scope memo, or nil when no entry point installed one.
// Every method below is safe on a nil engine, and what a judged person is
// given then depends on the role on the context. In the person's own
// signed-in session it is the primary account and nothing else. Anybody else
// the boundary may judge (a borrow, a bare actor, an operator's sign-in inside
// a run or a delegation) is judged by a stored role that cannot be read:
// judged, and given no account at all. The organization arm then refuses such
// an operator every organization row tied to an account, the primary
// account's included. A person holding the non-operator role their own
// sign-in resolved is not judged, here as anywhere (boundaryMayJudge).
func contentEngine(ctx context.Context) *MemQLEngine {
	if memo, ok := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo); ok {
		return memo.engine
	}
	return nil
}

// The request memo's keys for this file's three memoised answers. Each is a
// type of its own so that none can collide with another entry of memo.access,
// whose other keys are strings.
type (
	// contentIdentityKey is a bare user id: the stored role of one person.
	contentIdentityKey string
	// judgedActorKey is one actor on the request. The POINTER, not the id: a
	// nested call under borrowed authority shares the request's memo, and it
	// puts a new AccessContext on the context for a person who may be the
	// same or another. Keyed by actor, each is judged for itself.
	//
	// WHAT IT HOLDS: the first answer any context gave for this actor in this
	// request (judgedActorEntry): whether they are judged, fixed at the first
	// ask of the judged test, and, if they are, the allowed set with the role
	// each client account gave them, fixed at the first ask of the set.
	// Whichever context asks first decides for that actor for the rest of the
	// request, although the answer also reads the context
	// (auth.RoleIsOwnSession reads the sign-in, a run, a delegation).
	//
	// THE SET IS PART OF THE ONE ANSWER, not worked out again at each ask,
	// because three things built from it must agree: the boundary predicate a
	// read lowers (memoised per actor in its turn, contentPredicateKey), the
	// cache key the read is stored under (clientBoundaryFingerprint) and
	// MayAccessAccountContent. Worked out at each ask, the set could change
	// within a request: a read of the same person's stored role that fails in
	// another context, after this actor's predicate was lowered, would make
	// every later own-session answer the marked account alone
	// (storedRoleReadFailed). The predicate would keep the earlier set and the
	// key would name the narrow one, so the earlier set's rows would be cached
	// under the narrow set's key and served to the next reader with that key.
	// A NEW actor of the same person, asked after the failure, gets the narrow
	// set in all three.
	//
	// Asked first in the person's own session, the actor their sign-in
	// resolved is answered from its role. That role is their user row as of
	// stream open or the last RotateAuth. Asked first anywhere else (inside a
	// run, under a delegation, beside somebody else's claims), it is answered
	// the same way when that role is not an operator's (boundaryMayJudge:
	// not judged, nothing read), and from the row read now, or from that same
	// role, when it is. Both say judged, so the contexts can differ only in
	// the allowed set, when the read made off the session failed, and one
	// request still gives one answer. Any other actor is answered the same way
	// in every context.
	//
	// A READ THAT FAILED binds every context that carries the actor for the
	// rest of the request. contentIdentityRole memoises the failure with the
	// person's stored role, and the judged answer memoised from it is true.
	// The person's own session, asked later, inherits that answer, and
	// approvedOperatorAccounts honours the same failure there
	// (storedRoleReadFailed). So the allowed set is the marked account alone
	// in every context, never one context's set built as if the person were
	// known.
	judgedActorKey struct{ actor *auth.AccessContext }
	// contentPredicateKey is one actor's lowered predicate for one kind, under
	// one unattended mark. The mark is part of the key because a marked and an
	// unmarked context can carry ONE AccessContext (the mark is a context key,
	// not a field of the actor) and both share the request's memo: without it
	// the predicate memoised for the first would answer the second.
	contentPredicateKey struct {
		actor      *auth.AccessContext
		concept    string
		unattended string
	}
)

type contentIdentityEntry struct {
	once  sync.Once
	role  auth.Role
	found bool
	err   error
}

// judgedActorEntry is one actor's answer for the request (judgedActorKey says
// why it is one answer). It is filled in two steps, each once: whether the
// actor is judged, at the first ask of the judged test, and the allowed set,
// at the first ask of the set. The two are apart because the judged test is
// asked on paths that need nothing more, and the set costs the reads of where
// the person is placed (callerAccountRoles). Every reader of the set reads the
// one memoised here, however late it was first asked.
type judgedActorEntry struct {
	once   answerOnce
	judged bool

	setOnce answerOnce
	set     allowedSet

	// ownerOnce and owner are a third answer of the same kind: whether the
	// actor acts in the owner role by their stored role, to which the pure
	// cluster-owner tier's kinds stay open inside client accounts
	// (primaryOwnerActs, client_boundary_cluster_owner.go). Fixed at its
	// first ask, so the predicates, the row gate and the cache key built from
	// it in one request agree.
	ownerOnce answerOnce
	owner     bool
}

// answerOnce works out one answer of a request at its first ask, and keeps it
// with the first read that failed behind it. EVERY ASK IS TOLD OF THAT READ
// (auth.NoteReadFailure), not the first alone: the list of failed reads belongs
// to the context that asks, and one that was put on after the answer was worked
// out would take a refusal nobody could work out for a right that is missing.
//
// Do is for an answer that is known without a read.
type answerOnce struct {
	sync.Once
	failed error
}

func (a *answerOnce) read(ctx context.Context, work func(context.Context)) {
	a.Do(func() {
		reading, failures := auth.ContextHearingReadFailures(ctx)
		work(reading)
		a.failed = failures.Err()
	})
	auth.NoteReadFailure(ctx, a.failed)
}

// allowedSet is a judged actor's allowed set WITHOUT the unattended mark. The
// mark is a context key, not a field of the actor, so a marked and an unmarked
// context can carry one actor: each adds its own mark when it reads the set.
type allowedSet struct {
	primary primaryAccess
	// accounts is sorted bare account ids.
	accounts []string
	// roles is the role each client account in accounts gave the person; the
	// primary account has none.
	roles map[string]auth.AccountRole
}

type contentPredicateEntry struct {
	once answerOnce
	expr ExpressionNode
}

// contentIdentityRole is a person's STORED role, memoised for the request.
// err is a read that failed; found is false for no row, an inactive person or
// a role the cluster does not know.
//
// The three are kept apart because the boundary reads them differently: no
// such person is nobody to judge, and a failed read is a person nobody could
// identify, who must not be let through as if they were not primary staff. On
// a nil engine or with no database the answer is the error.
//
// The error is memoised with the rest. One request gives one answer, so the
// judged test and the allowed set built from it cannot split when a read
// fails once and succeeds the next time, nor between the contexts of the
// request, the person's own session included (storedRoleReadFailed).
//
// It is noted for whoever asks (auth.NoteReadFailure), also when the memo
// answers: most callers refuse on it, as they refuse somebody with no role, and
// a context that lists the failed reads can tell the two apart.
func (e *MemQLEngine) contentIdentityRole(ctx context.Context, userID string) (role auth.Role, found bool, err error) {
	entry := &contentIdentityEntry{}
	if memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo); memo != nil {
		cached, _ := memo.access.LoadOrStore(contentIdentityKey(BareShortId(userID)), entry)
		entry = cached.(*contentIdentityEntry)
	}
	entry.once.Do(func() { entry.role, entry.found, entry.err = e.storedUserRole(ctx, userID) })
	auth.NoteReadFailure(ctx, entry.err)
	return entry.role, entry.found, entry.err
}

// roleIsNotTheActorsOwn reports whether the role on the context cannot be
// shown to be the person's own, so that their stored role must be read.
//
// The role is the person's own ONLY on the actor their sign-in resolved, in
// their own signed-in session (auth.RoleIsOwnSession). That actor is the one
// IdentityResolver.LoadFromClaims built from their user row when the stream
// opened. Everywhere else the role says what the work may do, not who the
// person is, and the server builds such contexts in more places than a list
// could keep:
//   - borrowed authority and restored work assert writer for whoever they act
//     for;
//   - a durable write reached from the wire puts a writer for the request's
//     own caller over that caller's sign-in, which auth.RequirePersonSession
//     alone admits;
//   - a replay holds no role;
//   - a pinned session takes its role from configuration or a token's claim;
//   - an authenticated HTTP route builds its actor from the token
//     (FallbackFromClaims);
//   - a mesh receiver binds an actor built on the origin node;
//   - a badge carries its terminal's ceiling, and a role test the persona's
//     role.
//
// None of them carries the role a sign-in resolved, so a constructor written
// the same way later is covered without a change.
//
// The four flags are also asked by name, although RoleIsOwnSession is false
// for each of them as the server builds them: each one says outright that the
// role is not the person's, and this answer must not depend on how the
// session check is written.
func roleIsNotTheActorsOwn(ctx context.Context, ac *auth.AccessContext) bool {
	return ac.Unranked || ac.RoleStandIn || auth.BadgeCredential(ctx) || ac.RoleTestSessionID != "" || !auth.RoleIsOwnSession(ctx)
}

// humanContentOperator is the JUDGED test: the actor on the context is a
// person, and their role is unscoped at admin rank or above. Nothing else
// decides whom the boundary applies to.
//
//  1. Not a person (no actor, a blank id, the cluster acting, the anonymous
//     actor, a connector): not judged.
//  2. An actor that acts for no person, or a cluster owner the server itself
//     made: not judged. The first is every id under `system:` and `cluster:`:
//     the operator credential's subject (`cluster:operator`) wherever a
//     context carries it, and the server's own owner-role actors that carry
//     no Synthetic flag (`system:edge-publish` and its like). The second is
//     the local development shim. The operator credential stays outside the
//     boundary on purpose: it is how the cluster is operated.
//  3. A role the context cannot show to be the person's own
//     (roleIsNotTheActorsOwn): every context except the person's own signed-in
//     session on the actor their sign-in resolved. Never asked for a person
//     holding the non-operator role their own sign-in resolved: they are not
//     judged and nothing is read, whatever context carries them, because that
//     role reaches only its own account scope (boundaryMayJudge says why, and
//     what a promoted person's old sign-in reads meanwhile). For everybody else
//     here the STORED role is read, once per person per request. The person is
//     judged when it is an operator's, OR when the role on the context is an
//     operator's and no stand-in (neither Unranked nor RoleStandIn). The second
//     arm is for a role that outlived the row: the engine's other gates read
//     the role on the context, so a demoted person whose live token still says
//     operator must not escape the boundary. A read that FAILED answers judged.
//     Nobody knows whether this person is primary staff, and answering "not
//     judged" would hand a primary person every client's rows for as long as
//     the database blinked; judged with nothing read, they are given no account
//     at all (approvedOperatorAccounts). No such person, an inactive person and
//     an unknown role are judged only by that second arm: with neither, there
//     is no primary person to hold back.
//  4. Otherwise the role on the context. The person's sign-in read it off
//     their user row when the stream opened or at the last RotateAuth
//     (auth.RoleIsOwnSession). This is the common case, and it reads nothing.
//     (What the owner role's operator records need is another question,
//     asked after this one: primaryOwnerActs reads the owner's stored role
//     once per request in their own session too, because that answer widens.)
//     A stream's live events are decided on a context of its own
//     (subscriptionReadContext), and a stream a person's own sign-in opened
//     carries that session there (auth.CarryOwnSession), so its events are
//     judged here too, as the person's
//     requests on it are. The role is the stream's until RotateAuth or the
//     stream's end: a person demoted meanwhile is still judged by the
//     operator's role their stream holds, and one promoted is not judged until
//     a sign-in resolves them again (boundaryMayJudge).
//
// The answer is memoised for the request per actor (judgedActorKey) and
// computed each time without a memo. Safe on a nil engine.
func (e *MemQLEngine) humanContentOperator(ctx context.Context) bool {
	if auth.PlacesDecide() {
		return false
	}
	ac, _ := auth.AccessFromContext(ctx)
	// Steps 1 and 2, and the person step 3 is never asked for, from the actor
	// alone and before the memo: an actor the boundary never judges must not
	// cost a read, nor leave an answer on the memo.
	if !boundaryMayJudge(ac) {
		return false
	}
	entry := judgedActorEntryFor(ctx, ac)
	if entry == nil {
		return e.judgesPerson(ctx, ac)
	}
	entry.once.read(ctx, func(ctx context.Context) { entry.judged = e.judgesPerson(ctx, ac) })
	return entry.judged
}

// judgedActorEntryFor is the request memo's entry for one actor, nil when no
// entry point installed a memo.
func judgedActorEntryFor(ctx context.Context, ac *auth.AccessContext) *judgedActorEntry {
	memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	if memo == nil {
		return nil
	}
	entry := &judgedActorEntry{}
	cached, _ := memo.access.LoadOrStore(judgedActorKey{actor: ac}, entry)
	return cached.(*judgedActorEntry)
}

// allowedSetFor is a judged actor's allowed set without the mark, memoised for
// the request per actor at its first ask (judgedActorEntry) and computed each
// time without a memo. The second answer is false for an actor the boundary
// does not judge, whose set is empty.
func (e *MemQLEngine) allowedSetFor(ctx context.Context) (allowedSet, bool) {
	if !e.humanContentOperator(ctx) {
		return allowedSet{}, false
	}
	ac, _ := auth.AccessFromContext(ctx)
	entry := judgedActorEntryFor(ctx, ac)
	if entry == nil {
		return e.resolveAllowedSet(ctx, ac), true
	}
	entry.setOnce.read(ctx, func(ctx context.Context) { entry.set = e.resolveAllowedSet(ctx, ac) })
	return entry.set, true
}

// allowedRoleIn is the role a client account gave a judged caller, "" for the
// primary account, for an account they are not in and for a caller the
// boundary does not judge.
//
// With a badge it is what counts of that role on the call (callerAccountRoles).
//
// It reads the actor's one allowed set (allowedSetFor), never
// callerAccountRoles itself, so the role a write is judged by comes from the
// answer the request's reads, its cache key and MayAccessAccountContent were
// built from (judgedActorKey says why that is one answer). The two can differ:
// when the request's read of the person's stored role failed, the set holds no
// account and no role (resolveAllowedSet), while callerAccountRoles still
// answers where the person is placed.
func (e *MemQLEngine) allowedRoleIn(ctx context.Context, account string) auth.AccountRole {
	allowed, judged := e.allowedSetFor(ctx)
	if !judged {
		return ""
	}
	return allowed.roles[BareShortId(strings.TrimSpace(account))]
}

// resolveAllowedSet is a judged person's allowed set without the mark: the
// primary account and every client account they are in, or nothing at all
// when the request's read of their stored role failed (approvedOperatorAccounts
// says why).
func (e *MemQLEngine) resolveAllowedSet(ctx context.Context, ac *auth.AccessContext) allowedSet {
	identified := true
	if roleIsNotTheActorsOwn(ctx, ac) {
		// Asked again, and answered from the request memo: the read that
		// judged this person is the read that decides whether they are known.
		_, _, err := e.contentIdentityRole(ctx, ac.UserId)
		identified = err == nil
	} else {
		// The person's own session reads nothing, but a read that failed
		// earlier in this request still decides. A context of the same actor
		// that was not their own session may have asked first, and the judged
		// answer the request memoised came from that failure. A set built here
		// as if the person were known would hand a client's member the
		// primary account, and their client accounts, on a failed read.
		identified = !e.storedRoleReadFailed(ctx, ac.UserId)
	}
	// Of somebody whose stored role could not be read nobody knows that the
	// primary account is theirs either, so it counts as one with an owner of its
	// own who is somebody else, as accountRolesForBoundary answers a failed read.
	set := allowedSet{primary: primaryAccess{split: true}}
	if identified {
		set.roles, set.primary, _ = e.callerAccountRoles(ctx)
		if !set.primary.split || set.primary.role != "" {
			set.accounts = append(set.accounts, primaryAccountBareId())
		}
		for account := range set.roles {
			set.accounts = append(set.accounts, account)
		}
		sort.Strings(set.accounts)
	}
	return set
}

// judgesPerson is steps 2 to 4 of humanContentOperator for an actor that is a
// person.
func (e *MemQLEngine) judgesPerson(ctx context.Context, ac *auth.AccessContext) bool {
	if auth.ActsForNoPerson(ctx, ac.UserId) || auth.ServerMadeClusterOwner(ctx, ac.UserId) {
		return false
	}
	if roleIsNotTheActorsOwn(ctx, ac) {
		role, found, err := e.contentIdentityRole(ctx, ac.UserId)
		if err != nil {
			return true
		}
		if found && auth.IsClusterOperator(role) {
			return true
		}
		// A role the context asserts as the person's, and that outlived their
		// row. One example is a token minted before a demotion, on an HTTP
		// route or behind a forwarded hop; another is a first sign-in whose
		// row is not written yet. The engine's other gates read this role and
		// treat the person as an operator, so the boundary holds them too. A
		// stand-in's role (borrowed authority, work restored without a grant,
		// the cluster's own unranked actors) bounds the work and says nothing
		// about the person, so it does not count. No extra read: the row was
		// read above.
		return !ac.Unranked && !ac.RoleStandIn && auth.IsClusterOperator(ac.Role)
	}
	return auth.IsClusterOperator(ac.Role)
}

// approvedOperatorAccounts is the ALLOWED SET of a judged person, as sorted
// bare account ids: the primary account `self`, every client account they are
// in, and the account the work on this context is marked unattended for.
//
// The mark ADDS its account and never replaces the set: the server acting for
// one account's row in its owner's name still reads what that owner reads.
// The mark holds only for the person it was set for
// (auth.UnattendedAccountFromContext), so another person borrowed inside the
// marked work is not given its account.
//
// ONE EXCEPTION. When this request's read of the person's stored role has
// failed by an actor's first ask, the set is the marked account alone for that
// actor, in every context that carries it, their own session included. That
// covers a person judged because the read failed (step 3 of
// humanContentOperator), and a read that failed in one context also binds
// every actor of that person asked afterwards. Nobody knows that they are
// primary staff, so the primary account is not theirs either, which is what
// the account scope answers a borrowed caller whose role cannot be read
// (`unresolved-borrowed`). An actor asked before the failure keeps the set it
// was given, which its lowered predicates and its cache key already carry
// (judgedActorKey).
//
// A caller the boundary does not judge has no allowed set, and the answer is
// empty: every use of this function is behind the judged test, and an answer
// that named `self` for a client's own member would widen whoever forgot it.
//
// The set without the mark is the actor's one answer for the request
// (allowedSetFor), worked out at their first ask; only the mark is read from
// the context each time.
func (e *MemQLEngine) approvedOperatorAccounts(ctx context.Context) []string {
	allowed, judged := e.allowedSetFor(ctx)
	if !judged {
		return nil
	}
	set := map[string]struct{}{}
	for _, account := range allowed.accounts {
		set[account] = struct{}{}
	}
	if account, marked := auth.UnattendedAccountFromContext(ctx); marked {
		set[account] = struct{}{}
	}
	accounts := make([]string, 0, len(set))
	for account := range set {
		accounts = append(accounts, account)
	}
	sort.Strings(accounts)
	return accounts
}

// storedRoleReadFailed reports whether this request already asked for
// userID's stored role and the read failed (the memoised contentIdentityRole
// error). It reads nothing the request would not have read anyway. When no
// context asked, there is no failure to honour and the answer is false. When
// one did, contentIdentityRole answers from the memo, or finishes the one read
// a concurrent ask began.
func (e *MemQLEngine) storedRoleReadFailed(ctx context.Context, userID string) bool {
	memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	if memo == nil {
		return false
	}
	if _, asked := memo.access.Load(contentIdentityKey(BareShortId(userID))); !asked {
		return false
	}
	_, _, err := e.contentIdentityRole(ctx, userID)
	return err != nil
}

// MayAccessAccountContent answers the membership boundary only: may the
// caller put a row in, or reach the rows of, this account. A caller must still
// check the verb, the app and the row's own tier.
//
// For a judged person: the account is in their allowed set. For everybody
// else the answer is the account stamp's own rule, which callerMayWriteAccount
// asks this function for: an organization operator the boundary does not
// judge (the cluster acting, the operator credential) may name any account,
// and anybody else only one their account scope admits.
//
// Where places decide it is yes for the account that work in a person's name was stated to be
// for (filedUnder), though that opens none of the account's rows to a read: the check of a
// write asks here. Which rows a read shows is the account scope's to say, not this answer's.
//
// A blank account and a context with no actor answer false.
func (e *MemQLEngine) MayAccessAccountContent(ctx context.Context, account string) bool {
	account = BareShortId(strings.TrimSpace(account))
	ac, _ := auth.AccessFromContext(ctx)
	if account == "" || ac == nil {
		return false
	}
	if e.humanContentOperator(ctx) {
		for _, allowed := range e.approvedOperatorAccounts(ctx) {
			if allowed == account {
				return true
			}
		}
		return false
	}
	if e.unjudgedOrganizationOperator(ctx) {
		return true
	}
	if e == nil {
		return false
	}
	scope := e.accountScopeFor(ctx)
	return scope != nil && scope.admits(account) || writesIn(ctx, account)
}

// unjudgedOrganizationOperator reports whether the caller holds an
// organization operator's role on the context (organizationOperator) and the
// boundary does not judge them (humanContentOperator): the cluster acting with
// an operator's role, the operator credential, the local development shim and
// the server's own owner-role actors. They stay outside the boundary: the
// operator credential is how the cluster is operated, as powerful as the
// database's password. So every account is theirs to name
// (MayAccessAccountContent) and to handle in bulk (AccountBulkAccess). A
// person in their own operator session is judged and
// never answered true here.
//
// The role is read first, so for a caller with no operator's role on the
// context the judged test is not asked at all.
func (e *MemQLEngine) unjudgedOrganizationOperator(ctx context.Context) bool {
	return organizationOperator(ctx) && !e.humanContentOperator(ctx)
}

// contentOwnerMatch is "this row's owner field names this person", in both
// spellings of their id: an owner field is an outgoing relationship and is
// stored canonical by the engine, while every client and a direct insert speak
// the bare id. No account-recorded kind is self-owned (ownRowField answers
// none), so the row-id form is never taken here.
func contentOwnerMatch(owner, user string) ExpressionNode {
	if owner == "" || user == "" {
		return &constantBoolExpression{value: false}
	}
	return &accountScopeMatch{field: owner, accounts: ownerSpellings(user), rowID: owner == langparser.RowAuthzSelfOwnedField}
}

// ownerSpellings is the two spellings of a person's id that contentOwnerMatch
// tests an owner field against: bare, and canonical.
func ownerSpellings(user string) []string {
	bare := BareShortId(user)
	return []string{bare, conceptIdentityUser + ":" + bare}
}

// boundaryImpliedByTheRead reports whether a read can return no row the
// boundary would refuse its caller, so that its boundary node may lower to the
// constant true for this read alone. required is the read's mandatory payload
// terms (latestScanTerms over the whole read).
//
// It holds for an own-row kind whose read REQUIRES the owner field to equal
// the caller, in one of the two spellings the owner arm matches: every row
// such a read returns is the caller's own, and the predicate admits a
// person's own row whatever account it records. The fold is exact over every
// row, not only the returned ones: a row the required term rejects is
// rejected by the read either way. The row gate still evaluates the whole
// predicate, which admits each of these rows by the owner arm.
//
// WHY IT EXISTS. The predicate's owner arm says what the read's own owner term
// already says, but neither the planner nor the engine's scan shapes can see
// it. The newest-first walk of an owner's rows is taken only when the filter
// is decided by its term, so with the arm left in an owner's feed would fall
// back from the walk to a lookup of their whole history. Folded, every
// owner-scoped read of an own-row kind keeps the filter it would have without
// the boundary. Nothing is folded for an organization kind, which has no owner
// arm, nor for a read that does not pin the owner to the caller.
func (e *MemQLEngine) boundaryImpliedByTheRead(ctx context.Context, concept string, required []payloadLookupTerm) bool {
	if goesByPlace(ctx) {
		return false // whose a row is says nothing of the organization it is in
	}
	owner, own := ownRowField(concept)
	if !own || len(required) == 0 {
		return false
	}
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil || strings.TrimSpace(ac.UserId) == "" {
		return false
	}
	spellings := ownerSpellings(ac.UserId)
	for _, term := range required {
		if term.field != owner || len(term.values) == 0 {
			continue
		}
		pinned := true
		for _, value := range term.values {
			if value != spellings[0] && value != spellings[1] {
				pinned = false
				break
			}
		}
		if pinned {
			return true
		}
	}
	return false
}

// contentPredicate is the boundary for one kind and one caller: the ONE
// expression the SQL filter and the row gate share.
//
// Not a boundary kind, or a caller the boundary does not judge: the constant
// true, so nothing is cut and nothing is paid.
//
// Otherwise, with A the allowed set in both spellings of each id:
//
//	the row's accountId is absent, null, blank, or in A
//
// For a kind whose `account=` names another field F (a list of the accounts a
// row is shared with), the recorded account decides first and the list is read
// only for a row that records none:
//
//	accountId in A, OR (accountId records nothing AND F names nothing or an account in A)
//
// And on an own-row kind (ownRowField), OR the row is the caller's own.
//
// NOTHING ELSE IS IN IT. No rule about a row with no account, none about the
// primary account, none about apps or verbs: those are other gates', and a
// term here that restated one would take away what the boundary leaves alone.
//
// AN OPERATOR RECORD OF THE OWNER ROLE is the constant true as well
// (ownerKeepsOperatorRecord): a kind of the pure cluster-owner tier, read by a
// person who acts in the owner role by their stored role, is not cut by the
// account it records (client_boundary_cluster_owner.go). The tier then decides,
// as it decides for the primary account's rows.
func (e *MemQLEngine) contentPredicate(ctx context.Context, concept string) ExpressionNode {
	if accountContentConcept(concept) && goesByPlace(ctx) {
		return e.placeContentPredicate(ctx, concept)
	}
	if !accountContentConcept(concept) || !e.humanContentOperator(ctx) || e.ownerKeepsOperatorRecord(ctx, concept) {
		return &constantBoolExpression{value: true}
	}
	ac, _ := auth.AccessFromContext(ctx)
	set := map[string]struct{}{}
	for _, account := range e.approvedOperatorAccounts(ctx) {
		addAccountSpellings(set, account)
	}
	// Sorted so the compiled parameter list, and every assertion over it, is
	// stable rather than following map order.
	allowed := make([]string, 0, len(set))
	for id := range set {
		allowed = append(allowed, id)
	}
	sort.Strings(allowed)
	// The account half is the one shape the cluster-owner arm's rule asks too,
	// with the primary account alone (recordedAccountMatch,
	// client_boundary_cluster_owner.go), so the two cannot come to read a row's
	// accounts differently.
	base := recordedAccountMatch(concept, allowed)
	if owner, own := ownRowField(concept); own {
		base = &LogicalExpression{Op: LogicalOr, Left: base, Right: contentOwnerMatch(owner, ac.UserId)}
	}
	return base
}

// scopedContentPredicate is contentPredicate, lowered once per request for
// each actor, kind and unattended mark (contentPredicateKey) and computed each
// time without a memo. The SQL filter and the row gate of one read therefore
// evaluate the same tree, resolved from the same reads.
//
// The tree is shared by everything that asks in the request, so nothing may
// change it in place.
func (e *MemQLEngine) scopedContentPredicate(ctx context.Context, concept string) ExpressionNode {
	ac, _ := auth.AccessFromContext(ctx)
	memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	if ac == nil || memo == nil {
		return e.contentPredicate(ctx, concept)
	}
	// A mark that does not hold for the actor is no mark, here as in the
	// allowed set.
	unattended, _ := auth.UnattendedAccountFromContext(ctx)
	entry := &contentPredicateEntry{}
	cached, _ := memo.access.LoadOrStore(contentPredicateKey{actor: ac, concept: concept, unattended: unattended}, entry)
	entry = cached.(*contentPredicateEntry)
	entry.once.read(ctx, func(ctx context.Context) { entry.expr = e.contentPredicate(ctx, concept) })
	return entry.expr
}

// contentRowAllowed is the row gate's half of the boundary: does the
// predicate admit this one row. True for a kind the boundary does not cover.
// A predicate that cannot be evaluated over the row (an unreadable payload)
// answers false: the row is one a judged person cannot be shown to be allowed.
func contentRowAllowed(ctx context.Context, concept, id string, payload []byte) bool {
	if !accountContentConcept(concept) {
		return true
	}
	expr := contentEngine(ctx).scopedContentPredicate(ctx, concept)
	if constant, ok := expr.(*constantBoolExpression); ok {
		return constant.value
	}
	ok, err := nodeMatchesExpression(memorynodes.MemoryNode{ID: id, Payload: json.RawMessage(payload)}, expr, map[string]map[string]any{})
	return err == nil && ok
}

// THE WRITE HALF. A cut read is half a boundary: a person who may not read a
// client's row must not change it, file a row in the client's account or move
// one in. Every rule below holds for a person the boundary judges, on a
// boundary kind. Of everybody else they hold back only a Viewer of the primary
// account, from what is recorded there (primary_viewer.go). A row that records
// no account is decided by none of them.

// ErrClientAccountNotJoined refuses a judged person putting a row in a client
// account that has not added them (validateContentPlacement).
var ErrClientAccountNotJoined = errors.New("organization_forbidden: this client account has not added you, so you cannot put data in it")

// ErrClientAccountViewer refuses whoever is a Viewer of the account a row
// records changing that row or putting one there: a judged person, and in the
// primary account everybody whose place there is a Viewer's (looksOnly).
// Reading is what the account gave a Viewer; a change to its data is not. It is
// typed, so that a page tells them so and not that something went wrong.
var ErrClientAccountViewer error = &BuiltinRefusal{
	Status:   7, // PermissionDenied
	Code:     "organization_forbidden",
	Sentence: "you are a Viewer of this organization, and a Viewer does not change its data",
}

// recordedAccounts is the accounts a row records, as bare ids, in the
// predicate's own order (contentPredicate): its accountId when that names one;
// else, for a kind whose account= names another field (the list of accounts a
// row is shared with), every account that field names; else none.
func recordedAccounts(concept string, row map[string]any) []string {
	if account := bareAccount(row[accountField]); account != "" {
		return []string{account}
	}
	decl := rowAuthzDeclFor(concept)
	if decl == nil {
		return nil
	}
	shared := strings.TrimSpace(decl.Account)
	if shared == "" || shared == accountField {
		return nil
	}
	if account := bareAccount(row[shared]); account != "" {
		return []string{account}
	}
	return distinctAccounts(accountList(row[shared]))
}

// sameRecordedAccounts reports whether two rows record the same accounts,
// whatever order a list names them in.
func sameRecordedAccounts(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[string]bool, len(a))
	for _, account := range a {
		set[account] = true
	}
	for _, account := range b {
		if !set[account] {
			return false
		}
	}
	return true
}

// contentOwnRow reports whether a stored row is the caller's own by the
// boundary's one definition (ownRowField): an own-row kind whose owner field
// names them, in either spelling of their id, compared as every write guard
// compares an owner (sameRowAuthzOwner). It is the predicate's owner arm asked
// of one stored row, so a row the write rules call the caller's own is one the
// row gate admitted for that reason.
func contentOwnRow(ctx context.Context, concept string, row map[string]any) bool {
	owner, own := ownRowField(concept)
	if !own {
		return false
	}
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil {
		return false
	}
	return sameRowAuthzOwner(stringFromAny(row[owner]), ac.UserId)
}

// contentRoleWrites is the role test of the write rules, for one account a row
// records that the caller already reaches: does it let them change the
// account's data? A Viewer's place does not. Member and above do.
//
// Two accounts are not asked. The primary account is not a client's, and
// while its ownership is not separate its rows stay with their tier. The
// account the work on this context is marked unattended for is the other,
// the primary account included: nobody is writing there. The server acts for
// one of that account's rows under the borrowed authority of the row's owner,
// who may hold no role in the account at all, and the allowed set the mark
// gives is the whole test. Without it a site a primary person built and then
// left would refuse every visitor's form.
func (e *MemQLEngine) contentRoleWrites(ctx context.Context, account string) bool {
	account = BareShortId(strings.TrimSpace(account))
	if marked, ok := auth.UnattendedAccountFromContext(ctx); ok && marked == account {
		return true
	}
	if account == primaryAccountBareId() {
		if allowed, judged := e.allowedSetFor(ctx); judged && allowed.primary.split {
			return auth.AccountRoleRank(allowed.primary.role) >= auth.AccountRoleRank(auth.AccountMember)
		}
	}
	if account == "" || account == primaryAccountBareId() {
		return true
	}
	return auth.AccountRoleRank(e.allowedRoleIn(ctx, account)) >= auth.AccountRoleRank(auth.AccountMember)
}

// contentWriteAllowed is the write guard's half of the boundary: may this
// caller change the stored row? guardRowAuthzWrite asks it first for every
// write onto an existing row, and prior is the row as stored, read before the
// read-merge for the guard's own reason (after it, the caller's delta is the
// row).
//
//  1. The stored row must pass the predicate a read of it would
//     (contentRowAllowed): the caller's allowed set, or their own-row arm.
//     Refused ErrOrganizationRowForbidden.
//  2. A row that records a client account and is not the caller's own is
//     changed only by a person the account gave Member or above
//     (contentRoleWrites). Refused ErrClientAccountViewer.
//
// NEITHER OF THE GUARD'S ESCAPES LIFTS EITHER RULE, which is why the guard asks
// this before them and before its return for a kind that declares no tier. The
// cluster-owner escape is about the tier, and internal origin says trusted Go
// is writing, not for whom: the actor is still the person, and a client account
// that has not added them, or made them a Viewer, has not let them change its
// rows. Asked after the escapes, it would let a cluster owner outside a client
// account edit its rows, because the escape returns before any row is read,
// and so would any server code stamped for one of their writes.
//
// Rule 2 holds for every boundary kind. The organization-owned kinds are
// refused again by validateOrganizationOwnership's data verb, which the role an
// account gives decides; the other kinds have no second check: the tier's
// account arm admits a Viewer's write onto a row it shares with the account as
// it admits their read, and it is the verb, not the row, that a Viewer lacks.
// Asked first, rule 2 also gives a Viewer the Viewer's sentence on a row the
// tier would refuse them anyway, the cluster-owner escape not applying inside
// a client account (client_boundary_cluster_owner.go).
//
// Of whoever the boundary does not judge only a Viewer of the primary account is
// refused, and only a row that is not their own (viewerChangeRefusal). A kind it
// does not cover returns before anything is read.
//
// NEITHER RULE BINDS THE OWNER ROLE ON AN OPERATOR RECORD
// (ownerKeepsOperatorRecord): a kind of the pure cluster-owner tier stays with
// a person who acts in the owner role by their stored role, whichever client
// account its row records and whatever role, Viewer included, the account gave
// them. The tier then decides, through the guard's escape.
func (e *MemQLEngine) contentWriteAllowed(ctx context.Context, concept, id string, prior map[string]any) error {
	if !accountContentConcept(concept) {
		return nil
	}
	// The request's memo, installed when the caller has none (a direct call):
	// the predicate reaches the engine through it (contentEngine), and the
	// judged answer and the allowed set are memoised on it.
	ctx = contextWithAccountScopeMemo(ctx, e)
	if goesByPlace(ctx) {
		return e.refuseOutsideOrganization(ctx, recordedAccounts(concept, prior), false)
	}
	if !e.humanContentOperator(ctx) {
		return e.viewerChangeRefusal(ctx, concept, prior)
	}
	if e.ownerKeepsOperatorRecord(ctx, concept) {
		return nil
	}
	payload, err := json.Marshal(prior)
	if err != nil || !contentRowAllowed(ctx, concept, id, payload) {
		return ErrOrganizationRowForbidden
	}
	if contentOwnRow(ctx, concept, prior) {
		return nil
	}
	recorded := recordedAccounts(concept, prior)
	if len(recorded) == 0 {
		return nil
	}
	// Any one account that lets the caller change it is enough: a row shared
	// with several is admitted by the predicate through any of them, and the
	// role is asked of the accounts that admitted it.
	for _, account := range recorded {
		if e.contentRoleWrites(ctx, account) {
			return nil
		}
	}
	return ErrClientAccountViewer
}

// ClientBoundaryWriteRefusal is contentWriteAllowed for a caller that must
// know before it writes: a transfer of a leaver's rows skips a row the
// boundary refuses the caller rather than stopping half way. It is the
// function the write guard calls, not a copy, so its answer is the error the
// write onto this stored row is refused with. nil says only that the boundary
// does not refuse it: the tier, the organization rules and the rest
// of executeWrite still decide the write.
func (e *MemQLEngine) ClientBoundaryWriteRefusal(ctx context.Context, concept, id string, stored map[string]any) error {
	return e.contentWriteAllowed(ctx, concept, id, stored)
}

// validateContentPlacement is the placement half: may this caller store the
// row under the accounts it now records? executeWrite asks it directly after
// the account stamp, the last step that decides a row's account (the
// read-merge, the organization rules and the before-write hooks run before
// it), so it judges the account the row will be stored with. prior is the row
// as stored, nil on a create.
//
// A row that records no account is decided by nothing here, and neither is an
// edit in place, a row that records the same accounts it was stored with,
// whose stored row the write guard has judged. Otherwise every account the
// row records must be in the caller's allowed set (ErrClientAccountNotJoined),
// and every client account among them must let them change its data
// (contentRoleWrites, ErrClientAccountViewer).
//
// THERE IS NO OWNER ARM. A person's own row is theirs wherever it is recorded,
// to read and to edit in place; it is not theirs to FILE under a client
// account that has not added them. A child of somebody else's row would
// otherwise do exactly that: the stamp files a `via` child under its parent's
// account, and a new row is its writer's own.
//
// Whoever the boundary does not judge may file it where the account stamp does.
// A Viewer of the primary account files there only what nobody else reads
// (viewerPlacementRefusal).
//
// Internal origin lifts nothing here either, for contentWriteAllowed's reason.
// The owner role's operator records are not placed by it, for the same
// function's reason (ownerKeepsOperatorRecord): the owner files an operator
// record in a client account that has not added them, or made them a Viewer.
func (e *MemQLEngine) validateContentPlacement(ctx context.Context, concept string, row, prior map[string]any) error {
	if !accountContentConcept(concept) {
		return nil
	}
	next := recordedAccounts(concept, row)
	if len(next) == 0 || (prior != nil && sameRecordedAccounts(next, recordedAccounts(concept, prior))) {
		return nil
	}
	ctx = contextWithAccountScopeMemo(ctx, e)
	if goesByPlace(ctx) {
		return e.refuseOutsideOrganization(ctx, next, true)
	}
	if !e.humanContentOperator(ctx) {
		return e.viewerPlacementRefusal(ctx, concept, next)
	}
	if e.ownerKeepsOperatorRecord(ctx, concept) {
		return nil
	}
	allowed := map[string]bool{}
	for _, account := range e.approvedOperatorAccounts(ctx) {
		allowed[account] = true
	}
	for _, account := range next {
		if !allowed[account] {
			return ErrClientAccountNotJoined
		}
	}
	for _, account := range next {
		if !e.contentRoleWrites(ctx, account) {
			return ErrClientAccountViewer
		}
	}
	return nil
}

// RecordedAccountOfRow is the account a row records, read by the engine itself
// and never as the caller: the server's own word, for work it is about to do in
// a person's name when it holds only the row's id. found is false for no such
// row and for a kind that records no account (accountContentConcept); account
// is "" for a row that records none.
//
// IT IS NOT AN Execute, deliberately, and not one as a system actor either. A
// builtin's handler shares the account memo of the request that called it,
// that memo holds ONE resolved scope (accountScopeFromContext), and a system
// actor resolving it first would answer the caller's later reads with every
// account. So the newest version of the row is read with the package's own row
// reader (AccountRowHeads) in a read-only transaction, under no actor: no row
// admission, no request memo, no result cache, and no read site of its own.
// Both spellings of the id are read and the newer head wins, as the move act
// resolves one row (newestRowOf). Nothing of the row but its bare accountId
// leaves this function.
func (e *MemQLEngine) RecordedAccountOfRow(ctx context.Context, concept, id string) (account string, found bool, err error) {
	concept = strings.TrimSpace(concept)
	bare := BareShortId(strings.TrimSpace(id))
	if bare == "" || !accountContentConcept(concept) {
		return "", false, nil
	}
	db := e.database()
	if db == nil {
		return "", false, errors.New("client boundary: the row store is not available, so the account a row records cannot be read")
	}
	var newest time.Time
	err = db.RunInTx(ctx, &sql.TxOptions{ReadOnly: true}, func(ctx context.Context, tx bun.Tx) error {
		return AccountRowHeads(ctx, tx.Tx, concept, distinctIds([]string{concept + ":" + bare, bare}), func(head memorynodes.MemoryNode, _ time.Time) error {
			if found && !head.CreatedAt.After(newest) {
				return nil
			}
			var payload map[string]any
			if err := json.Unmarshal(head.Payload, &payload); err != nil {
				return fmt.Errorf("decode %s: %w", head.ID, err)
			}
			account, found, newest = bareAccount(payload[accountField]), true, head.CreatedAt
			return nil
		})
	})
	if err != nil {
		return "", false, fmt.Errorf("client boundary: reading the account %s %s records: %w", concept, bare, err)
	}
	return account, found, nil
}

// PersonMayReadRow answers whether the client boundary would let userID read
// this row if they asked for it themselves. The server asks it before it hands
// one person's row to another: a file shared with somebody, and again each time
// they open it. payload is the row as stored, or as the caller holds it with
// the account the row records: the boundary reads the row's accountId, the list
// its kind's `account=` names and its owner field, so a projection that leaves
// the account out says nothing about the row (RecordedAccountOfRow reads it).
//
// TRUE, READING NOTHING, for a kind the boundary does not cover and for a row
// that records no client account: none at all, or only the primary account.
// The second is the one place this can answer otherwise than a read of the
// person's own would. A judged person whose stored role cannot be read is
// refused even the primary account's rows on such a read
// (approvedOperatorAccounts), but nobody is reading here, and the boundary
// leaves the primary account's rows to their tier: a share of one must not
// come to depend on a read about its recipient.
//
// Where places decide, a kind that says who reads it (RegisterShownBy, RegisterPersonal) is
// asked about every row, whatever account it records, and so is the row's own rule
// (rowAuthzAdmits), as on a read of the person's own. That goes by what is read of the person
// here in any case, and sends no statement of its own.
//
// Otherwise the person is borrowed (auth.ContextWithUserActor), as the server
// acts in a person's name, so the stored role judges them
// (humanContentOperator), and the predicate is asked about the row
// (contentRowAllowed), their own-row arm included, as on a read of theirs. A
// person the boundary does not judge may read it.
//
// Where places decide, whoever has no place is shown a row of no kind.
//
// ASKED ABOUT SOMEBODY WHO IS NOT THE CALLER, it resolves under a memo of its
// own and inherits nothing from the request. The request's memo holds the
// caller's answers, which are no answer about the asked person, and what this
// read would leave on it would outlive the question. An unattended mark holds
// only for the person it was set for, so a mark the caller's work carries
// gives anybody else nothing here.
//
// A READ THAT FAILED answers false with the error: the stored role, or where
// the person is placed, which the tolerant reader answers as "in nothing" and
// only notes (clientAccountRoles), so the reads run under a holder that hears
// it (auth.ContextWithReadFailures). Nobody knows whether the boundary would
// let this person through, and a caller must refuse rather than act on a
// guess.
func (e *MemQLEngine) PersonMayReadRow(ctx context.Context, userID, concept, id string, payload map[string]any) (bool, error) {
	concept = strings.TrimSpace(concept)
	if person := BareShortId(strings.TrimSpace(userID)); person != "" && kindIsOff(auth.ContextWithUserActor(ctx, person), concept) {
		return false, nil
	}
	// A kind that says who reads it is asked about whichever account the row names.
	_, says := readersSaid(concept)
	client := accountContentConcept(concept) && recordsClientAccount(concept, payload)
	if !client && !auth.PlacesDecide() {
		return true, nil
	}
	person := BareShortId(strings.TrimSpace(userID))
	if person == "" {
		return false, errors.New("client boundary: no person was named to ask about")
	}
	if e == nil {
		return false, errors.New("client boundary: there is no engine to ask")
	}
	if !client && !says {
		// Of a kind that says nothing, everybody on the team is shown a row.
		standing, err := e.StandingOf(ctx, person)
		if err != nil {
			return false, fmt.Errorf("client boundary: reading whether %s is on the team: %w", person, err)
		}
		return standing.Place != auth.PlaceNone, nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("client boundary: encoding the %s row %s: %w", concept, BareShortId(id), err)
	}
	asked, failures := auth.ContextWithReadFailures(auth.ContextWithUserActor(ctx, person))
	asked = context.WithValue(asked, accountScopeMemoKey{}, &accountScopeMemo{engine: e})
	// A role test's session keeps its persona when it borrows anybody else
	// (auth.ContextWithUserActor), so the actor here would not be the person
	// asked about, and its answer would be the persona's.
	if ac, _ := auth.AccessFromContext(asked); ac == nil || BareShortId(ac.UserId) != person {
		return false, fmt.Errorf("client boundary: %s cannot be asked about from this context", person)
	}
	if !goesByPlace(asked) && !e.humanContentOperator(asked) {
		return true, nil
	}
	role, _, err := e.contentIdentityRole(asked, person)
	if err != nil {
		return false, fmt.Errorf("client boundary: reading the role of %s: %w", person, err)
	}
	allowed := !client || contentRowAllowed(asked, concept, id, raw)
	if saysWhoReads(asked, concept) {
		// The rule asks for the role that the person has themselves: a borrowed one is no Owner's.
		themselves := auth.ContextWithAccess(asked, &auth.AccessContext{UserId: person, Role: role})
		allowed = allowed && rowAuthzAdmits(contextWithRankScopeMemo(themselves, e), concept, id, raw) == rowAuthzAdmit
	}
	if err := failures.Err(); err != nil {
		return false, fmt.Errorf("client boundary: reading where %s is placed: %w", person, err)
	}
	return allowed, nil
}

// recordsClientAccount reports whether a row records an account other than the
// primary one, by the predicate's own reading of it (recordedAccounts).
func recordsClientAccount(concept string, row map[string]any) bool {
	for _, account := range recordedAccounts(concept, row) {
		if account != primaryAccountBareId() {
			return true
		}
	}
	return false
}

// clientBoundaryFingerprint identifies the boundary's answer for the result
// cache: "" for a caller the boundary does not judge, whose keys therefore
// carry nothing of it, and otherwise a digest of the person, each allowed
// account with the role held in it, and the unattended mark.
//
// The actor alone is not enough in a key. Being added to a client account, or
// removed from one, changes what a person may read without changing who they
// are and without writing the kind being read, so a key built from the actor
// would serve the answer resolved before the change for the rest of the TTL.
// The role is in it because the write rules read it, and the mark because a
// marked and an unmarked call of one person answer differently.
//
// The person is entered bare: both spellings of an id are one person with one
// allowed set.
//
// WHETHER THEY ACT IN THE OWNER ROLE BY THEIR STORED ROLE is entered too
// (primaryOwnerActs), because it decides every read of an operator record of a
// client account (client_boundary_cluster_owner.go) and neither the person, the
// accounts nor the role on the context says it: an owner demoted while their
// session still says owner keeps the same id, the same places and the same
// `actor:` term, and without this entry they would be served, until it expired,
// a client's operator record read while they were the owner. It is entered on
// every plan of such a person, as the rest of this term is: an expansion or an
// unbound read reaches an operator record whatever kind the plan names. No
// account role is the word "stored", so the entry cannot collide with an
// account's "<account>=<role>".
func (e *MemQLEngine) clientBoundaryFingerprint(ctx context.Context) string {
	// The actor's one answer for the request, the one its predicates were
	// lowered from (judgedActorKey): a key built from an answer worked out
	// again could name another set than the rows it is stored with.
	allowed, judged := e.allowedSetFor(ctx)
	if !judged {
		return ""
	}
	ac, _ := auth.AccessFromContext(ctx)
	entries := map[string]struct{}{}
	for _, account := range allowed.accounts {
		if account == primaryAccountBareId() {
			entries[account+"="+string(allowed.primary.role)] = struct{}{}
			continue
		}
		entries[account+"="+string(allowed.roles[account])] = struct{}{}
	}
	// An account allowed only by the mark has no role to enter; the mark's own
	// entry is what names it.
	if account, marked := auth.UnattendedAccountFromContext(ctx); marked {
		entries["unattended="+account] = struct{}{}
	}
	if e.primaryOwnerActs(ctx) {
		entries["ownerRole=stored"] = struct{}{}
	}
	return fingerprintAccountSet(BareShortId(ac.UserId), entries)
}

// InClientAccount is the role a client account gave a person, "" for not in
// it. The primary account and no account answer "": the primary account keeps
// its cluster-role meaning and is never a place. For integrations and the
// identity component, which must ask the engine and never re-derive the rule.
//
// It says what the rows say of whoever is named. What the caller's own place
// opens is asked with OrganizationCapable, MayManageClientAccount or
// AccountBulkAccess, which go by what counts of it on the call
// (callerAccountRoles).
//
// A FAILED READ ANSWERS "" ("not in it"). This reads through the tolerant
// reader, clientAccountRoles, which notes a failure and answers an empty set.
// That is right for a caller that only GIVES on presence. A caller that
// decides on ABSENCE (somebody in no client account may be managed, granted
// or exported) must ask the checked reader, readClientAccountRoles, which
// returns the failure, as MayManageClientPerson does.
func (e *MemQLEngine) InClientAccount(ctx context.Context, userID, accountID string) auth.AccountRole {
	account := BareShortId(strings.TrimSpace(accountID))
	if account == "" || account == primaryAccountBareId() {
		return ""
	}
	return e.clientAccountRoles(ctx, userID)[account]
}

// ClientBoundaryJudges reports whether the client boundary judges the actor on
// ctx: a person whose role is unscoped at admin rank or above
// (humanContentOperator, the one test of it). For integrations, which must ask
// the engine and never re-derive the rule: a rule of theirs that only narrows
// what primary staff reach asks this first and leaves everybody else's answer
// alone. Memoised for the request like every other ask of the test.
func (e *MemQLEngine) ClientBoundaryJudges(ctx context.Context) bool {
	if goesByPlace(ctx) {
		return !isTheOwner(ctx)
	}
	return e.humanContentOperator(ctx)
}

// MayManageClientAccount reports whether the caller may decide about an account's
// people and groups: an invitation into a client account's groups, a grant to one of
// its groups, and of the primary account its own record.
//
// A caller the boundary does not judge is answered true: the rules that
// already bind them decide, and this adds nothing. So are no account, and the
// primary account while it has no owner of its own, which are nobody's but the
// instance's. A judged person needs the role the account gave them, as it counts on
// the call (callerAccountRoles), to be Admin or above.
//
// FALSE AFTER A FAILED READ says nothing of who manages the account, and the
// failure is noted (auth.NoteReadFailure). So a caller that refuses on false
// listens for it (auth.ContextHearingReadFailures) and says that it could not
// be read.
func (e *MemQLEngine) MayManageClientAccount(ctx context.Context, accountID string) bool {
	if goesByPlace(ctx) {
		return e.placeManages(ctx, accountID)
	}
	account := BareShortId(strings.TrimSpace(accountID))
	if account == "" || !e.humanContentOperator(ctx) {
		return true
	}
	places, primary, _ := e.callerAccountRoles(ctx)
	place := places[account]
	if account == primaryAccountBareId() {
		if !primary.split {
			return true
		}
		place = primary.role
	}
	return auth.AccountRoleRank(place) >= auth.AccountRoleRank(auth.AccountAdmin)
}

// AccountBulkAccess reports whether the caller may handle account's rows in
// bulk: count them (the inventory and the status's totals), list them, move or
// place them and export them (the export calls and the download). A handler
// asks it before it reads anything, and MoveAccountRows asks it again under
// accountAuthorityLock, for the destination and for each row's own account
// (account_move.go).
//
// THESE TOOLS READ AN ACCOUNT WHOLE: every kind of row, straight from storage,
// with no per-row admission. The part (`execute app:accounts/...`) opens the
// tool and says nothing about which account. So being in the account is not
// enough here, as it is for MayAccessAccountContent, whose rows the tier, the
// apps and the role then cut for a Viewer. Handling everything an account holds
// is its Owner's and its Developers':
//
//   - "" and anything that is not an account id: false.
//   - The primary account while it has no owner of its own: true. Who may
//     handle it is the part's question then. With one, whoever holds the part
//     also needs a place there that the organization gave them, and a higher
//     one than a Viewer's: these tools change what a Viewer only reads, and
//     show an operator whom nobody there took in what they are not to read.
//   - The cluster acting for itself (AccessContext.Synthetic): true. Work the
//     cluster does through these tools is its own and is not refused.
//   - An organization operator the boundary does not judge
//     (unjudgedOrganizationOperator: the operator credential, the local
//     development shim, the server's own owner-role actors): true, as
//     MayAccessAccountContent answers them. The operator credential stays
//     outside the boundary, and these tools are no exception.
//   - Anybody else: a person whose role in the account is Owner or Developer.
//     THE SAME FOR EVERY PERSON, judged by the boundary or not: the tools hand
//     over every kind of row with no per-row admission, which no other role
//     in an account is given, so a client's own Admin is refused like primary
//     staff the account placed as one. A primary person's own operator
//     session is judged and takes this rule, not the one above. With a badge
//     it is the role that counts on the call: a Developer's at a developer's
//     terminal, and at none an Owner's.
//
// The role is read where the request already holds it: a judged person's from
// their allowed set (allowedSetFor), the one answer the request's predicates and
// cache key also read, and anybody else's from callerAccountRoles. Each is
// memoised on the request's memo when one is installed (Execute installs one),
// so the asks made on one memo read the person's places once: a handler's and
// the move's first. The move's asks under the authority lock use a memo of
// their own (moveAccountRows says why), and the download route, which runs
// outside Execute, reads them at each ask. A read that failed answers no role,
// and so false: the allowed set of a person whose stored role could not be
// read is empty, and callerAccountRoles answers a failure as in nothing.
//
// Read from rows on every request and never from memory one node holds, so a
// person an account removed on one replica is refused at their next request to
// any other.
func (e *MemQLEngine) AccountBulkAccess(ctx context.Context, account string) bool {
	bare, err := BareAccountID(account)
	if err != nil {
		return false
	}
	primary := bare == primaryAccountBareId()
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil {
		return primary
	}
	if ac.Synthetic {
		return true
	}
	if goesByPlace(ctx) {
		return isTheOwner(ctx)
	}
	if e == nil || !actorIsAPerson(ac) {
		return primary
	}
	if e.unjudgedOrganizationOperator(ctx) {
		return true
	}
	set, judged := e.allowedSetFor(ctx)
	place := set.primary.role
	if !judged {
		set.roles, set.primary, _ = e.callerAccountRoles(ctx)
		place = set.primary.written
	}
	if primary {
		return !set.primary.split || auth.AccountRoleRank(place) >= auth.AccountRoleRank(auth.AccountMember)
	}
	role := set.roles[bare]
	return role == auth.AccountOwner || role == auth.AccountDeveloper
}

// MayManageClientPerson reports whether the caller may act on a person as
// that person's manager: mint a sign-in credential for them, grant to them.
//
// A caller the boundary does not judge is answered true, as above. For a
// judged caller the target decides:
//
//   - a blank target names nobody: false. Read as an id it would match no
//     row, and that is the answer "in no client account" below, which lets
//     the caller through;
//   - primary staff are not a client's people, whichever client accounts they
//     are in: true;
//   - somebody in no client account belongs to none: true;
//   - anybody else is a client's person, and the caller must be in EVERY
//     client account they are in, at Admin or above and strictly above the
//     role the target holds there. One account the caller is not a manager of
//     is enough to refuse: a credential minted for the person opens that
//     account too.
//
// Of the caller it is the role that counts on the call (callerAccountRoles), of
// the target what the rows say.
//
// Somebody who is suspended is answered for as when they were active. They are
// still in the accounts that placed them, and what they were given reaches them
// again when the suspension is lifted.
//
// A FAILED READ ANSWERS FALSE WITH THE ERROR, never "in no client account".
// The tolerant reader (clientAccountRoles) answers an empty set when a read
// fails, which here would say the target belongs to nobody and let the caller
// through. So who is in what is read here with its failure returned, outside
// the request memo, whose answer may rest on a failure nobody heard.
//
// Nor is it said that the caller is no manager. Somebody whose own role could not
// be read is judged (humanContentOperator), so the failure behind that answer is
// returned as well, also where an earlier question of the request met it.
func (e *MemQLEngine) MayManageClientPerson(ctx context.Context, targetUserID string) (bool, error) {
	if goesByPlace(ctx) {
		return true, nil // the rank of their places is asked, and no other account
	}
	asking, failures := auth.ContextHearingReadFailures(ctx)
	judged := e.humanContentOperator(asking)
	if err := failures.Err(); err != nil {
		return false, err
	}
	if !judged {
		return true, nil
	}
	target := BareShortId(strings.TrimSpace(targetUserID))
	if target == "" {
		return false, nil
	}
	role, found, err := e.contentIdentityRole(ctx, target)
	if err == nil && !found {
		role, found, err = e.storedRoleOf(ctx, target, true)
	}
	if err != nil {
		return false, err
	}
	if found && auth.IsClusterOperator(role) {
		return true, nil
	}
	theirs, err := e.readAccountRoles(ctx, target, nil, true)
	if err != nil {
		return false, err
	}
	if len(theirs) == 0 {
		return true, nil
	}
	mine, err := e.readCallerAccountRoles(ctx)
	if err != nil {
		return false, err
	}
	for account, held := range theirs {
		own := auth.AccountRoleRank(mine[account])
		if own < auth.AccountRoleRank(auth.AccountAdmin) || own <= auth.AccountRoleRank(held) {
			return false, nil
		}
	}
	return true, nil
}
