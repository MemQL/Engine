package memql

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// rowauthz_undeclared_gate_test.go -- the ratchet over the query constructs
// whose concept declares no `@rowAuthz` tier, each entry with its reason.
//
// # THE LIST BELOW MAY ONLY SHRINK
//
// `@rowAuthz` makes a concept DECLARE who may see its rows, and the
// owner-stamping gate and enforcement reach only the concepts that declare
// one. Everything else is not "safe" and not "unchanged"; it is unmeasured.
//
// That undeclared population is where the credential surface lives:
// `authSessionByRefreshTokenHash`, `activeUsers`, `patIdentityByKeyHash`. The
// coverage is inverted against risk, and a boot-time warning over it is not a
// signal: it says the same thing on every boot, which makes it wallpaper.
//
// So the debt is enumerated, and the gate fails in BOTH directions:
//
//   - ADDING an entry means a new query was written over a concept that
//     still declares nothing. That is new debt on the exact surface this
//     gate exists to close. Declare a tier on the concept instead; if an
//     entry is genuinely unavoidable it must carry its own reason, which is
//     what makes it visibly different from the seed.
//   - REMOVING an entry is the point of the file, and happens by
//     declaring a tier on the concept (or by deleting the query). The
//     gate then fails until the entry is deleted, because a stale entry
//     silently suppresses that construct forever: a stale exemption is as
//     bad as a missing gate.
//
// # THIS FILE DECLARES A TIER ON NOTHING
//
// Deliberately, and it is not an oversight to be tidied up later. Each
// identity entry below is a real authorization judgment -- `activeUsers`
// is not obviously owner-scoped, and several of these reads are
// legitimately cross-user admin reads. Burying dozens of security decisions
// inside a tooling change is precisely the outcome this gate exists to make
// impossible to do quietly.
//
// # WHY IT DERIVES FROM THE LOADED REGISTRY
//
// The population is read off the loaded FunctionRegistry and the loaded
// concept registry, never off a scan of the .memql source, so the list is
// a pin on the tree rather than a second hand-maintained copy of it. A
// source scanner would have to re-derive which construct binds which
// concept and whether that concept's `@rowAuthz` survived the parse; the
// loader already carries the outcome.

// undeclaredGrandfatherReason is what every seed entry carries.
//
// It says "population, not triage" because the set was enumerated in one
// pass and no single entry on it was individually judged. A per-entry
// fiction ("admin read, intentional") would record a claim nobody actually
// made. The shared marker also makes a NEW entry visibly different at a
// glance -- a new one has to carry its own reason.
const undeclaredGrandfatherReason = "seed -- grandfathered as a population, not individually triaged"

// undeclaredSelfScopedReason covers the two per-user credential lists that
// filter on the caller rather than on a caller-supplied id.
//
// They are on this list, and they deliberately do NOT carry the grandfather
// marker, because they are not grandfathered -- each carries its own reason,
// which is exactly the distinction the marker exists to make visible.
//
// Being listed here does not mean they are unscoped. Both filter on
// `userId==actor.userId`, so they are strictly narrower than a
// `userId==args.userId` filter. What keeps them on the list is the concept:
// `v1:identity:identity` declares no `@rowAuthz` tier, so the engine measures
// nothing about them and this gate's whole point is that unmeasured is not
// the same as safe.
//
// Declaring the tier is NOT this file's job: each identity declaration is its
// own authorization judgment, and burying them inside a tooling change is the
// outcome this gate exists to prevent.
const undeclaredSelfScopedReason = "self-scoped on actor.userId; v1:identity:identity declares no tier"

// undeclaredAccountTokenReason covers the two account-token reads.
//
// Same shape as the self-scoped pair above, and listed for the same single
// reason: `v1:identity:identity` declares no `@rowAuthz` tier, so the engine
// measures nothing about a read over it. Both queries carry their own
// predicates and neither is an open read -- but a per-query predicate is
// precisely the author-enforced thing the tier exists to stop depending on,
// and the next query over this concept starts from zero again.
//
// The tier cannot simply be declared: the credential-read inventory
// (identity_credential_rowauthz_inventory_test.go) classifies every read of
// the credential concept, including the ones that run BEFORE an actor is
// resolved (magic-link verification, PAT/service-account/node token
// checks), and enforceRowAuthzOnPlan gives no cluster-owner escape, so a
// wrong tier on this concept fails auth cluster-wide rather than leaking.
const undeclaredAccountTokenReason = "account-token reads; v1:identity:identity declares no tier"

// undeclaredNodeTokenAdminReason covers nodeTokenIdentitiesAdmin, the
// client-reachable operator listing of node credentials.
//
// It carries its own reason rather than the grandfather marker, for the same
// reason as the two pairs above.
//
// Why it exists at all: `nodeTokenIdentities` is `@serverOnly` and so answers
// a browser caller with a refusal. Opening it to clients would widen a
// `@serverOnly` read to every caller, so this is a sibling that is
// client-reachable but role-gated.
//
// What narrows it is `requiresOwnerOrAdmin` as a top-level conjunct, evaluated
// in-process against the auth envelope -- the same gate userById carries.
// `actor.userId` is NOT the alternative: a node_token row's `userId` is the
// synthetic bootstrap user rather than any reader, so an owner tier would
// return a confidently empty answer to the very admin the surface is for. It
// also projects the credential-free `nodeTokenSummary` shape, so `keyHash`
// never leaves the engine.
//
// It is on this list anyway, and that is the point the sibling reasons make:
// a per-query predicate is exactly the author-enforced thing the tier exists to
// stop depending on, and `v1:identity:identity` declares no tier.

const undeclaredNodeTokenAdminReason = "role-gated node-credential listing reachable from a client; v1:identity:identity declares no tier"

// undeclaredSeedSweepReason covers usersForSeedSweep, which gives the startup
// per-user seed sweep a COMPLETE user set instead of activeUsers' newest-50
// page.
//
// It is on this list and deliberately does not carry the grandfather marker:
// it carries its own reason, which is the distinction the marker exists to
// draw.
//
// Being listed here is not a claim that it is unscoped debt of the usual kind.
// It cannot be caller-scoped at all -- it runs under the seed materializer's
// system actor at boot, where there is no requesting user for actor.userId to
// name, and a filter naming one would evaluate against an empty actor and
// sweep nobody (the same circularity that keeps activeUsers @serverOnly rather
// than self-scoped). What keeps it here is the concept: v1:identity:user
// declares no `@rowAuthz` tier, so the engine measures nothing about it, and
// unmeasured is not the same as safe. Its projection is userIdRef -- row.id
// alone, no @pii field -- which bounds the exposure but does not measure it.
const undeclaredSeedSweepReason = "system-actor startup sweep, uncaller-scopable by construction; v1:identity:user declares no tier"

// undeclaredLegalAcceptanceReason covers userLegalAcceptanceById, the read of
// a person's legal-acceptance record.
//
// Like usersForSeedSweep it cannot be caller-scoped: the identity service reads
// it while minting a session, inside the request that is still authenticating
// the person, so there is no actor.userId to filter on yet -- the circularity
// userByIdSystem has. The handler scopes it to the session's subject instead,
// @serverOnly keeps it off the wire, and its shape (userLegalAcceptance:
// row.id, legalAcceptance, row.createdAt) carries none of userFull's directory
// fields. That bounds the exposure; the concept still measures nothing, which
// is why it is listed.
const undeclaredLegalAcceptanceReason = "pre-actor legal-acceptance read at sign-in, @serverOnly and scoped by the handler to the session's subject; v1:identity:user declares no tier"

// undeclaredPasskeyReason covers the two reads over the WebAuthn passkey
// variant.
//
// They carry their own reason rather than the grandfather marker, for the
// same reason as the pairs above.
//
// `oidcIdentityBySubject` joins them for the same reason and is
// the plainest pre-actor case of the three: it runs INSIDE the OIDC callback,
// between verifying an id token and deciding whether the person it names may be
// admitted at all -- so there is not merely no AccessContext, there is not yet a
// decision that this person has an account here. The row it returns holds no
// secret: the `oidc` variant stores the provider's assertion, not a credential.
//
// They are two different shapes and both end up here for the one reason the
// whole list exists: `v1:identity:identity` declares no `@rowAuthz` tier.
// `passkeysForSelf` filters `userId==actor.userId`, so it is the same
// self-scoped shape as `badgesForSelf`. `passkeyByCredentialId` is pre-actor
// in the strongest sense on this list -- at login a discoverable
// assertion arrives with no user hint and no authenticated caller, so there is
// no `actor.userId` in existence for a tier to compare against, let alone a
// correct one. Both are classified in the credential-read inventory.
const undeclaredPasskeyReason = "passkey reads (one self-scoped, one pre-actor); v1:identity:identity declares no tier"

const undeclaredOidcReason = "upstream-provider link lookup, pre-actor: it runs inside the OIDC callback before this person is known to have an account here, so there is no actor.userId to compare against; v1:identity:identity declares no tier"

// undeclaredDeviceCodeReason covers the two reads over
// `v1:identity:deviceCode`, the RFC 8628 device-authorization row.
//
// They carry their own reason rather than the grandfather marker, for the
// same reason as the entries above.
//
// Why a tier could not simply be declared, and this is a property of the
// grant rather than a deferral:
//
//   - `deviceCodeByDeviceCodeHash` is a PRE-ACTOR read in the same sense as
//     the `*ByKeyHash` credential lookups. The polling device holds no
//     session -- getting one is the entire point of the flow -- so there is
//     no `actor.userId` for an owner tier to compare against, and
//     `enforceRowAuthzOnPlan` has no read-side escape. An owner tier here
//     would AND `approvedByUserId == ""` into every poll and the grant would
//     never complete.
//   - `deviceCodeByUserCodeHash` DOES run for a signed-in human, and is
//     still not owner-scopable: the row is minted by a device with no user
//     attached, so `approvedByUserId` is empty at exactly the moment the
//     verification step has to find it. The field names the eventual
//     approver, not a pre-existing owner -- the same "the field is not an
//     ownership claim" finding the credential-read inventory records for
//     the credential concept.
//
// What bounds the two reads instead is the credential itself: each is a
// lookup by the SHA-256 digest of an unguessable secret (a 256-bit
// device_code, a ~50-bit user_code), returning at most one row, behind a
// per-IP limiter on both entry points. That is the same shape as the
// `*ByKeyHash` lookups, and it is a bound, not a measurement -- which is
// why the entries are here.
const undeclaredDeviceCodeReason = "device-grant credential lookups; the polling read is pre-actor and approvedByUserId is empty when the verification read runs, so no owner tier fits"

// undeclaredEnrolmentReason covers enrolmentTokenByHash, the enrolment
// redeem lookup.
//
// It carries its own reason rather than the grandfather marker, for the same
// reason as the entries above.
//
// It is on this list because it CANNOT be caller-scoped, not because nobody
// got around to scoping it. The enrolment token exists precisely so that a
// person with NO credential can obtain their first one -- the token IS the
// credential, and the read that validates it runs before any actor exists. An
// owner tier on v1:identity:enrolmentToken would compare the row's userId
// against an empty actor.userId and return nothing, turning every redeem into
// a confident "invalid link"; enforceRowAuthzOnPlan has no cluster-owner
// escape on the read path, so a wrong tier here fails the flow closed rather
// than leaking. The same circularity keeps magicLinkRequest's lookups
// untiered.
//
// What bounds it instead is arithmetic rather than authorship: the filter is
// equality on a SHA-256 digest of 32 CSPRNG bytes, so the read resolves to at
// most one row and only for a caller who already holds the plaintext.
const undeclaredEnrolmentReason = "enrolment redeem lookup; pre-actor by construction (the token IS the credential), so no owner tier can be compared against"

// undeclaredMagicLinkByIdReason covers the by-id read the device-bound
// magic-link flow makes.
//
// v1:identity:magicLinkRequest CANNOT declare a tier, for the reason its two
// other reads are grandfathered under and one more that is specific to it.
// The pre-actor argument first: every read of this row happens BEFORE anyone is
// authenticated -- the poll and the finish are STEPS OF SIGNING IN, not things
// a signed-in person does -- so an owner tier would compare the row against
// actor.userId == "" and match nothing, turning every sign-in into a silent
// "invalid". The additional one: the row has no user pointer to scope BY. A
// magic-link request names an EMAIL ADDRESS, and on a first-time registration
// no v1:identity:user exists for it until the link is consumed, so there is no
// field an owner tier could name even in principle.
//
// What authorizes the read instead is the memql_ml binding cookie, compared
// against the row's bindingHash in Go before the handler acts on anything --
// and the query carries @serverOnly, so it is not reachable from the wire at
// all.

// undeclaredSelfSessionsReason covers the self-service sessions read.
//
// THE CONSTRUCT IS ALREADY CALLER-SCOPED -- it filters userId==actor.userId
// and takes no argument at all, so there is no way to point it at another
// person. What is missing is a tier on the CONCEPT, and v1:identity:authSession
// cannot carry one: three of its reads are PRE-ACTOR by construction. The check
// that a verified session still stands reads it by id on every request
// (authSessionByIdSystem), logout reads it by the first-party cookie's hash
// (authSessionByTokenHash), and rotation by the refresh token's
// (authSessionByRefreshTokenHash). An owner tier would AND
// userId==actor.userId into lookups that run before there is an actor, so
// every authenticated request would fail to find its own session. It is the
// same shape as v1:identity:identity, one concept over.
//
// The right fix is a read-path escape mirroring rowAuthzWriteEscape, so the
// pre-actor reads survive injection. Until that exists, this construct's own
// filter is the enforcement, and it is a stronger one than most entries here
// can claim.
const undeclaredSelfSessionsReason = "self-scoped by its own filter (userId==actor.userId, no arguments); the CONCEPT cannot carry a tier because the session reads that run before a request has an actor (authSessionByIdSystem on every verified request, authSessionByTokenHash at logout) could not pass one"

// undeclaredSessionsForSubjectAdminReason covers the operator read that shows
// how many sessions a person currently has.
//
// The CONCEPT still cannot carry a tier, for the reason already written on
// undeclaredSelfSessionsReason: the session is read BEFORE the request has
// an actor (authSessionByIdSystem, on every verified request), so an owner tier
// would compare every session against actor.userId == "" and match nothing --
// every request in the cluster would fail to authenticate. Declaring a tier to
// satisfy this gate would break the thing the gate is protecting.
//
// So the query gates ITSELF, and it is a separate query from
// authSessionsForSelfIncludingRevoked precisely because of that. Its sibling
// is a SERVER read -- two Go callers in the revoke handlers, scoped to the
// caller with no argument at all. This one is reached from a browser with an
// id the reader clicked, so it takes requiresOwnerOrAdmin as a top-level
// conjunct and projects authSessionAdminSummary, which has no token digests in
// it at all.

// undeclaredOwnSessionsReason covers the read behind the two revoke handlers.
//
// It takes no argument at all and filters `subject` on the caller's own id (in
// both spellings a row stores it in), so there is nothing to enumerate: the
// caller IS the scope.
//
// The CONCEPT still cannot carry a tier (see undeclaredSelfSessionsReason: the
// session reads that run before a request has an actor), and @serverOnly is
// unreachable because both callers live in component/grpc, which may never
// stamp internal origin. Caller-scoping is what closes this one without
// depending on either.
const undeclaredOwnSessionsReason = "caller-scoped with no argument (subject is actor.userId, either spelling), so there is nothing to enumerate; the concept cannot carry a tier because the session reads that run before a request has an actor (authSessionByIdSystem, authSessionByTokenHash) could not pass one, and @serverOnly is unreachable from component/grpc"

const undeclaredSessionsForSubjectAdminReason = "owner/admin operator read of another person's sessions; the concept cannot carry a tier because the session reads that run before a request has an actor (authSessionByIdSystem, authSessionByTokenHash) could not pass one, so this query gates itself with requiresOwnerOrAdmin and projects a hash-free shape"

// undeclaredSessionStandingReason covers authSessionByIdSystem, the read behind
// the check that a verified session still stands.
//
// It reads the session by its id, which is in every token of the session. A
// lookup keyed on the bearer's hash would find a session for its FIRST token
// only, since the row holds that token's hash: every refreshed token would
// match no row and a revoked session would keep working.
//
// The CONCEPT still cannot carry a tier, for the reason recorded on
// undeclaredSelfSessionsReason, and this read is the purest case of it: it
// runs before the request has an actor at all. An owner tier would compare
// every session against actor.userId == "" and match nothing, and every
// request in the cluster would be refused.
//
// What bounds it instead: @serverOnly, so a client-origin call is refused by
// name and it never reaches the generated SDK; and its one caller, the
// identity store, stamps internal origin for this read alone.
const undeclaredSessionStandingReason = "session standing check -- pre-actor by construction: the by-id session read every node makes while deciding whether a request has an identity; @serverOnly, called only by the identity store; a by-bearer-hash lookup would find a session for its first token only"

// undeclaredSessionLimitReason covers liveAuthSessionsForClientSystem, the
// count behind a registered client's session limit.
//
// It runs while a token grant decides whether to issue a session, before the
// request has an actor: the person whose live sessions it counts is the one
// signing in, and the session the count decides is the one that would give
// them an identity. The CONCEPT cannot carry a tier, for the reason recorded
// on undeclaredSelfSessionsReason.
//
// What bounds it instead: @serverOnly, so a client-origin call is refused by
// name and it never reaches the generated SDK; and its one caller, the
// identity store, stamps internal origin for this read alone.
const undeclaredSessionLimitReason = "session limit count -- pre-actor by construction: the count of one registered client's live sessions of one person that a token grant makes before it issues a session; @serverOnly, called only by the identity store"

const undeclaredMagicLinkByIdReason = "device-bound flow's by-id read; pre-actor by construction AND the row names an email rather than a user, so no owner field exists to compare; @serverOnly, authorized by the binding cookie in Go"

// undeclaredPendingAccessRequestReason covers the identity store's read of an
// address's pending access request, which lets a person who tries again while
// waiting reuse their request instead of filing another. It is listed for the
// same two reasons as the device-bound flow's read above: it runs before any
// actor exists, because the person waiting has no account, and the row names
// an email rather than a user, so no owner field exists to compare.
// @serverOnly; the store asks it under internal origin and matches the
// address exactly in Go.
const undeclaredPendingAccessRequestReason = "the store's pending-request read before it files a waiting person; pre-actor by construction AND the row names an email rather than a user, so no owner field exists to compare; @serverOnly"

// undeclaredInvitationReason covers the administrative read of pending user
// invitations.
//
// The concept CANNOT declare a tier, for the reason it shares with
// enrolmentToken: the redeem lookup (invitationByTokenHash) is PRE-ACTOR. The
// token IS the credential, so at lookup time no authenticated caller exists,
// an owner tier would compare the row against actor.userId == "" and match
// nothing, and every redeem would turn into a silent "invalid". Declaring a
// tier to satisfy this gate would break the flow the gate is protecting.
//
// The read itself is NOT unguarded. pendingUserInvitations carries
// requiresOwnerOrAdmin as a top-level conjunct in its own filter, so the engine
// empties it for a caller below the floor -- the same shape the other
// administrative reads take, and the reason they are written that way rather
// than as a concept browse.
const undeclaredInvitationReason = "owner/admin read; the concept cannot carry a tier because its redeem lookup is pre-actor (see undeclaredEnrolmentReason), and this query gates itself with requiresOwnerOrAdmin instead"

// undeclaredUserInvitationReason covers the kind="user" half of the redeem
// lookup, separate from invitationByTokenHash.
//
// It is the same read as its guest twin, on the same concept, and it takes the
// same pre-actor argument undeclaredInvitationReason spells out: the token
// IS the credential, so at lookup time no authenticated caller exists, an owner
// tier would compare the row against actor.userId == "" and match nothing, and
// every redeem would turn into a silent "invalid". Declaring a tier to satisfy
// this gate would break the flow the gate protects.
//
// The split is about which rows come back, not who may ask.
// invitationByTokenHash filters kind=="guest", so a user invitation has its
// own lookup: a second door rather than a widened one, because widening a
// credential lookup so a user invitation can return through the guest path
// makes every caller responsible for a privilege boundary the filter holds.
//
// It carries its own constant rather than the grandfather marker. This
// population only shrinks, and an entry outside the seed has to say why it is
// here rather than inheriting a reason that means "nobody has looked at this
// one yet".

// undeclaredInvitationRollupReason covers invitationsForAccount, an account's
// guest-invitation rollup. Same concept and same posture as
// pendingUserInvitations: the read is NOT unguarded, it carries
// `requiresOwnerOrAdmin` as a top-level conjunct, which is the spec that IS the
// authorization on this concept while it declares no tier. It is listed rather
// than exempted because the tier question belongs to v1:identity:invitation --
// an account is a record with no read effect, so the rollup narrows nothing
// that the admin gate was not already deciding.
const undeclaredInvitationRollupReason = "an account's guest-invitation rollup; carries requiresOwnerOrAdmin as a top-level conjunct, the same gate pendingUserInvitations relies on while v1:identity:invitation declares no tier"

const undeclaredUserInvitationReason = "the kind=\"user\" half of the redeem lookup, separate from invitationByTokenHash; pre-actor by construction for the reason undeclaredInvitationReason records, so a tier on the concept would turn every redeem into a silent invalid"

// undeclaredRecoveryKeyReason covers the two reads of the owner recovery key.
//
// It is deliberately the SAME argument as undeclaredEnrolmentReason above,
// because it is the same situation one step further out. An enrolment token
// exists so a person with no credential can obtain their first one; a recovery
// key exists so a cluster OWNER who has lost every sign-in route can obtain
// another. In both cases the presented secret IS the credential and the read
// that validates it runs before any actor exists, so `actor.userId` is the
// empty string at lookup time and an owner tier would compare the row's userId
// against "" and match nothing.
//
// WHAT THAT FAILURE LOOKS LIKE IS WHY IT IS WORTH RESTATING. It is not an
// authorization error anybody would notice: every redemption would simply
// report "invalid", indistinguishable from a typo. A break-glass credential
// that has quietly never worked is only discovered on the one day it is needed,
// so the cost of getting this wrong is paid entirely at the worst moment.
//
// `activeRecoveryKeys` is here for the sibling reason: its caller is the
// identity node's own first-boot mint invariant, running under the
// system actor in the same pre-actor window as activeUsers and
// signInIdentitiesForUser. A self-scoped filter would report every cluster as
// having no recovery key and the invariant would mint a duplicate on every
// boot -- which the advisory lock would then be preventing for the wrong
// reason.
//
// Both ALSO carry @serverOnly, which is a second and narrower statement: no
// client belongs on this surface at all, so neither appears in the generated
// SDK. That does not discharge the tier debt, and the entries are here rather
// than relying on the gate's serverOnly short-circuit so the position is
// stated.
const undeclaredRecoveryKeyReason = "owner break-glass recovery-key reads; the redeem lookup is pre-actor (the key IS the credential) and the mint invariant runs under the system actor at boot, so no owner tier can be compared against"

// undeclaredSignInRoutesReason covers signInIdentitiesForSelf, read when a
// person manages their own passkeys.
//
// `signInIdentitiesForSelf` filters `userId==actor.userId`, so it is the same
// self-scoped shape as `passkeysForSelf` and `badgesForSelf` and lands here
// for the same single reason the whole list exists: `v1:identity:identity`
// declares no `@rowAuthz` tier.
//
// It is worth naming what the read is FOR, because it is the one read on this
// list whose purpose is to protect the user rather than to serve them: before
// a passkey is revoked it counts what would remain as a way back in, and a
// read that returned a WIDER set than the caller's own rows would tell
// somebody their account is recoverable on the strength of a stranger's
// credentials. Self-scoping is the correctness property here, not only the
// authorization one.
const undeclaredSignInRoutesReason = "self-scoped sign-in-route count taken before a passkey is revoked; v1:identity:identity declares no tier"

// undeclaredClaimedOwnerReason covers signInIdentitiesForUser.
//
// `signInIdentitiesForUser` is the sibling of the entry above, for a NAMED user
// rather than the caller, and it lands here for the same single reason the whole
// list exists: `v1:identity:identity` declares no `@rowAuthz` tier and CANNOT
// carry an owner one. That is not a backlog note: `userId` names a credential's
// SUBJECT rather than an ownership claim, four reads are pre-actor by
// construction, and the concept is a union of eight credential kinds with
// different subjects. Declaring a tier is blocked by that, not by this
// construct.
//
// WHY IT CANNOT BE THE SELF-SCOPED TWIN, which is the question a reader will ask.
// The caller is Store.HasClaimedOwner, running during identity boot to decide
// whether the cluster's owner has ever authenticated. There is no actor in that
// window -- the same circularity that keeps activeUsers and CountActiveUsers
// server-only -- so `userId==actor.userId` would match zero rows and report every
// claimed cluster as unclaimed, which is the answer that re-sends the owner's
// claim email on every deploy.
//
// What bounds it instead: @serverOnly keeps it off the generated SDK entirely, and
// the sole caller stamps internal origin, which the engine enforces against
// auth.CallOrigin.
const undeclaredClaimedOwnerReason = "pre-actor owner-claim check at identity boot; v1:identity:identity cannot carry a tier"

// undeclaredCORSGrantsReason covers oAuthClientCORSGrants, the read that
// serves identity's CORS allowlist from the rows rather than from a boot-time
// env snapshot.
//
// It carries its own reason rather than the grandfather marker, for the same
// reason the entries above do.
//
// A tier could not simply be declared, and this is a property of the concept
// rather than a deferral. `v1:identity:oauthClient` has NO OWNING USER: a row is
// minted by an unauthenticated stranger at POST /register (RFC 7591 dynamic
// client registration), so there is no field an owner tier could name -- and
// `enforceRowAuthzOnPlan` has no read-side escape, so a wrong tier here fails
// every OAuth flow on the cluster rather than leaking. The other read over this
// concept, `oAuthClientByClientId`, sits on the unauthenticated /oauth/token
// path for the same reason and is grandfathered.
//
// This read is pre-actor in the strongest sense on the list: it runs inside the
// CORS middleware on an OPTIONS PREFLIGHT, which is unauthenticated by
// definition -- the browser sends it before it is willing to send the
// credentialed request. There is no actor.userId in existence at that moment for
// a tier to compare against.
//
// What bounds it instead is its projection: `oauthClientCORSGrant` is the row id,
// the client id and the granted origin list, and nothing else. No redirect URIs,
// no registration metadata. An origin on that list is not a secret -- the CORS
// response header hands it back to the browser that asked -- which is why the
// read stays on the wire while the WRITE that sets it is @serverOnly.
const undeclaredCORSGrantsReason = "the admin-granted CORS allowlist, read on an unauthenticated preflight; v1:identity:oauthClient has no owning user to tier against (rows are minted by strangers at /register)"

// undeclaredEntry is the map's value type, spelled as an alias so the
// literal below keeps its anonymous struct type while the classifier can
// still name the type in a signature.
//
// The value is a struct rather than a bare concept id because both fields
// are load-bearing: the concept id catches a construct silently re-bound to
// a different concept, and the reason is what stops an entry from being
// added with no accounting for why.
type undeclaredEntry = struct {
	concept string
	reason  string
}

// undeclaredRowAuthzConstructs pins every query construct whose bound
// concept declares no `@rowAuthz` tier. Shrink-only -- read the header
// before touching it.
var undeclaredRowAuthzConstructs = map[string]struct {
	concept string
	reason  string
}{
	// v1:cluster:cluster
	"existingCluster": {"v1:cluster:cluster", undeclaredGrandfatherReason},

	// v1:cluster:node
	"clusterNodes":         {"v1:cluster:node", undeclaredGrandfatherReason},
	"nodesForDeployment":   {"v1:cluster:node", undeclaredGrandfatherReason},
	"nodesNotInDeployment": {"v1:cluster:node", undeclaredGrandfatherReason},
	"staleClusterNodes":    {"v1:cluster:node", undeclaredGrandfatherReason},

	// v1:cluster:nodeType
	"clusterNodeTypes": {"v1:cluster:nodeType", undeclaredGrandfatherReason},

	// v1:cluster:spawnEvent
	"clusterSpawnEvents": {"v1:cluster:spawnEvent", undeclaredGrandfatherReason},

	// v1:common:attachment

	// v1:common:media

	// v1:identity:accessRequest
	"accessRequestById":             {"v1:identity:accessRequest", undeclaredGrandfatherReason},
	"expiredPendingAccessRequests":  {"v1:identity:accessRequest", undeclaredGrandfatherReason},
	"pendingAccessRequests":         {"v1:identity:accessRequest", undeclaredGrandfatherReason},
	"pendingAccessRequestsForEmail": {"v1:identity:accessRequest", undeclaredPendingAccessRequestReason},

	// v1:identity:auditEvent is not listed: the concept declares
	// @rowAuthz(clusterOwner). The cluster-wide security log is OWNER-ONLY,
	// because neither an owner tier nor the composite can express "an admin
	// reads all" -- clusterOwner is Role==owner alone, and createAuditEvent
	// writes actorUserId from caller args (correctly: it is empty for an
	// anonymous event).

	// v1:identity:authCode
	"authCodeByCodeHash":       {"v1:identity:authCode", undeclaredGrandfatherReason},
	"expiredConsumedAuthCodes": {"v1:identity:authCode", undeclaredGrandfatherReason},

	// v1:identity:authSession
	"authSessionByPreviousRefreshTokenHash": {"v1:identity:authSession", undeclaredGrandfatherReason},
	"authSessionByIdSystem":                 {"v1:identity:authSession", undeclaredSessionStandingReason},
	"authSessionByRefreshTokenHash":         {"v1:identity:authSession", undeclaredGrandfatherReason},
	"authSessionByTokenHash":                {"v1:identity:authSession", undeclaredGrandfatherReason},
	"authSessionsForSelfIncludingRevoked":   {"v1:identity:authSession", undeclaredOwnSessionsReason},
	"authSessionsForSelf":                   {"v1:identity:authSession", undeclaredSelfSessionsReason},
	"liveAuthSessionsForClientSystem":       {"v1:identity:authSession", undeclaredSessionLimitReason},
	"sessionsForSubjectAdmin":               {"v1:identity:authSession", undeclaredSessionsForSubjectAdminReason},

	// v1:identity:clusterSettings
	"clusterSettingsCurrent": {"v1:identity:clusterSettings", undeclaredGrandfatherReason},

	// v1:identity:deviceCode
	"deviceCodeByDeviceCodeHash": {"v1:identity:deviceCode", undeclaredDeviceCodeReason},
	"deviceCodeByUserCodeHash":   {"v1:identity:deviceCode", undeclaredDeviceCodeReason},

	// v1:identity:identity
	"accountTokenById":           {"v1:identity:identity", undeclaredAccountTokenReason},
	"accountTokensForAccount":    {"v1:identity:identity", undeclaredAccountTokenReason},
	"badgeByKeyHash":             {"v1:identity:identity", undeclaredGrandfatherReason},
	"badgesForSelf":              {"v1:identity:identity", undeclaredSelfScopedReason},
	"nodeTokenIdentities":        {"v1:identity:identity", undeclaredGrandfatherReason},
	"nodeTokenIdentitiesAdmin":   {"v1:identity:identity", undeclaredNodeTokenAdminReason},
	"nodeTokenIdentityByBinding": {"v1:identity:identity", undeclaredGrandfatherReason},
	"nodeTokenIdentityById":      {"v1:identity:identity", undeclaredGrandfatherReason},
	"patIdentitiesForSelf":       {"v1:identity:identity", undeclaredSelfScopedReason},
	"patIdentitiesForUser":       {"v1:identity:identity", undeclaredGrandfatherReason},
	"patIdentityById":            {"v1:identity:identity", undeclaredGrandfatherReason},
	"oidcIdentityBySubject":      {"v1:identity:identity", undeclaredOidcReason},
	"passkeyByCredentialId":      {"v1:identity:identity", undeclaredPasskeyReason},
	"passkeysForSelf":            {"v1:identity:identity", undeclaredPasskeyReason},
	"recoveryKeyByHash":          {"v1:identity:identity", undeclaredRecoveryKeyReason},
	"activeRecoveryKeys":         {"v1:identity:identity", undeclaredRecoveryKeyReason},
	"signInIdentitiesForSelf":    {"v1:identity:identity", undeclaredSignInRoutesReason},
	"signInIdentitiesForUser":    {"v1:identity:identity", undeclaredClaimedOwnerReason},
	"patIdentityByKeyHash":       {"v1:identity:identity", undeclaredGrandfatherReason},

	// v1:identity:enrolmentToken
	"enrolmentTokenByHash": {"v1:identity:enrolmentToken", undeclaredEnrolmentReason},

	// v1:identity:invitation
	"invitationById":            {"v1:identity:invitation", undeclaredGrandfatherReason},
	"invitationsForAccount":     {"v1:identity:invitation", undeclaredInvitationRollupReason},
	"pendingUserInvitations":    {"v1:identity:invitation", undeclaredInvitationReason},
	"userInvitationByTokenHash": {"v1:identity:invitation", undeclaredUserInvitationReason},

	// v1:identity:magicLinkRequest
	"expiredMagicLinkRequests":    {"v1:identity:magicLinkRequest", undeclaredGrandfatherReason},
	"magicLinkRequestByTokenHash": {"v1:identity:magicLinkRequest", undeclaredGrandfatherReason},
	"magicLinkRequestById":        {"v1:identity:magicLinkRequest", undeclaredMagicLinkByIdReason},

	// v1:identity:oauthClient
	"oAuthClientByClientId": {"v1:identity:oauthClient", undeclaredGrandfatherReason},
	"oAuthClientCORSGrants": {"v1:identity:oauthClient", undeclaredCORSGrantsReason},

	// v1:identity:user
	"activeUsers":               {"v1:identity:user", undeclaredGrandfatherReason},
	"currentUser":               {"v1:identity:user", undeclaredGrandfatherReason},
	"searchUsers":               {"v1:identity:user", undeclaredGrandfatherReason},
	"userByEmail":               {"v1:identity:user", undeclaredGrandfatherReason},
	"userById":                  {"v1:identity:user", undeclaredGrandfatherReason},
	"userByIdSystem":            {"v1:identity:user", undeclaredGrandfatherReason},
	"userCount":                 {"v1:identity:user", undeclaredGrandfatherReason},
	"userDisplayById":           {"v1:identity:user", undeclaredGrandfatherReason},
	"userLegalAcceptanceById":   {"v1:identity:user", undeclaredLegalAcceptanceReason},
	"usersForSeedSweep":         {"v1:identity:user", undeclaredSeedSweepReason},
	"usersInDeletionCooldown":   {"v1:identity:user", undeclaredGrandfatherReason},
	"usersScheduledForDeletion": {"v1:identity:user", undeclaredGrandfatherReason},

	// v1:platform:globalVariable
	"globalVariable":  {"v1:platform:globalVariable", undeclaredGrandfatherReason},
	"globalVariables": {"v1:platform:globalVariable", undeclaredGrandfatherReason},
	"userDefaults":    {"v1:platform:globalVariable", undeclaredGrandfatherReason},

	// v1:rbac:capability
	"activeCapabilities":          {"v1:rbac:capability", undeclaredGrandfatherReason},
	"capabilitiesForResourceType": {"v1:rbac:capability", undeclaredGrandfatherReason},
	"capabilitiesForRole":         {"v1:rbac:capability", undeclaredGrandfatherReason},
	"capabilityGrant":             {"v1:rbac:capability", undeclaredGrandfatherReason},

	// v1:rbac:role
	"activeRoles": {"v1:rbac:role", undeclaredGrandfatherReason},
	"roleBySlug":  {"v1:rbac:role", undeclaredGrandfatherReason},
}

// undeclaredWorld is the state the pinned list is judged against: what
// the LOADED tree says today.
type undeclaredWorld struct {
	// queryConcept maps every query construct in the registry to the
	// concept its signature binds ("" when it binds none). A construct
	// ABSENT from this map is not a query in the tree any more.
	queryConcept map[string]string
	// conceptLoaded reports whether a concept id resolves in the loaded
	// concept registry at all.
	//
	// Kept separate from conceptDeclares on purpose. Folding "the concept
	// is gone" into "the concept does not declare a tier" is the exact
	// defect this gate must avoid -- see classifyUndeclared.
	conceptLoaded map[string]bool
	// conceptDeclares reports whether a LOADED concept carries a tier.
	conceptDeclares map[string]bool
}

// deriveUndeclaredWorld reads the world off the loaded registries.
func deriveUndeclaredWorld(registry *FunctionRegistry) undeclaredWorld {
	w := undeclaredWorld{
		queryConcept:    map[string]string{},
		conceptLoaded:   map[string]bool{},
		conceptDeclares: map[string]bool{},
	}
	for _, fn := range registry.List() {
		if fn == nil || fn.FunctionKind != "query" {
			continue
		}
		concept := strings.TrimSpace(fn.BoundConcept)
		w.queryConcept[fn.Name] = concept
		if concept == "" {
			continue
		}
		c, err := memoryNodes.Get(concept)
		if err != nil || c == nil {
			continue
		}
		w.conceptLoaded[concept] = true
		w.conceptDeclares[concept] = c.RowAuthz != nil
	}
	return w
}

// undeclaredDebt is the population the list pins: query constructs bound
// to a loaded concept that declares no tier, as construct -> concept.
func undeclaredDebt(w undeclaredWorld) map[string]string {
	debt := map[string]string{}
	for name, concept := range w.queryConcept {
		if concept == "" || !w.conceptLoaded[concept] || w.conceptDeclares[concept] {
			continue
		}
		debt[name] = concept
	}
	return debt
}

// undeclaredFindings is one classification pass. Every field is a list of
// human-readable lines; empty everywhere means the list and the tree
// agree exactly.
type undeclaredFindings struct {
	// newDebt: derived, not listed. The list must grow to cover it, or --
	// preferably -- the concept must declare a tier.
	newDebt []string
	// debtPaid: listed, and the concept now declares a tier. Delete it.
	debtPaid []string
	// gone: listed, and the construct does not exist. Delete it.
	gone []string
	// unresolvable: listed, the construct still exists, and its concept
	// could not be resolved at all. NOT the same as debt paid -- see
	// classifyUndeclared.
	unresolvable []string
	// rebound: listed against one concept, now bound to another.
	rebound []string
	// missingReason: listed with an empty reason.
	missingReason []string
}

func (f undeclaredFindings) empty() bool {
	return len(f.newDebt) == 0 && len(f.debtPaid) == 0 && len(f.gone) == 0 &&
		len(f.unresolvable) == 0 && len(f.rebound) == 0 && len(f.missingReason) == 0
}

// classifyUndeclared compares the pinned list against the derived world.
//
// # THE CLASSIFICATION THAT MUST NOT BE MADE
//
// A pinned entry that is not in the derived debt set has stopped
// being debt for one of several reasons, and they are NOT interchangeable:
//
//   - the concept declares a tier now -- debt paid, delete the entry;
//   - the construct is gone -- delete the entry;
//   - the construct is still there but its concept does not RESOLVE.
//
// The third is not "debt paid" and the entry must not be deleted for it.
// A gate that treated any entry absent from the derived set as paid would
// report a single unresolvable concept's constructs as debt paid and, taken
// at face value, empty the whole ratchet in one commit -- the list is the
// only record of the population, so deleting it on a bad signal is
// unrecoverable by inspection.
//
// In the ordinary case a dropped concept takes its queries down with it
// and the run never reaches here: the loader skips those constructs and
// the gate's skip guard fatals first. This arm covers the case where it
// does not, and it exists because the cost of the two errors is wildly
// asymmetric -- an entry wrongly kept costs one investigation, an entry
// wrongly deleted costs the ratchet.
func classifyUndeclared(pinned map[string]undeclaredEntry, w undeclaredWorld) undeclaredFindings {
	var f undeclaredFindings
	debt := undeclaredDebt(w)

	for name, concept := range debt {
		if _, listed := pinned[name]; !listed {
			f.newDebt = append(f.newDebt, fmt.Sprintf("%s (%s)", name, concept))
		}
	}

	for name, entry := range pinned {
		if strings.TrimSpace(entry.reason) == "" {
			f.missingReason = append(f.missingReason, fmt.Sprintf("%s (%s)", name, entry.concept))
		}

		concept, isQuery := w.queryConcept[name]
		switch {
		case !isQuery:
			f.gone = append(f.gone, fmt.Sprintf(
				"%s -- listed against %s, but no query construct by that name is in the tree", name, entry.concept))
		case concept == "":
			f.unresolvable = append(f.unresolvable, fmt.Sprintf(
				"%s -- still a query, but it now binds no concept at all (listed against %s)", name, entry.concept))
		case !w.conceptLoaded[concept]:
			f.unresolvable = append(f.unresolvable, fmt.Sprintf(
				"%s -- still a query bound to %s, but that concept does not resolve in the loaded tree", name, concept))
		case concept != entry.concept:
			f.rebound = append(f.rebound, fmt.Sprintf(
				"%s -- listed against %s, now bound to %s", name, entry.concept, concept))
		case w.conceptDeclares[concept]:
			f.debtPaid = append(f.debtPaid, fmt.Sprintf(
				"%s -- %s declares a tier now", name, concept))
		}
	}

	for _, l := range [][]string{f.newDebt, f.debtPaid, f.gone, f.unresolvable, f.rebound, f.missingReason} {
		sort.Strings(l)
	}
	return f
}

// TestUndeclaredRowAuthzPopulationOnlyShrinks is the ratchet.
func TestUndeclaredRowAuthzPopulationOnlyShrinks(t *testing.T) {
	// Load SKIPS are load-bearing, exactly as they are for the sibling
	// owner gate: a construct that failed to parse is a construct this
	// gate cannot see, and silence must not read as a pass. Worse here than there -- a skipped construct would be
	// classified as "gone" and its entry deleted, converting a parse
	// error into a permanent hole in the ratchet.
	conceptCount, conceptSkips, err := LoadUnifiedConceptsWithSkips(nil)
	if err != nil {
		t.Fatalf("LoadUnifiedConceptsWithSkips: %v", err)
	}
	if len(conceptSkips) > 0 {
		t.Fatalf("%d concept(s) failed to load, so this gate cannot see them: %v",
			len(conceptSkips), conceptSkips)
	}
	if conceptCount == 0 {
		t.Fatal("no concepts loaded")
	}

	registry := newFunctionRegistry()
	report := newLoadReport()
	if _, _, err := LoadUnifiedFunctions(nil, registry, memoryNodes.DefaultRegistry(), report); err != nil {
		t.Fatalf("LoadUnifiedFunctions: %v", err)
	}
	if len(report.Skipped) > 0 {
		t.Fatalf("%d construct(s) were skipped at load, so this gate cannot see them and would "+
			"report their pinned entries as gone:\n  %v", len(report.Skipped), report.Skipped)
	}

	world := deriveUndeclaredWorld(registry)
	if len(world.queryConcept) == 0 {
		t.Fatal("no query constructs loaded -- the derivation saw nothing, so every pinned entry " +
			"would classify as gone. That is a broken run, not a paid-off ratchet.")
	}
	if len(undeclaredDebt(world)) == 0 && len(undeclaredRowAuthzConstructs) > 0 {
		t.Fatal("the derived undeclared set is EMPTY while the pinned list is not. Either every " +
			"concept in the tree now declares a tier -- in which case this whole file should be " +
			"deleted in a change that says so -- or the derivation broke. Do not empty the list " +
			"on this signal alone; it is the only record of the population.")
	}

	f := classifyUndeclared(undeclaredRowAuthzConstructs, world)

	if len(f.newDebt) > 0 {
		t.Errorf(`%d query construct(s) read a concept that declares no @rowAuthz tier and are not on the list:

  %s

This list only shrinks. A construct here is a new read over an unmeasured concept -- the
population a declared tier exists to close, on the surface where the credential concepts
live.

Two fixes, and they are different decisions:
  - Declare a tier on the concept (@rowAuthz(...)) -- the one that actually pays the debt,
    and the reason this gate exists.
  - Add the construct here WITH ITS OWN REASON, if a declaration is genuinely blocked. The
    seed entries share a grandfather marker precisely so a new entry carrying its own
    reason stands out from them.`,
			len(f.newDebt), strings.Join(f.newDebt, "\n  "))
	}

	if len(f.debtPaid) > 0 {
		t.Errorf(`%d entry(ies) name a concept that DECLARES a tier now:

  %s

Delete them. The debt is paid, and a stale entry is as bad as a missing gate -- it
suppresses that construct for whoever writes the next query over it.`,
			len(f.debtPaid), strings.Join(f.debtPaid, "\n  "))
	}

	if len(f.gone) > 0 {
		t.Errorf(`%d entry(ies) name a construct that is not in the tree:

  %s

Delete them.`, len(f.gone), strings.Join(f.gone, "\n  "))
	}

	if len(f.unresolvable) > 0 {
		t.Errorf(`%d entry(ies) name a construct whose bound concept does not resolve:

  %s

This is NOT "debt paid" and these entries must not be deleted on this signal. A concept
that fails to resolve makes its constructs unjudgeable, not safe. Find out why the concept
is missing first -- an entry wrongly kept costs one investigation, an entry wrongly deleted
costs the ratchet's only record of the population.`,
			len(f.unresolvable), strings.Join(f.unresolvable, "\n  "))
	}

	if len(f.rebound) > 0 {
		t.Errorf(`%d entry(ies) are listed against one concept but bound to another:

  %s

The construct moved. Re-point the entry only after checking the new concept -- a construct
re-bound to a different undeclared concept is a different authorization question from the
one that was grandfathered.`, len(f.rebound), strings.Join(f.rebound, "\n  "))
	}

	if len(f.missingReason) > 0 {
		t.Errorf(`%d entry(ies) carry no reason:

  %s

Every entry accounts for itself: the shared grandfather marker for the seed, its own
reason for anything added after it. An entry with no reason is how a ratchet turns into
decoration.`, len(f.missingReason), strings.Join(f.missingReason, "\n  "))
	}

	if f.empty() {
		t.Logf("%d pinned construct(s) over %d undeclared concept(s); list and tree agree exactly",
			len(undeclaredRowAuthzConstructs), countUndeclaredConcepts(world))
	}
}

// countUndeclaredConcepts reports how many distinct concepts the pinned
// population spans, for the pass-case log line.
func countUndeclaredConcepts(w undeclaredWorld) int {
	seen := map[string]bool{}
	for _, concept := range undeclaredDebt(w) {
		seen[concept] = true
	}
	return len(seen)
}

// ---- classifier unit tests ----
//
// These run the classifier against a synthetic world rather than the
// tree, so each direction of the gate is proven to bite without anyone
// having to edit .memql files to see it fail.

// worldOf builds a synthetic world. concepts maps a concept id to whether
// it declares a tier; a concept id absent from it does not resolve.
func worldOf(queries map[string]string, concepts map[string]bool) undeclaredWorld {
	w := undeclaredWorld{
		queryConcept:    map[string]string{},
		conceptLoaded:   map[string]bool{},
		conceptDeclares: map[string]bool{},
	}
	for name, concept := range queries {
		w.queryConcept[name] = concept
	}
	for concept, declares := range concepts {
		w.conceptLoaded[concept] = true
		w.conceptDeclares[concept] = declares
	}
	return w
}

func TestUndeclaredGateCatchesNewDebt(t *testing.T) {
	f := classifyUndeclared(
		map[string]undeclaredEntry{"listed": {"v1:x:thing", "seed"}},
		worldOf(
			map[string]string{"listed": "v1:x:thing", "brandNew": "v1:x:thing"},
			map[string]bool{"v1:x:thing": false},
		),
	)
	if len(f.newDebt) != 1 || !strings.Contains(f.newDebt[0], "brandNew") {
		t.Fatalf("a new query over an undeclared concept must be reported as new debt, got %+v", f)
	}
	if len(f.debtPaid) != 0 || len(f.gone) != 0 {
		t.Fatalf("the listed construct is still debt and must produce no staleness finding, got %+v", f)
	}
}

func TestUndeclaredGateCatchesStaleEntries(t *testing.T) {
	f := classifyUndeclared(
		map[string]undeclaredEntry{
			"nowDeclared": {"v1:x:declared", "seed"},
			"deleted":     {"v1:x:thing", "seed"},
			"stillDebt":   {"v1:x:thing", "seed"},
		},
		worldOf(
			map[string]string{"nowDeclared": "v1:x:declared", "stillDebt": "v1:x:thing"},
			map[string]bool{"v1:x:declared": true, "v1:x:thing": false},
		),
	)
	if len(f.debtPaid) != 1 || !strings.Contains(f.debtPaid[0], "nowDeclared") {
		t.Errorf("an entry whose concept now declares a tier must be reported as debt paid, got %+v", f)
	}
	if len(f.gone) != 1 || !strings.Contains(f.gone[0], "deleted") {
		t.Errorf("an entry whose construct is gone must be reported as gone, got %+v", f)
	}
	// The two reasons are reported separately because they are different
	// facts about the tree, which is what lets the failure message name
	// which one applies.
	if strings.Contains(strings.Join(f.gone, " "), "nowDeclared") ||
		strings.Contains(strings.Join(f.debtPaid, " "), "deleted") {
		t.Errorf("the two staleness reasons must not be conflated, got %+v", f)
	}
}

// TestUndeclaredGateDoesNotClassifyMissingConceptAsDebtPaid pins the
// defect described on classifyUndeclared: an unresolvable concept read as
// "debt paid" would invite deleting the whole ratchet in one commit.
func TestUndeclaredGateDoesNotClassifyMissingConceptAsDebtPaid(t *testing.T) {
	pinned := map[string]undeclaredEntry{
		"orphanA": {"v1:x:vanished", "seed"},
		"orphanB": {"v1:x:vanished", "seed"},
	}
	// The constructs still load; their concept does not resolve.
	f := classifyUndeclared(pinned, worldOf(
		map[string]string{"orphanA": "v1:x:vanished", "orphanB": "v1:x:vanished"},
		map[string]bool{"v1:x:other": false},
	))

	if len(f.debtPaid) != 0 {
		t.Fatalf("a MISSING concept classified as debt paid: %v\nTaken at face value that empties "+
			"the ratchet -- the entries would be deleted for a fact that was never established.", f.debtPaid)
	}
	if len(f.gone) != 0 {
		t.Fatalf("the constructs still exist, so 'gone' is also the wrong answer: %v", f.gone)
	}
	if len(f.unresolvable) != 2 {
		t.Fatalf("both entries must be reported as unresolvable, got %+v", f)
	}
	for _, line := range f.unresolvable {
		if !strings.Contains(line, "does not resolve") {
			t.Errorf("the finding must say the concept did not resolve, got %q", line)
		}
	}
}

func TestUndeclaredGateCatchesRebind(t *testing.T) {
	f := classifyUndeclared(
		map[string]undeclaredEntry{"moved": {"v1:x:thing", "seed"}},
		worldOf(
			map[string]string{"moved": "v1:x:other"},
			map[string]bool{"v1:x:thing": false, "v1:x:other": false},
		),
	)
	if len(f.rebound) != 1 || !strings.Contains(f.rebound[0], "v1:x:other") {
		t.Fatalf("a construct re-bound to another concept must be reported, got %+v", f)
	}
	// Reported ONCE, as a re-bind. The construct is listed by name, so it
	// is not unlisted debt; saying both would read as two problems when it
	// is one, and the re-bind line is the one that names what changed.
	if len(f.newDebt) != 0 {
		t.Fatalf("a re-bind is one finding, not two, got %+v", f)
	}
}

func TestUndeclaredGateCatchesMissingReason(t *testing.T) {
	f := classifyUndeclared(
		map[string]undeclaredEntry{
			"noReason":    {"v1:x:thing", ""},
			"blankReason": {"v1:x:thing", "   "},
			"ok":          {"v1:x:thing", undeclaredGrandfatherReason},
		},
		worldOf(
			map[string]string{"noReason": "v1:x:thing", "blankReason": "v1:x:thing", "ok": "v1:x:thing"},
			map[string]bool{"v1:x:thing": false},
		),
	)
	if len(f.missingReason) != 2 {
		t.Fatalf("an entry added without a reason must fail the gate, got %+v", f.missingReason)
	}
	if strings.Contains(strings.Join(f.missingReason, " "), "\"ok\"") {
		t.Fatalf("the entry carrying a reason must not be flagged, got %+v", f.missingReason)
	}
}
