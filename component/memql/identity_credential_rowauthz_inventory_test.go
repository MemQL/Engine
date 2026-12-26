package memql

import (
	"sort"
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// identity_credential_rowauthz_inventory_test.go
//
// `v1:identity:identity` is the CREDENTIAL concept. This file inventories every
// read over it, each with its class and its reason, and holds each to what the
// class says.
//
// It is a TEST rather than a document so it cannot quietly go stale. The
// population is derived from the loaded function registry -- never from a scan
// of the .memql source -- as the sibling gates do: the loader already carries
// which construct binds which concept, and a second hand-maintained copy is a
// second thing to drift.
//
// # THE CONCEPT DECLARES owner="userId", gatedQueries
//
// The owner alone could not carry it, for three reasons, and `gatedQueries`
// (rowauthz_gated_queries.go) answers each: a read that states who may call it
// is left to that statement.
//
//  1. THE PRE-ACTOR READS. The `*ByKeyHash` lookups are how the actor gets
//     BUILT -- they run on the gRPC interceptor hot path, before any
//     AccessContext exists. An owner by itself ANDs `userId == actor.userId`
//     into credential verification, comparing against the empty string, and
//     every PAT, badge and node-token login fails. They are @serverOnly.
//
//  2. THE OWNER FIELD NAMES THE CREDENTIAL'S SUBJECT. An admin mints a badge
//     FOR another user, and looks at that user's tokens. Those reads are about
//     somebody else on purpose, and each says which capability it asks for.
//
//  3. THE CONCEPT IS A UNION OF CREDENTIAL KINDS WITH DIFFERENT SUBJECTS.
//     `identityType` names the kind, and the machine ones (node_token among
//     them) authenticate a PROCESS, not a person. `nodeTokenIdentities` is an
//     operator listing of every node credential in the cluster, and there is no
//     person it could be narrowed to.
//
// So a read over the concept is its caller's own, by its filter, or it states
// who may call it. There is no third kind, and a class says which of the two an
// entry is.

const credentialConcept = "v1:identity:identity"

// credentialReadClass is whose credentials a read over the concept answers with,
// and so what lets it read them.
type credentialReadClass string

const (
	// classPreActor -- runs BEFORE an AccessContext exists, because it is
	// how the actor is resolved. `actor.userId` is circular here.
	classPreActor credentialReadClass = "pre-actor"
	// classSelfScoped -- filters `userId==actor.userId`, which is the tier's
	// own predicate, so it needs no gate.
	classSelfScoped credentialReadClass = "self-scoped"
	// classAdminScoped -- a deliberate cross-user read behind a role gate.
	classAdminScoped credentialReadClass = "admin-scoped"
	// classMachine -- reads a credential that authenticates a PROCESS.
	// There is no person whose actor.userId could scope it.
	classMachine credentialReadClass = "machine-credential"
	// classBootPredicate -- runs before an AccessContext exists, like
	// classPreActor, but does NOT resolve one: it asks a yes/no question about
	// cluster state during startup.
	//
	// A SEPARATE CLASS ON PURPOSE. TestCredentialPreActorReadsAreNamed pins the
	// pre-actor set because those reads decide who somebody IS. A read that
	// merely happens early is not that, and filing it there would make the set
	// mean two things.
	//
	// What it needs is the same. Held to an owner it would run with no actor and
	// return zero rows -- reporting, in the one case that exists, every claimed
	// cluster as unclaimed.
	classBootPredicate credentialReadClass = "boot-predicate"
)

// credentialReadInventory pins every construct binding the credential
// concept, with its class and the reason for it.
//
// Adding a read means classifying it here, which is the point: the next
// query over this concept starts from a stated position rather than from
// zero.
var credentialReadInventory = map[string]struct {
	class  credentialReadClass
	reason string
}{
	// --- PRE-ACTOR: the reads that BUILD the actor. ---
	"patIdentityByKeyHash": {classPreActor,
		"PAT verification on the gRPC-interceptor hot path. The read is pre-actor " +
			"and cannot be caller-scoped."},
	"badgeByKeyHash": {classPreActor,
		"Badge grant exchange. The TERMINAL is authenticated, but the " +
			"badge holder is a different subject, so the terminal's actor.userId is the " +
			"wrong thing to scope by even where an actor exists."},
	"nodeTokenIdentityByBinding": {classPreActor,
		"Node-token verification on NodeService.Stream (@serverOnly): " +
			"authenticates a node binary by (nodeType, nodeId) before it has any identity."},
	"passkeyByCredentialId": {classPreActor,
		"WebAuthn credential-id lookup. The STRONGEST " +
			"pre-actor case on this list: at register/finish an actor exists but is the wrong " +
			"thing to scope by (the duplicate check must see EVERY row, cluster-wide, or a " +
			"credential id already bound to another user reads as unused and gets shadowed), " +
			"and at login a discoverable assertion carries no user hint at all, so " +
			"there is no actor in existence -- the credential id is the only thing in the " +
			"message that names a row."},
	"passkeyById": {classPreActor,
		"Whether a passkey still stands, asked by the server between its touch and what the " +
			"touch opens. At a sign-in there is no actor yet, and the row is one that the " +
			"lookup by credential id has just found."},

	"oidcIdentityBySubject": {classPreActor,
		"Upstream-provider link lookup. Pre-actor in the " +
			"plainest sense on this list: it runs INSIDE the OIDC callback, between verifying " +
			"an id token and deciding whether the person it names may be admitted at all -- so " +
			"there is not merely no AccessContext, there is not yet a decision that this person " +
			"has an account. actor.userId is \"\" and scoping by it would match zero rows for " +
			"the only caller that ever runs this. The (issuer, subject) pair in the verified " +
			"token is the only thing in the request that names a row, exactly as a credential id " +
			"is for passkeyByCredentialId. The row it returns holds NO SECRET either: the oidc " +
			"variant stores the provider's assertion, not a credential, so possession of what it " +
			"projects authenticates nobody."},

	"recoveryKeyByHash": {classPreActor,
		"Owner break-glass recovery-key lookup (@serverOnly). " +
			"Pre-actor in the same sense as patIdentityByKeyHash: " +
			"the presented mql_rec_ key IS the credential, and this read is what resolves it, so " +
			"no AccessContext exists yet and actor.userId is \"\". Held to an owner it would find " +
			"nothing: every redemption would report \"invalid\", " +
			"indistinguishable from a typo, and a break-glass credential that has quietly never " +
			"worked is discovered on the one day it is needed. Compensating controls are the ones " +
			"the enrolment token uses: a 256-bit digest as the only lookup key, a per-IP " +
			"rate limit on both ceremony halves, and an audit row on every outcome."},

	// --- BOOT INVARIANT: system actor at start-up, resolves nobody. ---
	"activeRecoveryKeys": {classBootPredicate,
		"filter identityIsRecoveryKey && userId==args.userId && isActiveRecord " +
			"(@serverOnly). Backs the mint invariant -- \"if a cluster owner exists and there is no " +
			"active recovery key, mint one\" -- evaluated at identity boot under the system actor, " +
			"in the same actorless window as activeUsers and signInIdentitiesForUser. Every sign-in " +
			"asks it too, once it is known whose it is and before they have a session: whether one " +
			"of their keys waits, which the sign-in calls off. NOT " +
			"classPreActor for the same reason signInIdentitiesForUser is not: it resolves nobody " +
			"and authenticates nothing, it answers a yes/no question about a named user. The " +
			"userId is caller-supplied and @serverOnly is what keeps that off the wire, where it " +
			"would let a client ask whether somebody else's account has a break-glass route."},

	// --- SELF-SCOPED: the caller's own, by the filter. ---
	"patIdentitiesForSelf": {classSelfScoped,
		"filter userId==actor.userId. Strictly narrower than a userId==args.userId " +
			"filter."},
	"badgesForSelf": {classSelfScoped,
		"filter userId==actor.userId. Same shape as patIdentitiesForSelf."},
	"passkeysForSelf": {classSelfScoped,
		"filter identityIsPasskey && userId==actor.userId. Same shape as " +
			"badgesForSelf. Backs both the passkey management list and the excludeCredentials " +
			"set at register/begin, so it must return the CALLER's authenticators and only " +
			"those -- a wider set would hand one user another's credential ids."},
	// --- BOOT PREDICATE: early, but it resolves nobody. ---
	"signInIdentitiesForUser": {classBootPredicate,
		"filter (identityIsMagicLink || identityIsPasskey) && userId==args.userId && " +
			"isActiveRecord by default. includeHistory also returns revoked " +
			"routes and OIDC credentials for the same named owner, so first-passkey " +
			"recovery cannot replace previous credentials. Backs the identity store's owner-claimed " +
			"check, which the auto-bootstrap guard calls during identity boot to ask whether the " +
			"cluster's owner has ever authenticated -- the same actorless window as activeUsers and " +
			"the active-user count, so actor.userId is circular here too. NOT classPreActor: it " +
			"resolves nobody, and that set carries the argument about " +
			"verification paths. It exists because the env bootstrap writes the " +
			"owner USER row (so a passkey-enrolment link can be minted for a named owner), " +
			"so an owner row is no proof of a claim and CREDENTIALS are " +
			"the predicate. @serverOnly, so it is off the wire: the filter keys on a " +
			"caller-supplied userId, which on the wire would let any client enumerate how " +
			"recoverable somebody else's account is. Projects identitySummary, which carries " +
			"no credential material. Its self-scoped twin signInIdentitiesForSelf is the " +
			"entry below."},
	"signInIdentitiesForSelf": {classSelfScoped,
		"filter (identityIsMagicLink || identityIsPasskey) && userId==actor.userId && " +
			"isActiveRecord. Backs the last-credential warning: " +
			"before a passkey revoke it counts what would REMAIN as a way into the account. " +
			"Self-scoping is the correctness property as much as the authorization one -- a " +
			"wider set would report somebody else's credentials as this caller's recovery " +
			"route. Projects identitySummary, which carries no credential material."},
	"accountTokensForAccount": {classSelfScoped,
		"filter identityType==\"account_token\" && userId==actor.userId && " +
			"credentials.accountId==args.accountId. An account token's SUBJECT is " +
			"the calling operator and the account is a binding on it, so the self-scope " +
			"conjunct is the real narrowing; accountId is a further filter, not the " +
			"authorization."},
	"accountTokenById": {classSelfScoped,
		"filter row.id==args.identityId && identityType==\"account_token\" && " +
			"userId==actor.userId. The id is a further filter, not the authorization: another " +
			"person's token does not come back for knowing it."},

	// --- ADMIN-SCOPED: deliberate cross-user reads behind a role gate. ---
	"patIdentitiesForUser": {classAdminScoped,
		"filter userId==args.userId behind @requiresCapability(\"update\", \"principal\") -- an " +
			"operator listing ANOTHER user's PATs. Narrowed to the operator's own it would " +
			"return a confidently wrong answer. Projects patSummary, which names no credential."},
	"badgeIdentitiesForUser": {classAdminScoped,
		"filter userId==args.userId behind @requiresCapability(\"update\", \"principal\"), as " +
			"patIdentitiesForUser -- an operator looking for the badge of ANOTHER user that is to be " +
			"ended. Projects identitySummary, which names no credential."},
	"badgeById": {classAdminScoped,
		"@serverOnly read of one badge by id, whoever's it is. The badge operations of " +
			"component/identity/adminops ask it whose badge an id names, and decide on the answer " +
			"whether the caller may end it. A badge of somebody else has to come back from it, or " +
			"an administrator is told that the badge they are looking at is not there."},
	"patIdentityById": {classAdminScoped,
		"One PAT by id, whoever's it is, for the audience of patIdentitiesForUser, behind the same " +
			"@requiresCapability(\"update\", \"principal\") and in the same patSummary shape."},
	"patIdentityByIdSystem": {classAdminScoped,
		"@serverOnly read of one PAT by id, whoever's it is, in the whole-row shape. The PAT " +
			"operations of component/identity/adminops ask it whose token an id names before they " +
			"decide who may end it, and the revoke and last-used writes need keyHash for the next " +
			"version of the row."},

	// --- MACHINE CREDENTIALS: no person to scope by. ---
	"nodeTokenIdentities": {classMachine,
		"@serverOnly operator listing of EVERY node credential in the cluster. There is " +
			"no requesting user whose actor.userId could scope it; the audience is the " +
			"operator, which is a clusterOwner question, not an owner one."},
	"nodeTokenIdentityById": {classMachine,
		"@serverOnly single node credential by id, for the revoke/inspect path. Same " +
			"audience as nodeTokenIdentities."},
	"nodeTokenIdentitiesAdmin": {classMachine,
		"The same cluster-wide node-credential listing as nodeTokenIdentities, " +
			"but client-reachable and gated on @requiresCapability(\"update\", \"principal\"), " +
			"because a client cannot reach the @serverOnly sibling. classMachine for the same " +
			"reason as that sibling: a node_token row's userId is the " +
			"synthetic bootstrap user rather than any reader, so an owner would narrow " +
			"it to nothing and hand the admin it exists for a confidently empty answer. The " +
			"role is the gate that fits, and it is stated on the query itself rather " +
			"than in a route. Projects the " +
			"credential-free nodeTokenSummary shape, so keyHash never leaves the engine."},
}

// credentialReads is every query over the credential concept, by name.
//
// Taken from the loaded registry. A concept or a construct that was skipped at
// load is not in there and would read as gone, so a skip fails the test.
func credentialReads(t *testing.T) map[string]*Function {
	t.Helper()
	conceptCount, conceptSkips, err := LoadUnifiedConceptsWithSkips(nil)
	if err != nil {
		t.Fatalf("LoadUnifiedConceptsWithSkips: %v", err)
	}
	if len(conceptSkips) > 0 {
		t.Fatalf("%d concept(s) failed to load, so this inventory cannot see them: %v",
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
		t.Fatalf("%d construct(s) were skipped at load, so this inventory would report them "+
			"as gone:\n  %v", len(report.Skipped), report.Skipped)
	}

	reads := map[string]*Function{}
	for _, fn := range registry.List() {
		if fn != nil && fn.FunctionKind == "query" && strings.TrimSpace(fn.BoundConcept) == credentialConcept {
			reads[fn.Name] = fn
		}
	}
	if len(reads) == 0 {
		t.Fatalf("no construct binds %s. Either the concept was renamed or the derivation "+
			"broke; do not empty this inventory on that signal alone.", credentialConcept)
	}
	return reads
}

// TestCredentialConceptReadInventory pins the population.
//
// Derived from the loaded registry so a new read over the credential
// concept fails here until it is classified, and a deleted one fails
// until its entry goes: a stale entry is as bad as a missing one.
func TestCredentialConceptReadInventory(t *testing.T) {
	live := credentialReads(t)

	var unclassified, stale []string
	for construct := range live {
		if _, ok := credentialReadInventory[construct]; !ok {
			unclassified = append(unclassified, construct)
		}
	}
	for construct := range credentialReadInventory {
		if live[construct] == nil {
			stale = append(stale, construct)
		}
	}
	sort.Strings(unclassified)
	sort.Strings(stale)

	if len(unclassified) > 0 {
		t.Errorf(`%d new read(s) over %s are not in the credential read inventory:

  %s

Classify each one. A credential is its person's to read, and whoever else reads one does it
through a query that states who may call it. State which class it is:
  pre-actor          -- it runs before an AccessContext exists (it builds the actor)
  boot-predicate     -- it runs before an AccessContext exists and resolves nobody
  self-scoped        -- it filters userId==actor.userId
  admin-scoped       -- a deliberate cross-user read behind a role gate
  machine-credential -- it reads a credential that authenticates a process; no person to scope by

If it is none of those, it is probably a read that SHOULD be caller-scoped, and the fix is
the conjunct rather than an entry here.`,
			len(unclassified), credentialConcept, strings.Join(unclassified, "\n  "))
	}

	if len(stale) > 0 {
		t.Errorf(`%d inventory entry(ies) name a construct that no longer binds %s:

  %s

Delete them. A stale entry suppresses the question for whoever writes the next query.`,
			len(stale), credentialConcept, strings.Join(stale, "\n  "))
	}
}

// Each read is what its class says. A self-scoped one carries the tier's own
// predicate and so asks for no gate. Every other one is about somebody else's
// credential, or nobody's, and states who may call it. What runs before there
// is an actor has no role to state, so it is the server's own.
func TestEachCredentialReadIsWhatItsClassSays(t *testing.T) {
	for construct, fn := range credentialReads(t) {
		entry, ok := credentialReadInventory[construct]
		if !ok {
			continue // TestCredentialConceptReadInventory says so
		}
		switch entry.class {
		case classSelfScoped:
			if verdict, reason := analyzeImplication(fn.Expr, credentialTier(t)); verdict != verdictImplied {
				t.Errorf("%s is self-scoped, and its filter does not hold it to the caller: %s", construct, reason)
			}
		case classPreActor, classBootPredicate:
			if !fn.ServerOnly {
				t.Errorf("%s is %s, and it is not @serverOnly. There is no caller yet whose role a gate "+
					"could ask for, so nobody but the server may ask", construct, entry.class)
			}
		case classAdminScoped, classMachine:
			if !statesWhoMayCall(fn) {
				t.Errorf("%s is %s, and it does not state who may call it. Give it @requiresCapability, "+
					"@requiresRank or @serverOnly", construct, entry.class)
			}
		default:
			t.Errorf("%s carries an unknown class %q", construct, entry.class)
		}
	}
}

// The pre-actor set is named EXPLICITLY. These are the reads that decide who
// somebody is.
func TestCredentialPreActorReadsAreNamed(t *testing.T) {
	want := []string{
		"badgeByKeyHash",
		"nodeTokenIdentityByBinding",
		// The only one that resolves an identity asserted by SOMEBODY ELSE.
		// The others resolve a credential this cluster minted; this one
		// resolves a link to a person a directory vouched for, inside the OIDC
		// callback -- before there is a decision that they have an account
		// here at all.
		"oidcIdentityBySubject",
		"passkeyByCredentialId",
		// It names nobody anew: it says whether what the one above found still stands.
		"passkeyById",
		"patIdentityByKeyHash",
		// The one whose failure mode is the least visible: the others brick a
		// login somebody retries, this one bricks the recovery of a
		// locked-out cluster owner.
		"recoveryKeyByHash",
	}

	var got []string
	for construct, entry := range credentialReadInventory {
		if entry.class == classPreActor {
			got = append(got, construct)
		}
	}
	sort.Strings(got)

	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf(`the pre-actor set changed.

  was:  %v
  now:  %v

If it GREW, a new way to find out who is calling was added, and the row it finds decides who
somebody is: it needs the same scrutiny the others had. If it SHRANK, a way to sign in is
gone. Say so here, in the same change.`, want, got)
	}
}

// The concept answers a person with their own credentials, and leaves a query
// that states who may call it to that statement.
//
// Both halves are needed. Without gatedQueries the tier ANDs
// userId==actor.userId into credential verification itself, and every PAT,
// badge and node-token login fails. Without the owner a person's own lists are
// empty.
func TestTheCredentialConceptIsReadByItsPersonAndByGatedQueries(t *testing.T) {
	decl := credentialTier(t)
	if got, err := langparser.FormatRowAuthz(*decl); err != nil || got != `@rowAuthz(owner="userId", gatedQueries)` {
		t.Fatalf(`%s declares %s (%v), and this file is written for @rowAuthz(owner="userId", gatedQueries).

Before landing another tier here, confirm: can a PAT, a badge, a passkey and a node still
authenticate? Do the lists of a person's own credentials still answer them, and nobody else?`,
			credentialConcept, got, err)
	}
}

// credentialTier is what the credential concept declares.
func credentialTier(t *testing.T) *langparser.RowAuthzDecl {
	t.Helper()
	c, err := memoryNodes.Get(credentialConcept)
	if err != nil || c == nil {
		if _, err = LoadUnifiedConcepts(nil); err != nil {
			t.Fatalf("LoadUnifiedConcepts: %v", err)
		}
		c, err = memoryNodes.Get(credentialConcept)
	}
	if err != nil || c == nil {
		t.Fatalf("concept %q is not loaded: %v", credentialConcept, err)
	}
	if c.RowAuthz == nil {
		t.Fatalf("%s states no @rowAuthz, so nothing holds a raw read of it to anybody", credentialConcept)
	}
	return c.RowAuthz
}

// Every inventory entry carries a reason. An entry without one records a
// classification nobody made.
func TestCredentialInventoryEntriesCarryReasons(t *testing.T) {
	for construct, entry := range credentialReadInventory {
		if strings.TrimSpace(entry.reason) == "" {
			t.Errorf("%s has no reason", construct)
		}
		switch entry.class {
		case classPreActor, classSelfScoped, classAdminScoped, classMachine, classBootPredicate:
		default:
			t.Errorf("%s carries an unknown class %q", construct, entry.class)
		}
	}
}
