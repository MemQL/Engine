package identity

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/frontdoor"
	"github.com/MemQL/Engine/component/memql"
)

// frontdoor.go -- resolving an account's reserved front door on the identity
// node (epic memql#5168).
//
// # WHAT MOVES PER DOOR, AND WHAT DOES NOT
//
// The TOKEN does not move. It still says `iss = https://identity.<cluster
// domain>` whatever host minted it: one identity service, one keyset, one
// issuer, so component/identity/verifier is untouched and no token minted
// before doors existed stops verifying. An issuer per reserved name was
// rejected precisely because it would buy no enforcement -- authorization
// is per-row through the account grant and `sub` is cluster-wide either way --
// while costing the verifier a list of issuers and a JWKS fetch per name.
//
// What moves is the BROWSER-FACING surface, because a browser's rules are
// origin rules:
//
//   - the WebAuthn RP id, which must be a registrable-domain suffix of the
//     origin the ceremony runs on.
//
// The `memql_ml` cookie needs nothing: it is host-only at `Path=/auth`
// already, which IS the per-host device binding.
//
// # THE HOST HEADER IS A CLAIM; THE ROW IS THE FACT
//
// This is the whole security property of the file, and it is the same one
// webauthn.RelyingParty's doc comment states for the cluster: a value derived
// from an attacker-supplied Host would let anyone reaching this service under
// a name they control have credentials minted for that name. So nothing here
// trusts `r.Host`. The host is STRIPPED to a candidate reserved name and then
// looked up against a LIVE v1:platform:accountFrontDoor row; only a row that
// comes back makes it real, and a miss falls back to the cluster's own values.
//
// A door is `live` only after all three of its hosts pointed at this cluster
// and its certificate came back Ready -- so a name reaching here as a live door
// is one somebody proved ownership of and this cluster agreed to serve.

// doorCacheTTL bounds how stale the live-door set may be.
//
// SIXTY SECONDS, matched to nothing in particular and deliberately not to the
// reconciler's two-minute schedule: a door becomes live on the sweep's clock,
// so the worst case here is a client's people waiting one more minute after
// their certificate was issued. The cost of a shorter TTL is a database read
// on the sign-in path, which is the one path that must not get slower.
const doorCacheTTL = time.Minute

// openDoorsQuery is the query that lists the front doors with their status.
const openDoorsQuery = "accountFrontDoorsOpen"

// systemFrontDoorActor is the synthetic cluster-owner identity this read runs
// under. v1:platform:accountFrontDoor is clusterOwner tier and the identity
// service is a service rather than a person -- the precedent, and the
// reasoning, are component/edge's systemEdgeActor and
// integrations/customdomain's systemCustomDomainActor.
const systemFrontDoorActor = "system:accountFrontDoor"

// DoorResolver answers "is this host an account's live front door, and under
// what reserved name", and which account a live door is of.
type DoorResolver struct {
	engine EngineExecutor

	mu sync.RWMutex
	// doors is the live set: each reserved name with the bare id of its
	// account, "" where the row names none.
	doors  map[string]string
	loaded time.Time
}

// NewDoorResolver wraps an engine. A nil engine resolves nothing, which is the
// correct behaviour for a node with no graph handle: every host falls back to
// the cluster's own values.
//
// PASS A NIL INTERFACE, NEVER A TYPED NIL. Handing a nil *memql.MemQLEngine to
// this parameter produces a non-nil interface holding a nil pointer, and the
// `engine == nil` check below reads FALSE for it -- so the first request to
// reach a refresh dereferences the engine's own fields and panics. The one
// production caller (app/integrations_identity.go) guards on the concrete
// value before constructing, which is where that knowledge belongs; there is
// no check possible here that would not be a reflection trick.
func NewDoorResolver(engine EngineExecutor) *DoorResolver {
	return &DoorResolver{engine: engine, doors: map[string]string{}}
}

// ReservedNameFor returns the reserved name a request Host belongs to, and
// whether it is a live door.
//
// ONLY THE `id.` HOST. That is where a WebAuthn ceremony runs, and it is the
// only door host a request can legitimately reach this binary on -- `app.`
// goes to the edge and `api.` to the bff, both by Ingress rule. Accepting
// either of those here would recognise a name on a path that cannot produce
// it, and every label this function accepts is one an attacker can put in
// front of a domain they own.
//
// The Host is not trusted either way: it is stripped to a CANDIDATE name and
// that name is looked up against a live row. What the narrowing buys is that a
// forged `app.` Host cannot even reach the lookup.
func (d *DoorResolver) ReservedNameFor(ctx context.Context, host string) (string, bool) {
	name, _ := d.NameAt(ctx, host)
	return name, name != ""
}

// NameAt is ReservedNameFor for a caller that turns people away from a host that is
// no live door's, for which the name is "". An error is no answer: the host would be
// a door's that is not on the list this process has, and the list could not be read
// again.
func (d *DoorResolver) NameAt(ctx context.Context, host string) (reservedName string, err error) {
	name, ok := reservedNameFromDoorHost(host, frontdoor.AccountRoleID)
	if !ok {
		return "", nil
	}
	if _, live, unread := d.lookup(ctx, name); !live {
		return "", unread
	}
	return name, nil
}

// LiveDoor returns the bare id of the account whose live front door has this
// reserved name. The name is matched as written, against the set
// ReservedNameFor reads.
//
// A LIVE DOOR WHOSE ROW NAMES NO ACCOUNT IS NOT OK HERE, though it still
// scopes a ceremony: a caller asks this to know the account it will act in, and
// has nothing to fall back to.
func (d *DoorResolver) LiveDoor(ctx context.Context, reservedName string) (account string, ok bool) {
	account, _, _ = d.lookup(ctx, reservedName)
	return account, account != ""
}

// Load reads the live set again when it is older than doorCacheTTL, and says why
// when it cannot. This resolver then goes on with the set it had, which is empty
// before the first read, and answers as if that were the set of now. A caller that
// would refuse somebody for a door that is not in it goes by that error first, so that
// a failure of this node is not told to them as an answer (NameAt and
// Config.AssistantResource). Where a refusal is for good, it then reads the list to its
// end (Config.AssistantDoorOpen).
func (d *DoorResolver) Load(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	fresh := time.Since(d.loaded) < doorCacheTTL
	d.mu.RUnlock()
	if fresh {
		return nil
	}
	return d.refresh(ctx)
}

// reservedNameFromDoorHost strips ONE named door label off a host.
//
// The label is a parameter rather than a set, so each caller states which of
// the three it can legitimately see: the ceremony sees `id.`, a redirect URI
// names `app.`, and nothing here ever sees `api.`.
func reservedNameFromDoorHost(host string, role frontdoor.AccountRole) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "", false
	}
	// Strip a port: a Host header carries one and a reserved name never does.
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")

	rest, ok := strings.CutPrefix(h, string(role)+".")
	if !ok || rest == "" {
		return "", false
	}
	// A reserved name is a client's own multi-label domain.
	if !strings.Contains(rest, ".") {
		return "", false
	}
	return rest, true
}

// lookup answers from the cache, refreshing the whole live set when it is
// stale: whether a name is a live door's, and of which account. unread says why
// that refresh failed. The last good set answers then: a door on it is live, and one
// that is not on it may be.
//
// THE WHOLE SET, not the one name. A per-name read would be a database round
// trip on every sign-in attempt for every host, including the ones that are
// not doors at all -- which is a lookup an unauthenticated caller can drive by
// choosing a Host header. One read of a set bounded by the number of accounts
// an operator typed, once a minute, cannot be driven by anybody.
func (d *DoorResolver) lookup(ctx context.Context, name string) (account string, live bool, unread error) {
	if d == nil {
		return "", false, nil
	}
	unread = d.Load(ctx)
	account, live = d.known(name)
	return account, live, unread
}

// known answers from the set as it is, without reading it again.
func (d *DoorResolver) known(name string) (account string, live bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	account, live = d.doors[name]
	return account, live
}

func (d *DoorResolver) refresh(ctx context.Context) error {
	if d.engine == nil {
		return nil
	}
	res, err := d.engine.Execute(doorActorContext(ctx), "query "+openDoorsQuery+"()")
	if err != nil && d.undeclared() {
		err = nil // nothing that could be read, now or later: an empty set
	}
	if err != nil {
		// A FAILED REFRESH KEEPS THE LAST GOOD SET AND DOES NOT EXTEND ITS
		// LIFETIME. Clearing it would take every client's sign-in down for as
		// long as the database was unreachable; marking it fresh would hide a
		// permanent failure behind a set that never changes again. Keeping the
		// values and leaving `loaded` alone means the next request tries
		// again, which is what a transient failure deserves.
		return err
	}
	doors := map[string]string{}
	addLiveDoors(doors, res)
	d.keep(doors)
	return nil
}

// readAll reads the live set now and to its end, whatever this process or the engine
// still has of it, and keeps it. A list that the engine cuts and cannot go on with is
// an error, and leaves the set as it was.
//
// The set of a minute, which every other question is answered from, may be older than
// a door and shorter than the list. That is good enough to find a door on it, and not
// to say that there is none (AssistantDoorOpen).
func (d *DoorResolver) readAll(ctx context.Context) (map[string]string, error) {
	doors := map[string]string{}
	if d.engine == nil {
		return doors, nil
	}
	err := memql.WalkQueryPages(doorActorContext(ctx), d.engine.Execute, "query "+openDoorsQuery+"()", everyPageBudget,
		func(page *memql.ExecuteResult) error {
			addLiveDoors(doors, page)
			return nil
		})
	if err != nil && !d.undeclared() {
		return nil, err
	}
	d.keep(doors)
	return doors, nil
}

// addLiveDoors adds the live doors among a result's rows to a set.
func addLiveDoors(doors map[string]string, res *memql.ExecuteResult) {
	for _, row := range memql.MaterializeRows(res) {
		status, _ := row["status"].(string)
		if status != "live" {
			continue
		}
		if n, _ := row["reservedName"].(string); n != "" {
			account, _ := row["accountId"].(string)
			doors[n] = memql.BareShortId(account)
		}
	}
}

func (d *DoorResolver) keep(doors map[string]string) {
	d.mu.Lock()
	d.doors = doors
	d.loaded = time.Now()
	d.mu.Unlock()
}

// undeclared reports whether the engine says that no part of this instance
// declares the query of the live doors. An app declares it. Without one there are
// no front doors, and a node that took this for a failure would never get past it.
func (d *DoorResolver) undeclared() bool {
	engine, ok := d.engine.(interface {
		Functions() *memql.FunctionRegistry
	})
	if !ok || engine.Functions() == nil {
		return false // it cannot be told
	}
	return !engine.Functions().Declares(openDoorsQuery)
}

func doorActorContext(ctx context.Context) context.Context {
	claims := map[string]any{"sub": systemFrontDoorActor, "role": "owner"}
	ctx = auth.ContextWithClaims(ctx, claims)
	ctx = auth.ContextWithToken(ctx, auth.BuildTokenInfo(claims))
	ctx = auth.ContextWithAccess(ctx, &auth.AccessContext{
		UserId: systemFrontDoorActor,
		Role:   auth.RoleOwner,
	})
	return auth.ContextWithInternalOrigin(ctx)
}

// String is here so a DoorResolver in a log line says something useful rather
// than a pointer.
func (d *DoorResolver) String() string {
	if d == nil {
		return "account front doors: none"
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return fmt.Sprintf("account front doors: %d live", len(d.doors))
}

// ---------------------------------------------------------------------------
// The installed resolver
// ---------------------------------------------------------------------------

// installedDoors is the one DoorResolver this process uses.
//
// # WHY A PACKAGE-LEVEL VALUE RATHER THAN A THREADED DEPENDENCY
//
// Six call sites decide whether a redirect URI is registered
// (ClientAllowsRedirectURI), and they live in four packages -- http, web,
// magiclink's issuer and its verifier -- each with its own constructor and its
// own Config copy. Threading a resolver through all four would add a field to
// four types and a wiring line to four call sites in app/, for a value that is
// one per process and never changes after boot.
//
// The precedent is the RBAC catalog (memql#5166), which is installed into
// component/auth as the ONE resolver every Capable call reads, for the same
// reason: it is infrastructure the whole process shares, and a copy per
// consumer is a copy that can disagree.
//
// UNSET IS THE SAFE STATE. A process that never installs one -- a test, a node
// with no graph handle -- resolves no doors, so every redirect falls back to
// the statically registered set and every ceremony to the cluster's own
// relying party. That is exactly the behaviour before doors existed.
var installedDoors struct {
	mu sync.RWMutex
	d  *DoorResolver
}

// InstallDoorResolver installs the process-wide resolver. Called once from
// app/ when the identity node has an engine.
func InstallDoorResolver(d *DoorResolver) {
	installedDoors.mu.Lock()
	installedDoors.d = d
	installedDoors.mu.Unlock()
}

// Doors returns the installed resolver, or nil.
func Doors() *DoorResolver {
	installedDoors.mu.RLock()
	defer installedDoors.mu.RUnlock()
	return installedDoors.d
}
