package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/provenance"
)

// Seed-write resilience knobs. A full-stack release roll restarts every
// node-type's replicas at once; the combined connection demand momentarily
// exceeds the Postgres ceiling and seed materialization writes fail in a burst
// with SQLSTATE 53300 (remaining connection slots reserved). Rather than
// ERROR-drop the seed, treat 53300 as TRANSIENT and retry with a jittered,
// lengthening backoff so a momentary surge never loses a seed row. The window
// (~sum of base*attempt) comfortably outlasts the observed ~3s startup storm.
const (
	seedWriteMaxAttempts = 6
	seedWriteBaseBackoff = 300 * time.Millisecond
)

// What a sweep could not do is tried again after seedRetryFirst, and from then
// on after twice as long each time, up to seedRetryMost. See tryAgain.
const (
	seedRetryFirst = 5 * time.Second
	seedRetryMost  = time.Minute
)

// seedMaterializerActor is the synthetic actor every materializer
// mutation runs as. Mutations require an actor (for createdBy
// stamping); the materializer runs from a Go startup goroutine with
// no auth context, so we mint one here. The `system:` prefix flips
// isSystemActor() true downstream so any validators that gate writes
// on "must be a system actor" let the seed-materializer through.
const seedMaterializerActor = "system:seedMaterializer"

// systemActorContext wraps ctx with a TokenInfo for the seed
// materializer's synthetic system actor. Every Execute call the
// materializer makes goes through this so mutations see a non-empty
// actor and don't fail with "no actor found in context".
//
// It ALSO stamps an AccessContext with Role: RoleOwner, beside the
// TokenInfo rather than instead of it, so isSystemActor's
// actor-string-prefix check ("system:seedMaterializer") keeps gating every
// validator that requires a system actor.
//
// Why it is needed: createdBy and a DSL body's `actor.X` expression read
// TWO DIFFERENT context surfaces -- TokenInfo/claims for the
// engine-intrinsic createdBy stamp, AccessContext for everything else,
// INCLUDING the row-authz WRITE guard's cluster-owner escape
// (rowAuthzIsClusterOwner reads AccessContext only; see
// rowauthz_enforce.go). A seed whose target concept is UNDECLARED tier
// passes guardRowAuthzWrite's `decl == nil` branch whatever the actor; one
// whose concept declares a tier -- clusterOwner alone, or an owner field
// beside clusterOwner -- is admitted by the escape below. RE-materializing
// it -- every boot after the first, since the id already has a row --
// walks the SAME read-merge-then-guard path update/delete take. Without
// this stamp that write is refused every time: rowAuthzIsClusterOwner(ctx)
// reads auth.AccessFromContext(ctx), which would never be set here, so it
// denies unconditionally. Only the FIRST-ever materialization (no prior
// row -> guardRowAuthzWrite has nothing to enforce) would work, which is
// the kind of gap a re-seed-after-delete test catches and a
// first-boot-only test does not.
//
// Role must be RoleOwner specifically, not RoleWriter --
// AccessContext.IsClusterOwner() reads Role == RoleOwner and nothing else,
// which is why auth.ContextWithUserActor is NOT a substitute (it hardcodes
// RoleWriter). Only the AccessContext carries the owner role: the
// claims/TokenInfo deliberately keep `"role": "system"` (see above), so
// isSystemActor's callers still see a system actor.
func systemActorContext(ctx context.Context) context.Context {
	return instanceContext(ctx, seedMaterializerActor)
}

// ContextAsInstance is the context of the instance's own work under a system
// actor of the caller's naming, such as "system:app:<name>": the context the
// start-up seeding runs under, owned by no person and holding no rank. It is for
// trusted work only, such as an app serving what it has published. A read under
// it goes by the kind's rule like anybody's, with the owner role: it sees every row
// of a kind that ShowsTheInstanceEveryRow, and of any other some of them or none.
// An actor outside "system:" is refused.
func ContextAsInstance(ctx context.Context, actor string) (context.Context, error) {
	actor = strings.TrimSpace(actor)
	if !auth.IsSystemActorId(actor) || actor == strings.TrimSpace(seedMaterializerActor) {
		return nil, fmt.Errorf("%q is not a system actor of its own: name one under system:", actor)
	}
	return instanceContext(ctx, actor), nil
}

func instanceContext(ctx context.Context, actor string) context.Context {
	claims := map[string]any{"sub": actor, "role": "system"}
	ctx = auth.ContextWithToken(ctx, &auth.TokenInfo{
		Subject: actor,
		Claims:  claims,
	})
	return auth.ContextWithAccess(ctx, &auth.AccessContext{
		UserId: actor,
		Role:   auth.RoleOwner,
		// The seed materializer holds no rung on the role ladder, so the
		// rank rules skip it. A boot seed refused as a peer-write is a
		// cluster that will not finish starting.
		Unranked: true,
		// And SYNTHETIC -- the boot seed is the cluster acting, and its rows
		// are the deployment's rather than any principal's.
		Synthetic: true,
	})
}

// SeedMaterializer turns parsed seed declarations into materialized
// concept rows. Two trigger paths:
//
//  1. Start() runs a startup sweep: walks every registered seed and
//     materializes its rows. Global seeds become one row in _system;
//     perUser seeds iterate v1:identity:user and produce one row per
//     user. Idempotency comes from the underlying insert path's
//     deterministic-id semantics -- memql is time-series, so repeat
//     inserts with the same id stamp a new version but reads still
//     see one logical row.
//
//  2. After the sweep, Start() subscribes to
//     graph.node.created.v1:identity:user. When a new user lands,
//     the materializer re-runs the perUser sweep just for that one
//     user. Global seeds are skipped (they don't fan out per user).
//
// The materializer delegates row writes to existing concept mutations
// (createItem for v1:catalog:item, etc.) so the platform
// has a single canonical write path. The convention is:
//
//	use <namespace>.<conceptName>   ->  create<ConceptName>
//
// NOT mutationCreate<ConceptName>: construct names carry no kind prefix,
// so a seed author who names their mutation mutationCreateFoo leaves the
// materializer looking for createFoo, and the write fails at runtime.
//
// Each seed body field maps to a same-named mutation arg. The
// concept's id field name follows the same case-corrected pattern:
//   - item        ->  itemId
//   - itemVariant ->  itemVariantId
//   - partition   ->  partitionId
//
// For @scope("perUser") the materializer computes the id as
// `<seedName>-<userId>` and passes it as `<conceptName>Id` along with
// `ownerUserId=<userId>`. The body must NOT declare its own id (the
// loader's compileSeedDecl rejects that).
type SeedMaterializer struct {
	engine   *MemQLEngine
	registry *SeedRegistry

	mu          sync.Mutex
	started     bool
	unsubscribe func()
	// stopTrying ends what is still tried again, and trying is that of the
	// sweep. retryFirst and retryMost are seedRetryFirst and seedRetryMost:
	// nothing sets them outside a test.
	stopTrying            context.CancelFunc
	trying                sync.WaitGroup
	retryFirst, retryMost time.Duration
}

// NewSeedMaterializer wires a materializer to the engine + registry.
// Both must be non-nil; the materializer doesn't usefully exist
// without a write path or a list of seeds.
func NewSeedMaterializer(engine *MemQLEngine, registry *SeedRegistry) *SeedMaterializer {
	return &SeedMaterializer{engine: engine, registry: registry, retryFirst: seedRetryFirst, retryMost: seedRetryMost}
}

// undone is a piece of a sweep that could not be done: what it is, why, and how
// it is tried again, which answers what is left of it then.
type undone struct {
	what  string
	why   error
	again func(context.Context) []undone
}

// attempt does one thing, which is itself what is left when it fails.
func attempt(ctx context.Context, what string, thing func(context.Context) error) []undone {
	err := thing(ctx)
	if err == nil {
		return nil
	}
	return []undone{{what, err, func(ctx context.Context) []undone { return attempt(ctx, what, thing) }}}
}

// tryAgain does what a sweep has left until nothing is, for as long as ctx
// lasts. THE LOG NAMES WHAT IS LEFT, AND WHY, once: when this begins, and when it
// is no longer the same. So a row that can never be written, or never be looked
// at, is named there and not repeated. One more line says that nothing is left.
//
// What is still to be written counts for the catalog as the program ships it
// (rbac_catalog_shipped.go), and each round may have written some: so the
// catalog's rows are read again after it.
func (m *SeedMaterializer) tryAgain(ctx context.Context, left []undone) {
	logger, named := m.engine.Logger, ""
	for wait := m.retryFirst; len(left) > 0; wait = min(2*wait, m.retryMost) {
		var names, reasons []string
		for _, u := range left {
			names, reasons = append(names, u.what), append(reasons, u.what+": "+u.why.Error())
		}
		if now := strings.Join(names, "\n"); now != named && ctx.Err() == nil {
			named = now
			if logger != nil {
				logger.Warn("seed materializer: not everything could be done; what is left is tried again until it is",
					"count", len(left), "left", reasons, "next", wait.String())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		todo := left
		left = nil
		for _, u := range todo {
			left = append(left, u.again(ctx)...)
		}
		m.engine.globalSeedsSwept()
	}
	if named != "" && logger != nil {
		logger.Info("seed materializer: what was left is done")
	}
}

// Start runs the startup sweep + sets up the runtime user-create
// hook. Idempotent (calling twice is a no-op). The sweep is
// synchronous; it returns once every seed has been materialized or
// has failed to be. What failed is tried again, by tryAgain, for as
// long as the engine runs, and not only for as long as ctx lasts.
func (m *SeedMaterializer) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return nil
	}
	if m.engine == nil || m.registry == nil {
		return fmt.Errorf("seed materializer: engine + registry must be non-nil")
	}

	logger := m.engine.Logger

	allSeeds := m.registry.All()
	perUser := m.registry.PerUser()
	globalCount := len(allSeeds) - len(perUser)

	if logger != nil {
		logger.Info("seed materializer: startup sweep starting",
			"totalSeeds", len(allSeeds),
			"globalSeeds", globalCount,
			"perUserSeeds", len(perUser),
			"perUserNames", seedNames(perUser))
	}

	// Global seeds first -- they don't depend on user state.
	var left []undone
	for _, def := range allSeeds {
		if def.Scope == "global" {
			left = append(left, attempt(ctx, "seed "+def.Name, func(ctx context.Context) error { return m.materializeGlobal(ctx, def) })...)
		}
	}
	m.engine.globalSeedsSwept()

	// Per-user seeds: walk the existing user list and materialize each.
	if len(perUser) > 0 {
		left = append(left, m.sweepUsers(ctx)...)
	}

	running, stop := context.WithCancel(m.engine.lifetime())
	m.stopTrying = stop

	// Runtime hook: re-run perUser materialization on every new user.
	if bus := m.engine.EventBus(); bus != nil && len(perUser) > 0 {
		m.unsubscribe = bus.Subscribe(
			"graph.node.created.v1:identity:user",
			func(ev events.Event) {
				userId := extractUserIdFromEvent(ev)
				if userId == "" {
					return
				}
				// Use a fresh context so a slow handler doesn't get
				// canceled by Start's ctx going away. The bus's
				// own lifecycle wraps this.
				bgCtx := context.Background()
				m.tryAgain(running, m.seedsOfUser(bgCtx, userId))
			},
		)
	}

	// Account group backfill. Every active account gets its group, the
	// self account included. An automation covers accounts as they are
	// created; nothing but this covers an account that has no group,
	// whose people would otherwise reach none of their work, with every
	// screen looking correct.
	//
	// Idempotent by the derived id rather than by this call site, so it is
	// a read per account and no writes on every boot after the first.
	// Best-effort: boot continues past a failure, which is tried again.
	left = append(left, m.sweepAccounts(ctx)...)

	m.trying.Go(func() { m.tryAgain(running, left) })
	m.started = true
	if logger != nil {
		logger.Info("seed materializer: startup sweep complete",
			"perUserSeeds", len(perUser),
			"globalSeeds", len(m.registry.All())-len(perUser))
	}
	return nil
}

// sweepUsers writes the seeds of every user there is.
func (m *SeedMaterializer) sweepUsers(ctx context.Context) (left []undone) {
	users, err := m.listUserIds(ctx)
	if err != nil {
		return []undone{{"the per-user seeds", err, m.sweepUsers}}
	}
	for _, userId := range users {
		left = append(left, m.seedsOfUser(ctx, userId)...)
	}
	if m.engine.Component != nil && m.engine.Logger != nil {
		m.engine.Logger.Info("seed materializer: per-user sweep",
			"userCount", len(users),
			"perUserSeedCount", len(m.registry.PerUser()),
			"left", len(left))
	}
	return left
}

// seedsOfUser writes one user's seeds.
func (m *SeedMaterializer) seedsOfUser(ctx context.Context, userId string) (left []undone) {
	for _, def := range m.registry.PerUser() {
		left = append(left, attempt(ctx, "seed "+def.Name+" of "+userId, func(ctx context.Context) error { return m.materializePerUser(ctx, def, userId) })...)
	}
	return left
}

// Stop tears down the runtime event subscription, and returns when
// nothing of the sweep is tried again any more. Safe to call
// without Start.
func (m *SeedMaterializer) Stop(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopTrying != nil {
		m.stopTrying()
		m.trying.Wait()
	}
	if m.unsubscribe != nil {
		m.unsubscribe()
		m.unsubscribe = nil
	}
	m.started = false
	return nil
}

// materializeGlobal writes one row for a @scope("global") seed. The
// seed body's `id` field provides the row id; remaining body fields
// flow through to the concept's create<ConceptName>. The
// per-seed provenance is stamped on ctx here so the engine's row-
// construction layer can persist {kind: "seed", name: <seedName>}
// as the row's intrinsic provenance field.
func (m *SeedMaterializer) materializeGlobal(ctx context.Context, def *SeedDefinition) error {
	idVal, ok := def.Body.fields["id"]
	if !ok || idVal.kind != seedString {
		return fmt.Errorf("global seed %q must declare a string `id` field", def.Name)
	}
	args := buildArgsFromBody(def.Body, def.UseConcept, idVal.str, "")
	return m.writeUnlessCurrent(ctx, def, idVal.str, args)
}

// writeUnlessCurrent writes a seed's row, unless it stands there as the seed has
// it already.
func (m *SeedMaterializer) writeUnlessCurrent(ctx context.Context, def *SeedDefinition, rowId string, args map[string]any) error {
	current, err := m.seedRowIsCurrent(ctx, def, rowId, args)
	if err != nil {
		return fmt.Errorf("look at the row: %w", err)
	}
	if current {
		return nil
	}
	ctx = provenance.ContextWithProvenance(ctx, provenance.Seed(def.Name))
	return m.invokeCreateMutation(ctx, def.UseConcept, args)
}

// seedRowIsCurrent reports whether the row a seed is about to write already
// holds, key for key, everything the write would carry -- in which case the
// write is skipped. Without it every boot appends a fresh VERSION of every
// seed row, and each version raises the catalog-reload event on every node
// for a change that has not happened. A missing row, or any key the row lacks
// or disagrees on, answers false: write.
//
// A LOOK THAT FAILS IS AN ERROR, AND NO REASON TO WRITE. The row may hold what
// somebody changed, a right that was switched off for one, and a write over it
// would be the end of that.
//
// NOR IS A ROW THAT THE KIND KEEPS FROM THE INSTANCE A MISSING ONE. A statement of the
// instance's own goes by the kind's rule, so this look goes by the row's id past every
// rule, as the write looks at what it writes over (loadPriorRow), and for its reason.
// Nobody is shown the row.
func (m *SeedMaterializer) seedRowIsCurrent(ctx context.Context, def *SeedDefinition, rowId string, args map[string]any) (bool, error) {
	if m == nil || m.engine == nil || def == nil || rowId == "" {
		return false, nil
	}
	conceptId, err := m.canonicalSeedConceptID(def)
	if err != nil {
		return false, err
	}
	id := rowId
	if !strings.HasPrefix(id, conceptId+":") {
		id = conceptId + ":" + id
	}
	stored, err := m.engine.loadLatestNodes(ctx, []string{id}, nil)
	if err != nil {
		return false, err
	}
	node, ok := stored[id]
	if !ok || node.Concept != conceptId {
		return false, nil
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		return false, fmt.Errorf("read what %s holds: %w", id, err)
	}
	// Seeds use bare relationship ids; the stored payload carries canonical
	// ids. Compare the same representation the write path produces, or every
	// replica appends a version of an unchanged relationship on every boot.
	expected := cloneAnyMap(args)
	if err := m.engine.canonicalizeRelationshipFields(ctx, conceptId, expected); err != nil {
		return false, err
	}
	if err := m.engine.canonicalizeRelationshipFields(ctx, conceptId, payload); err != nil {
		return false, nil // it names what the seed cannot: the two differ
	}
	return seedArgsMatchPayload(expected, payload, def.UseConcept+"Id"), nil
}

// seedArgsMatchPayload compares every arg the create mutation would receive
// against the stored payload, both sides normalized through JSON so a Go int
// and a decoded float64 compare as the number they are. Keys named in skip
// (the synthetic id arg) are not payload fields and are ignored. A key absent
// from the payload counts as a difference: the mutation may transform it, and
// "write" is the safe answer.
func seedArgsMatchPayload(args, payload map[string]any, skip ...string) bool {
	skipped := map[string]struct{}{}
	for _, k := range skip {
		skipped[k] = struct{}{}
	}
	for k, want := range args {
		if _, ok := skipped[k]; ok {
			continue
		}
		got, ok := payload[k]
		if !ok {
			return false
		}
		if !jsonEquivalent(want, got) {
			return false
		}
	}
	return true
}

func jsonEquivalent(a, b any) bool {
	na, err := jsonRoundTrip(a)
	if err != nil {
		return false
	}
	nb, err := jsonRoundTrip(b)
	if err != nil {
		return false
	}
	return reflect.DeepEqual(na, nb)
}

func jsonRoundTrip(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// materializePerUser writes one row for a (perUser seed, user)
// pair. Dedup keys off (concept, payload.ownerUserId, provenance.name)
// rather than a deterministic id string: the canonical id format
// already carries the concept in the middle position, and the seed
// name is captured in row provenance, so the row's shortId can be
// opaque. On first sweep for a (seed, user) we mint a UUID; on
// subsequent sweeps we look up the existing row and reuse its id so
// the time-series append-only insert lands as a new version of the
// same logical row instead of a parallel one.
func (m *SeedMaterializer) materializePerUser(ctx context.Context, def *SeedDefinition, userId string) error {
	if userId == "" {
		return fmt.Errorf("empty userId for per-user seed %q", def.Name)
	}
	rowId, err := m.lookupOrMintPerUserId(ctx, def, userId)
	if err != nil {
		return fmt.Errorf("dedup lookup: %w", err)
	}
	args := buildArgsFromBody(def.Body, def.UseConcept, rowId, userId)
	return m.writeUnlessCurrent(ctx, def, rowId, args)
}

// lookupOrMintPerUserId returns the existing perUser-seed row id for
// (def, userId) if one is already present, or a deterministic
// `<seedName>-<userShortId>` id otherwise. The deterministic-id path
// matches what the type-level docstring promises (see "For
// @scope("perUser") the materializer computes the id as
// `<seedName>-<userId>`" above) and is the load-bearing invariant
// for cluster boot: every node's startup sweep computes the SAME id
// for the same (seed, user) pair, so the racing inserts collapse to
// versions of one logical row via memql's (id, createdAt) primary
// key. A fresh UUID per call would break cluster boot: N nodes racing
// would produce N distinct rows for the same logical row.
//
// The lookup comes first so re-runs after the first successful
// materialization (subsequent startup sweeps, user-create re-fires)
// keep returning the row's original id, even one that is not the
// deterministic id (an opaque UUID). So a lookup that fails is an
// error and not "no row": a second row beside that one would be the
// user's for good.
func (m *SeedMaterializer) lookupOrMintPerUserId(ctx context.Context, def *SeedDefinition, userId string) (string, error) {
	conceptId, err := m.canonicalSeedConceptID(def)
	if err != nil {
		return "", err
	}
	query := buildPerUserDedupQuery(def, userId, conceptId)
	result, err := m.engine.Execute(systemActorContext(ctx), query)
	if err != nil {
		// With the EXACT built query string, so that a parse failure is
		// self-diagnosing: the log names the failing input (e.g. a
		// divergent concept id or a lexer-tripping bare colon RHS)
		// instead of just the opaque "unexpected token after
		// expression" error. It holds no secret.
		return "", fmt.Errorf("%s: %w", query, err)
	}
	if result != nil && result.Bundle != nil {
		for _, node := range result.Bundle.Nodes {
			if node != nil && node.Id != "" {
				return node.Id, nil
			}
		}
	}
	return deterministicPerUserSeedId(def, userId), nil
}

// buildPerUserDedupQuery builds the dedup-lookup query that finds an
// already-materialized perUser-seed row for (def, userId).
//
// EVERY colon-bearing RHS -- the concept id, the canonical
// `v1:identity:user:<uuid>` userId, and the provenance name -- goes
// through dslStringLiteral, which JSON-quotes the value. Quoting is
// what keeps a colon-bearing id from being parsed as a bare expression
// that trips the expression parser with
// "unexpected token after expression: \":\"".
//
// That includes the `concept==` RHS, for two reasons:
//
//  1. The lexer (component/language/parser/lexer.go scanIdentifier)
//     only folds a `:` into an identifier when the NEXT char is a
//     LETTER; a `:` followed by a non-letter (digit, hyphen, EOF, ...)
//     terminates the token. So a bare colon-bearing RHS only parses by
//     luck of "every concept-id segment starts with a letter" -- a
//     fragile invariant. A concept id that doesn't satisfy it would
//     split into stray `:` tokens.
//  2. Quoting the concept RHS is SAFE: `concept=="v1:catalog:item"`
//     parses via parseViaLangparser AND still resolves in
//     extractConceptFromExpression (executor_filter.go), which reads
//     node.Value.(string) -- identical for bare vs quoted RHS.
//
// Pure (no engine / no IO) so a test can assert the built query
// parses without standing up an engine.
// conceptId is the canonical concept id the caller resolved (e.g.
// "v1:catalog:item"). It is passed in -- rather than rebuilt from
// def.UseNamespace here -- because the signature-form seed binding leaves
// UseNamespace empty, and `fmt.Sprintf("v1:%s:%s", "", "item")` would
// produce the malformed "v1::item", whose registry lookup always fails,
// silently disabling the dedup guard and logging a fallback WARN every
// seed sweep. The caller (lookupOrMintPerUserId) resolves the real
// canonical id via the concept registry.
func buildPerUserDedupQuery(def *SeedDefinition, userId, conceptId string) string {
	return fmt.Sprintf(
		// `&&`, not `;`. This string is PARSED -- the dedup
		// lookup runs it -- and the parser refuses the `;` connective,
		// which would fail every per-user seed's dedup guard and log the
		// fallback WARN this function's own comment above describes.
		`concept==%s && payload.ownerUserId==%s && provenance.name==%s`,
		dslStringLiteral(conceptId), dslStringLiteral(userId), dslStringLiteral(def.Name),
	)
}

// canonicalSeedConceptID resolves a per-user seed's bound concept to its
// canonical id (e.g. "v1:catalog:item"). When the parser captured the
// namespace (Form B `use <ns>.<concept>`) it is honoured directly; for
// the signature form, where UseNamespace is empty, the bare
// concept name is resolved through the registry by the same trailing-
// segment match the loader's ConceptResolver uses. Where two domains have a
// concept of that name, it is the one that create<Concept> writes. Returns an
// error (never a malformed "v1::<concept>") when there is none.
func (m *SeedMaterializer) canonicalSeedConceptID(def *SeedDefinition) (string, error) {
	if def == nil || def.UseConcept == "" {
		return "", fmt.Errorf("seed has no concept binding")
	}
	var reg memoryNodes.Registry
	if m != nil && m.engine != nil {
		reg = m.engine.Concepts()
	}
	// Explicit namespace (Form B): honour it, verifying against the
	// registry when one is available.
	if def.UseNamespace != "" {
		id := fmt.Sprintf("v1:%s:%s", def.UseNamespace, def.UseConcept)
		if reg == nil {
			return id, nil
		}
		if _, err := reg.Get(id); err == nil {
			return id, nil
		}
		// Fall through to bare-name resolution: the declared namespace
		// didn't resolve, so trust the concept name over a stale binding.
	}
	if reg == nil {
		return "", fmt.Errorf("no concept registry to resolve bare concept %q", def.UseConcept)
	}
	id, err := NewConceptResolver(reg).resolveBareConceptName(def.UseConcept)
	if err != nil {
		if m.engine.functions != nil {
			if write, ok := m.engine.functions.Lookup("create" + ucFirst(def.UseConcept)); ok && write.BoundConcept != "" {
				return write.BoundConcept, nil
			}
		}
		return "", fmt.Errorf("resolve bare concept %q: %w", def.UseConcept, err)
	}
	return id, nil
}

// dslStringLiteral renders a value as a DSL string literal safe to drop
// into any comparison RHS. JSON encoding gives correct escaping of
// quotes, backslashes, and control characters, and -- crucially --
// wraps colon-bearing ids in double quotes so the embedded `:`
// is part of the string literal rather than a stray token the
// expression parser chokes on.
func dslStringLiteral(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// deterministicPerUserSeedId computes `<seedName>-<userShortId>` --
// the id every concurrent materializer run lands on for the same
// (seed, user) pair. The user's canonical prefix
// (`v1:identity:user:`) is stripped so the resulting shortId stays
// readable; the bare userId tail already carries enough entropy to
// uniquely identify the user inside the seed's namespace.
//
// Pure (no engine / no IO) so it's safe to call from the racing-
// inserts test.
func deterministicPerUserSeedId(def *SeedDefinition, userId string) string {
	bare := strings.TrimPrefix(userId, "v1:identity:user:")
	return def.Name + "-" + bare
}

// invokeCreateMutation builds the canonical `create<Concept>` invocation
// string and dispatches it through the engine.
//
// MemQL mutation calls accept object-literal args with BARE identifier
// keys (`{key: value, ...}`), not JSON-style quoted keys: the mutation
// parser rejects raw json.Marshal output, and the materializer would
// look like it ran with no rows landing. renderArgsObject below emits
// the bare-key form recursively (nested objects, string arrays, etc.).
//
// The ctx gets wrapped in systemActorContext before Execute so the
// mutation's createdBy stamp resolves to the synthetic
// system:seedMaterializer actor instead of failing with "no actor
// found in context".
func (m *SeedMaterializer) invokeCreateMutation(ctx context.Context, conceptName string, args map[string]any) error {
	mutationName := "create" + ucFirst(conceptName)
	rendered, err := renderArgsCallList(args)
	if err != nil {
		return fmt.Errorf("render args: %w", err)
	}
	query := fmt.Sprintf("%s(%s)", mutationName, rendered)
	if err := m.executeSeedWriteWithRetry(ctx, query); err != nil {
		return fmt.Errorf("%s: %w", mutationName, err)
	}
	return nil
}

// executeSeedWriteWithRetry runs a seed mutation, treating a connection-slot
// storm (SQLSTATE 53300, the all-nodes surge of a full-stack roll) as a
// TRANSIENT condition: it backs off with a jittered, lengthening delay and
// retries instead of dropping the seed, so a momentary surge never loses a row.
// Non-transient errors return immediately. The seed writes are idempotent at
// the row level (global seeds key off a stable id; per-user off (concept,
// owner, provenance)), so a retried write converges rather than duplicating.
func (m *SeedMaterializer) executeSeedWriteWithRetry(ctx context.Context, query string) error {
	var logger *slog.Logger
	if m.engine != nil {
		logger = m.engine.Logger
	}
	return retryOnDBSurge(ctx, logger, func() error {
		// INTERNAL ORIGIN. Call origin defaults to CLIENT, and
		// `createRole` / `createCapability` are @serverOnly -- a client
		// reaching the raw mutation would write a role with no rank bound
		// and no grants-a-subset-of-the-caller's check. The boot seed is
		// trusted server-side Go by definition (it is the cluster writing
		// its own catalog), and the read half of this materializer already
		// stamps the same thing. Without it the five base roles do not
		// materialize and a fresh cluster boots with no ladder at all.
		_, err := m.engine.Execute(auth.ContextWithInternalOrigin(systemActorContext(ctx)), query)
		return err
	})
}

// retryOnDBSurge runs `do`, retrying only on a transient DB connection surge
// with a jittered, lengthening backoff. Extracted from the engine call so it is
// unit-testable with a scripted closure (the engine itself is a concrete type).
func retryOnDBSurge(ctx context.Context, logger *slog.Logger, do func() error) error {
	var err error
	for attempt := 1; attempt <= seedWriteMaxAttempts; attempt++ {
		if err = do(); err == nil || !isTransientDBSurge(err) {
			return err
		}
		if attempt == seedWriteMaxAttempts {
			break
		}
		// Jittered linear backoff: base*attempt + [0,base) jitter, so the
		// ~20-pod surge doesn't re-converge into a synchronized retry storm.
		backoff := time.Duration(attempt)*seedWriteBaseBackoff + time.Duration(rand.Int63n(int64(seedWriteBaseBackoff)))
		if logger != nil {
			logger.Warn("seed materializer: transient DB connection surge; backing off and retrying",
				"attempt", attempt, "maxAttempts", seedWriteMaxAttempts, "backoff", backoff.String())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
	return err
}

// isTransientDBSurge reports whether a DB error is the connection-slot
// exhaustion of a full-stack roll (SQLSTATE 53300) or a transient connection
// drop -- worth backing off and retrying rather than ERROR-dropping the seed.
// Conservative: a validation/logic error must NOT be retried.
func isTransientDBSurge(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "53300") || // too_many_connections / remaining connection slots reserved
		strings.Contains(s, "remaining connection slots are reserved") ||
		strings.Contains(s, "too many clients already") ||
		strings.Contains(s, "connection refused") ||
		strings.Contains(s, "connection reset") ||
		strings.Contains(s, "the database system is") // starting up / in recovery
}

// renderArgsObject emits a MemQL object literal with bare identifier
// keys: `{name: "Starter", settings: {visible: true, tags: ["new"]}}`.
// Recurses into nested maps and arrays so the seed body's nested
// blocks round-trip cleanly through the mutation arg parser.
//
// Keys are emitted in sorted order so failure-mode logs are stable
// across runs (helpful when diffing a failed materialization).
// renderArgsCallList renders the named-args invocation body `k: v, ...`:
// renderArgsObject without the outer object braces, since the call form
// `name(k: v, ...)` takes no `{...}` wrapper (the parser rejects one).
// Empty args render "" -> `name()`.
func renderArgsCallList(args map[string]any) (string, error) {
	obj, err := renderArgsObject(args)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimPrefix(obj, "{"), "}"), nil
}

func renderArgsObject(args map[string]any) (string, error) {
	var b strings.Builder
	b.WriteByte('{')

	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(k)
		b.WriteString(": ")
		if err := renderArgsValue(&b, args[k]); err != nil {
			return "", fmt.Errorf("field %q: %w", k, err)
		}
	}
	b.WriteByte('}')
	return b.String(), nil
}

// renderArgsValue emits one value in MemQL-compatible literal syntax.
// Scalars (string, int, float, bool) use JSON literal form -- MemQL
// accepts the same shapes. Maps recurse via renderArgsObject. Arrays
// emit `[v1, v2, ...]` with each element re-rendered.
func renderArgsValue(b *strings.Builder, v any) error {
	switch val := v.(type) {
	case nil:
		b.WriteString("null")
		return nil
	case map[string]any:
		s, err := renderArgsObject(val)
		if err != nil {
			return err
		}
		b.WriteString(s)
		return nil
	case []any:
		b.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				b.WriteString(", ")
			}
			if err := renderArgsValue(b, item); err != nil {
				return fmt.Errorf("array[%d]: %w", i, err)
			}
		}
		b.WriteByte(']')
		return nil
	}
	// Scalars: lean on encoding/json for safe quoting + numeric
	// formatting. MemQL accepts the same literal shapes for
	// strings ("..."), numbers, and bools.
	scalar, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal scalar: %w", err)
	}
	b.Write(scalar)
	return nil
}

// seedNames extracts the Name field from a slice of seed defs for
// log enumeration.
func seedNames(defs []*SeedDefinition) []string {
	out := make([]string, 0, len(defs))
	for _, d := range defs {
		if d != nil {
			out = append(out, d.Name)
		}
	}
	sort.Strings(out)
	return out
}

// listUserIds enumerates existing v1:identity:user rows via the
// named `usersForSeedSweep` query.
// Using the named query (instead of a raw `node(concept==...)` call)
// goes through the same path every other reader uses, with proper
// shape resolution, global-scope handling, and trait filtering --
// we only materialize per-user rows for active users, not
// soft-deleted ones.
func (m *SeedMaterializer) listUserIds(ctx context.Context) ([]string, error) {
	return m.everyId(ctx, "usersForSeedSweep")
}

// everyId lists the ids that one of the sweeps' own queries answers with, all of them.
//
// systemActorContext is required because the query's underlying
// executor stamps an actor on the request envelope; an empty actor
// produces a "no actor found in context" failure even for read paths
// that touch global concepts.
//
// Such a query returns bounded pages. Walk them at one fixed asOf
// instant so concurrent logins cannot move an older user behind our cursor.
// The engine collapses physical versions before pagination; @unbounded is
// still a bounded request and is never evidence of a complete set.
func (m *SeedMaterializer) everyId(ctx context.Context, query string) ([]string, error) {
	ctx = auth.ContextWithInternalOrigin(systemActorContext(ctx))
	call := fmt.Sprintf(`query %s(asOf: "%s")`, query, time.Now().UTC().Format(time.RFC3339Nano))
	var ids []string
	seen := map[string]bool{}
	err := WalkQueryPages(ctx, m.engine.Execute, call, 10000, func(result *ExecuteResult) error {
		for _, id := range extractRowIds(result) {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", query, err)
	}
	return ids, nil
}

// -----------------------------------------------------------------
// Body -> args lowering
// -----------------------------------------------------------------

// buildArgsFromBody walks a seed body and emits a map suitable for
// the concept's create mutation. The mapping:
//   - Top-level scalar fields -> string/int/float/bool/[]string args
//     by the same name. `id` is REPLACED by the materializer-computed
//     value below.
//   - Top-level nested blocks  -> object args (recursively walked).
//   - The synthetic id is stamped at `<conceptName>Id` (the convention
//     create<X> uses).
//   - When `ownerUserId` is supplied (perUser scope), it's added to
//     the args map regardless of whether the body already has one --
//     for perUser seeds the user context wins.
func buildArgsFromBody(body seedBlock, conceptName string, idVal, ownerUserId string) map[string]any {
	args := make(map[string]any, len(body.fields)+len(body.nested)+2)
	for k, v := range body.fields {
		if k == "id" {
			// `id` from the body is consumed into the synthetic
			// conceptId arg below; don't pass it through twice.
			continue
		}
		args[k] = seedValueToInterface(v)
	}
	for k, v := range body.nested {
		args[k] = nestedBlockToMap(v)
	}
	args[conceptName+"Id"] = idVal
	if ownerUserId != "" {
		args["ownerUserId"] = ownerUserId
	}
	return args
}

// nestedBlockToMap converts a nested seedBlock into a map[string]any
// the mutation arg parser accepts for `object`-typed args.
func nestedBlockToMap(block seedBlock) map[string]any {
	out := make(map[string]any, len(block.fields)+len(block.nested))
	for k, v := range block.fields {
		out[k] = seedValueToInterface(v)
	}
	for k, v := range block.nested {
		out[k] = nestedBlockToMap(v)
	}
	return out
}

func seedValueToInterface(v seedValue) any {
	switch v.kind {
	case seedString:
		return v.str
	case seedInt:
		return v.intV
	case seedFloat:
		return v.floatV
	case seedBool:
		return v.boolV
	case seedStringArray:
		// Return a []any of strings so encoding/json emits a JSON array.
		arr := make([]any, len(v.stringsV))
		for i, s := range v.stringsV {
			arr[i] = s
		}
		return arr
	}
	return nil
}

// -----------------------------------------------------------------
// Event payload extraction
// -----------------------------------------------------------------

// extractUserIdFromEvent pulls the user row id out of a
// graph.node.created event. The payload shape is the materialized
// row; the engine puts the row id at `payload.id` (or top-level
// `id` -- defensive read in both spots).
func extractUserIdFromEvent(ev events.Event) string {
	if ev.Payload == nil {
		return ""
	}
	if id, ok := ev.Payload["id"].(string); ok && id != "" {
		return id
	}
	if p, ok := ev.Payload["payload"].(map[string]any); ok {
		if id, ok := p["id"].(string); ok && id != "" {
			return id
		}
	}
	return ""
}

// -----------------------------------------------------------------
// Row-id extraction from an Execute result
// -----------------------------------------------------------------

// extractRowIds walks a memql Execute result and returns the `id`
// field of every row. Handles the shapes the engine returns: the
// *ExecuteResult wrapper itself, the *GraphBundle a shapeless query
// projects to, a top-level []any of row maps, or a {"nodes":[...]}
// wrapper.
//
// # The *ExecuteResult arm
//
// MemQLEngine.Execute returns *ExecuteResult, and listUserIds passes
// that value straight in -- without this arm it falls to `default:
// return nil` and the startup per-user seed sweep materializes ZERO rows
// on every boot. Silently: "the query matched nothing" and "we could not
// read what the query returned" arrive here as the same value, and newly
// created users still get their perUser seeds from the
// graph.node.created.v1:identity:user subscription, which does not go
// through here. A user who existed before a seed was added would never
// get that seed's rows, and a re-seed at boot would converge on nothing.
//
// The GraphBundle arm is the same guard for a query that carries no
// shape: without it, such a query would return the identical silent nil
// for the identical reason.
func extractRowIds(result any) []string {
	if result == nil {
		return nil
	}
	var rows []any
	switch v := result.(type) {
	case *ExecuteResult:
		return extractRowIds(v.OutputPayload())
	case *memqlv1.GraphBundle:
		out := make([]string, 0, len(v.GetNodes()))
		for _, n := range v.GetNodes() {
			if id := n.GetId(); id != "" {
				out = append(out, id)
			}
		}
		return out
	case []any:
		rows = v
	case map[string]any:
		if nodes, ok := v["nodes"].([]any); ok {
			rows = nodes
		} else {
			rows = []any{v}
		}
	default:
		return nil
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if id, ok := m["id"].(string); ok && id != "" {
			out = append(out, id)
			continue
		}
		if p, ok := m["payload"].(map[string]any); ok {
			if id, ok := p["id"].(string); ok && id != "" {
				out = append(out, id)
			}
		}
	}
	return out
}

// ucFirst returns the input string with its first rune upper-cased.
// Used to convert concept names ("item" -> "Item") for the
// mutation-name convention (create<Concept>).
func ucFirst(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}
