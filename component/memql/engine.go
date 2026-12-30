package memql

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MemQL/Engine/component/auth"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/bus"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/license"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/component/provenance"
	"github.com/MemQL/Engine/core/common"
	"github.com/MemQL/Engine/core/component"
)

// MemQLEngine is the default implementation of the MemQLEngine interface.
type MemQLEngine struct {
	automationGraphSource AutomationGraphSource

	// liveDoors and boundSessions are account switching's two per-node memos
	// (front_door_account.go, session_account_binding.go). Zero values work.
	liveDoors     liveDoorSet
	boundSessions boundSessionCache
	erasing       erasingClock // erasing_waits.go
	// accountRecordExecutor is a test seam for activity/audit write failures.
	// Nil in production: recordSwitch and recordRefusedSwitch call Execute.
	accountRecordExecutor func(context.Context, string) (*ExecuteResult, error)

	beforeWriteMu      sync.RWMutex
	beforeWriteHooks   map[string][]BeforeWriteHook
	beforeWriteSources map[string]map[string][]BeforeWriteHook
	*component.Component
	// relationships + schemaIdx are DERIVED from concepts (see
	// deriveConceptRegistryState) and are guarded by conceptStateMu. Read them
	// through relationshipDefinitionsForConcept / schemaIndex and write them
	// through setConceptRelationships / setSchemaIndex -- never directly, except
	// in a test that has not started any goroutines.
	//
	// The lock exists because these are not boot-only state: a concept added
	// to a RUNNING engine rewrites them while request goroutines are reading
	// them.
	conceptStateMu   sync.RWMutex
	relationships    relationshipRegistry
	concepts         concept.Registry
	specs            *SpecRegistry
	functions        *FunctionRegistry
	seeds            *SeedRegistry
	seedMaterializer *SeedMaterializer
	// languageLines is the declared language line of every domain of the tree
	// Init loaded, read through LanguageLineFor. Written by Init
	// alone, before any loader runs; nil on an engine that has not run it.
	languageLines LanguageLines

	// rbacCatalog is the resolved role + capability catalog,
	// published through an atomic pointer because every gate on every request
	// reads it without a lock and a reload swaps a fresh snapshot in. Nil until
	// the first successful load, which is exactly the window the compiled
	// mirror in component/auth answers. See rbac_catalog.go.
	rbacCatalog atomic.Pointer[rbacCatalog]
	// license is what this instance has by its licensor, nil without one, and licenseCheck
	// how the last fetch of it went (instance_license.go).
	license      atomic.Pointer[license.Held]
	licenseCheck atomic.Pointer[LicenseCheck]
	// rbacReloads takes the requests to read it again, once
	// StartCapabilityCatalog has run. rbacSeedsSwept is set when this node's own
	// sweep has been through every global seed. rbacReading lets one read run at
	// a time, and guards rbacCatalogSaid, what the log said last about them.
	// rbacRereadInterval is rbacCatalogRereadInterval unless it is set.
	rbacReloads        atomic.Pointer[coalescedReloader]
	rbacSeedsSwept     atomic.Bool
	rbacReading        sync.Mutex
	rbacCatalogSaid    string
	rbacRereadInterval time.Duration
	// life is the context the engine runs under, once it does. See lifetime.
	life atomic.Pointer[context.Context]
	// configSnapshot is the bus-distributed ConfigSnapshot that
	// backs ctx.config.* inside spec bodies. Optional; nil
	// resolves every allow-listed key to its zero value (sensitive
	// -> false, non-sensitive -> ""). Wired via SetConfigSnapshot
	// from app bootstrap.
	configSnapshot          interface{} // *busv1.ConfigSnapshot, kept as interface{} to avoid an import cycle through engine.go itself.
	shapes                  *ShapeRegistry
	schemaIdx               *schemaIndex
	db                      *bun.DB
	dbGetter                func() *bun.DB // Function that returns current DB (handles reconnection)
	dbMu                    sync.RWMutex
	initialized             bool
	config                  engineConfig
	cache                   *resultCache
	eventBus                *events.Bus
	serviceVersion          string
	invitationPage          bool            // SetInvitationPage
	builtinOutlasts         map[string]bool // by executor: IntegrationCapability.Outlasts
	builtinExecutorHandlers map[string]builtinExecutorHandler
	// builtinPreserveOrder lists the FQNs (integration.X.Y) whose
	// handlers return pre-ordered slices. Populated alongside
	// builtinExecutorHandlers at registration time; read from the
	// dispatch path to decide whether to stamp monotonic CreatedAt on
	// the returned nodes. See IntegrationCapability.PreserveOrder.
	builtinPreserveOrder map[string]bool
	integrations         *IntegrationRegistry
	wiring               *bus.Wiring
	partition            string // active partition for data isolation
	metadataCollector    metadataCollectorInterface
	// logicRunner wires multi-step Logic dispatch through the
	// automation step runner. Set via SetLogicRunner from app bootstrap;
	// when nil, multi-step Logic invocations fall back to the
	// "function dispatcher does not support multi-step" error path so
	// stripped-down binaries that don't load automations still get an
	// actionable failure mode.
	logicRunner LogicRunner
	// loadReport is the structured account of the DSL load pass built by
	// Init: every unified loader's skipped constructs + the uniqueness-gate
	// duplicates. Init refuses to boot the embedded core tree + registered
	// packs when it has problems, unless MEMQL_DSL_ALLOW_SKIPS is set. Fresh
	// per Init; nil before the first Init.
	loadReport *LoadReport
	// unplacedRows is this node's copy of what the rule for rows with no
	// account decides on: how far the assignment job has judged each kind
	// (account_assignment_progress.verified_through) and who the primary
	// owner is. Nil, as before the first reading, means the rule is in force
	// for no kind. Set by AccountOwnershipRunner every few seconds; read once
	// by each request, at its first use (unplacedStateFor). See
	// unplaced_rows.go.
	unplacedRows atomic.Pointer[unplacedRowState]
	// accountParents remembers the account of rows other rows follow
	// (`@belongsTo(account, via=...)`), so a child write does not read its
	// parent every time. Only parents whose account is fixed once set are
	// remembered: engine-managed ones that carry no list of accounts. See
	// account_stamp.go.
	accountParents accountParentCache
}

// LogicRunner is the cross-package bridge that lets the memql engine run a
// logic call: its statement body, compiled at load into Function.LogicBody,
// on the sequence runner an automation's statements run
// on. Implemented by the automation runner; wired at app bootstrap.
type LogicRunner interface {
	RunLogicBody(ctx context.Context, fnName string, body []map[string]any, args map[string]any) (any, error)
}

const ComponentName = common.ComponentName("MemQLEngine")

// New constructs a MemQLEngine instance backed by the default implementation.
func New(db *bun.DB, args ...component.Arg) (*MemQLEngine, error) {
	return newEngine(db, true, args...)
}

// Validation engines allocate no serving cache and publish no metrics sources.
func newEngine(db *bun.DB, serving bool, args ...component.Arg) (*MemQLEngine, error) {
	cfg := loadEngineConfigFromEnv()
	cacheSize := cfg.CacheSize
	if !serving {
		cacheSize = 0
	}
	cache, err := newResultCache(cacheSize)
	if err != nil {
		return nil, fmt.Errorf("memory engine cache initialization failed: %w", err)
	}

	base, err := component.New(ComponentName, args...)
	if err != nil {
		return nil, err
	}

	// Export the result cache's counters on /metrics. The
	// cache owns the numbers (Ristretto's own Metrics); this hands the
	// scrape a way to READ them rather than a second place that counts
	// them. Registered here rather than in newResultCache so a nil cache
	// (CacheSize <= 0) registers nothing and contributes no series.
	if cache != nil {
		metrics.RegisterResultCacheStatsSource(func() metrics.CacheStats {
			s := cache.Stats()
			return metrics.CacheStats{
				Hits:        s.Hits,
				Misses:      s.Misses,
				KeysAdded:   s.KeysAdded,
				KeysEvicted: s.KeysEvicted,
				CostAdded:   s.CostAdded,
				CostEvicted: s.CostEvicted,
			}
		})
	}

	memql := &MemQLEngine{
		Component:     base,
		relationships: relationshipRegistry{},
		concepts:      nil,
		specs:         nil,
		schemaIdx:     nil,
		db:            db,
		initialized:   false,
		config:        cfg,
		cache:         cache,
		integrations:  newIntegrationRegistry(),
	}

	if err := memql.Component.ConfigureLifecycle(
		component.WithRunHook(memql.run),
		component.WithOnStartedHook(memql.onStarted),
		component.WithOnStopHook(memql.onStop),
	); err != nil {
		return nil, err
	}

	return memql, nil
}

// SetLogicRunner wires the multi-step Logic dispatcher. Called from
// app bootstrap once the automation runner is constructed
// against the live step registry + evaluator. Set to nil to revert
// to the "multi-step bodies are not executable" error path.
func (e *MemQLEngine) SetLogicRunner(runner LogicRunner) {
	e.logicRunner = runner
}

// LogicRunner returns the wired runner (may be nil).
func (e *MemQLEngine) LogicRunner() LogicRunner {
	return e.logicRunner
}

// SetEventBus wires the event bus used for publishing events.
func (e *MemQLEngine) SetEventBus(bus *events.Bus) {
	e.eventBus = bus
}

// EventBus returns the event bus used by the engine.
func (e *MemQLEngine) EventBus() *events.Bus {
	return e.eventBus
}

// Partition returns the engine's active partition.
func (e *MemQLEngine) Partition() string {
	if e.partition == "" {
		return "default"
	}
	return e.partition
}

// Functions returns the function registry.
func (e *MemQLEngine) Functions() *FunctionRegistry {
	return e.functions
}

// Concepts returns the concept registry.
func (e *MemQLEngine) Concepts() concept.Registry {
	return e.concepts
}

// Specs returns the spec registry.
func (e *MemQLEngine) Specs() *SpecRegistry {
	return e.specs
}

// Seeds returns the seed registry populated by LoadUnifiedSeeds at
// engine startup. The SeedMaterializer reads from this registry on
// the startup sweep + on v1:identity:user create events.
func (e *MemQLEngine) Seeds() *SeedRegistry {
	return e.seeds
}

// SeedMaterializer returns the materializer that turns registered
// seed declarations into rows. Start() should be invoked once the
// database is up + the engine's Execute path is functional; the
// callback for runtime user-create events is registered as part of
// Start.
func (e *MemQLEngine) SeedMaterializer() *SeedMaterializer {
	return e.seedMaterializer
}

// Shapes returns the shape registry.
func (e *MemQLEngine) Shapes() *ShapeRegistry {
	return e.shapes
}

// metadataCollectorInterface abstracts the metadata collector to avoid circular imports.
type metadataCollectorInterface interface {
	Collect(ctx context.Context) map[string]string
}

// SetMetadataCollector sets the metadata collector for enriching mutations with contextual metadata.
func (e *MemQLEngine) SetMetadataCollector(mc metadataCollectorInterface) {
	e.metadataCollector = mc
}

// resolveNamedShape looks up a named shape definition from the registry and
// converts its template into the compiled shapeTemplate type used at runtime.
// Shape definition templates contain string expressions like "node(\"id\")"
// that need to be parsed into shapeNodeFunc references.
func (e *MemQLEngine) resolveNamedShape(name string) (shapeTemplate, error) {
	if e.shapes == nil {
		return nil, fmt.Errorf("shape registry is not initialized")
	}
	def, ok := e.shapes.Get(name)
	if !ok {
		// Explicit cross-concept reference form `concept.name`: a query/shape
		// slot can qualify a shape that belongs to ANOTHER concept as
		// `<concept>.<shape>`. Shapes register under their bare name, so strip
		// the concept qualifier and retry.
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			if d2, ok2 := e.shapes.Get(name[i+1:]); ok2 {
				def, ok = d2, true
			}
		}
		if !ok {
			return nil, fmt.Errorf("shape template %q not found", name)
		}
	}
	if def.Template == nil {
		return nil, fmt.Errorf("shape template %q has no template definition", name)
	}
	return convertShapeDefinitionTemplate(def.Template)
}

// convertShapeDefinitionTemplate converts a ShapeDefinition template
// (map[string]any with string expression values like "node(\"id\")")
// into the compiled shapeTemplate type used at runtime.
func convertShapeDefinitionTemplate(tmpl map[string]any) (shapeTemplate, error) {
	result := &shapeObject{
		Fields: make(map[string]shapeTemplate),
	}
	for key, value := range tmpl {
		switch v := value.(type) {
		case string:
			// Parse string expressions like "node(\"id\")" or "node(\"payload.name\")"
			parsed, err := parseShapeExpressionString(v)
			if err != nil {
				return nil, fmt.Errorf("shape field %q: %w", key, err)
			}
			result.Fields[key] = parsed
		case map[string]any:
			// Nested object template
			nested, err := convertShapeDefinitionTemplate(v)
			if err != nil {
				return nil, fmt.Errorf("shape field %q: %w", key, err)
			}
			result.Fields[key] = nested
		default:
			result.Fields[key] = &shapeLiteral{Value: v}
		}
	}
	return result, nil
}

// parseShapeExpressionString parses a shape template expression string into
// a shapeTemplate. Accepts both forms a loaded ShapeDefinition.Template can
// carry:
//
//   - node("field") -- when the shape file is JSON (values arrive unescaped
//     after json.Unmarshal).
//   - node(\"field\") -- when the shape file is .memql (the relaxed parser
//     escapes embedded quotes so the raw slice is safe as a JSON-string
//     value).
//
// The unescape pass below normalizes the two paths to a single form before
// field extraction. Without it, the relaxed-parser form would leave `\"` in
// the extracted field name and every node() field would silently render as
// nil at runtime, because names like `\"id\` match no metadata field.
func parseShapeExpressionString(expr string) (shapeTemplate, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return &shapeLiteral{Value: ""}, nil
	}

	// Normalize relaxed-parser escapes to the canonical form.
	expr = strings.ReplaceAll(expr, `\"`, `"`)

	// Handle node("field") or node("field1", "field2")
	if strings.HasPrefix(expr, "node(") && strings.HasSuffix(expr, ")") {
		inner := expr[5 : len(expr)-1] // strip node( and )
		inner = strings.TrimSpace(inner)
		if inner == "" {
			return &shapeNodeFunc{Fields: nil}, nil
		}
		// Parse comma-separated quoted field references
		var fields []FieldReference
		for _, part := range strings.Split(inner, ",") {
			part = strings.TrimSpace(part)
			// Strip quotes
			part = strings.Trim(part, "\"")
			if part == "" {
				continue
			}
			fields = append(fields, FieldReference{Raw: part, Parts: strings.Split(part, ".")})
		}
		return &shapeNodeFunc{Fields: fields}, nil
	}

	// Default: treat as literal string value
	return &shapeLiteral{Value: expr}, nil
}

// Integrations returns the integration registry.

// publishEvent emits an event to the event bus if configured.
func (e *MemQLEngine) publishEvent(topic string, kind events.Kind, payload map[string]any) {
	if e.eventBus == nil {
		return
	}
	event := events.NewEvent(topic, kind, payload)
	e.eventBus.Publish(event)
}

// publishGraphWriteEvent is publishEvent plus the acting identity stamped on
// the event envelope's Metadata, plus the run's cause when ctx carries one
// (component/events/cause.go). Automations read the actor as
// `event.actor.id`, so emitters need not hand-stamp a `triggeredBy` field into
// payloads for the envelope's benefit. Empty actorId degrades to a plain
// publishEvent.
//
// executeWrite / executeUpdate are the two callers -- every graph.node.created
// / .updated a write produces -- so a write made by an automation step always
// carries the run's cause forward onto what it caused, which is how a later
// automation triggered by that write can be judged against the same chain.
// ctx.Value has no branch here to get wrong either way: CauseFromContext
// answers ok=false for a plain context exactly as it does today, so a
// non-automation write (a person's, a Go-side publish with no run behind it)
// still publishes a root event.
func (e *MemQLEngine) publishGraphWriteEvent(ctx context.Context, topic string, kind events.Kind, payload map[string]any, actorId string) {
	if e.eventBus == nil {
		return
	}
	event := events.NewEvent(topic, kind, payload)
	if actorId != "" {
		event = event.WithMetadata("actor", actorId)
	}
	if cause, ok := events.CauseFromContext(ctx); ok {
		event = event.WithCause(cause)
	}
	e.eventBus.Publish(event)
}

// InvalidateCacheForConcept is the write path's ONE cache-invalidation
// seam: it evicts this node's dependent entries
// SYNCHRONOUSLY and then emits the dedicated cache-invalidation event on the
// separate cache.invalidate.<concept> channel for every OTHER replica. ONLY the
// result-cache evictor subscribes to that channel, and a single
// broadcast routing rule (cache.invalidate.*) forwards it to every node
// -- so cross-node eviction is decoupled from per-concept graph-write
// forwarding and carries zero side effects (no automations, no other
// consumers). The payload is just the concept; eviction is index-keyed
// off it.
//
// THE LOCAL EVICTION IS SYNCHRONOUS, AND THAT IS THE WHOLE POINT.
// events.Bus.Publish delivers to each subscriber in its OWN GOROUTINE
// (`go b.deliverEvent(...)`, component/events/bus.go), so the local
// subscriber's eviction is a RACE against the client's next read: left to the
// subscriber, a client re-reading immediately after its own write could be
// served the pre-write result. Evicting here, inline, before executeWrite
// returns, closes that window: by the time the write's response is observable
// the dependent entries are already gone. The local subscriber still fires a
// moment later and finds nothing to do, which is a harmless no-op (evictConcept
// on an already-dropped index entry returns 0).
//
// Exported for the cross-replica invalidation gate, which must reach BOTH
// this seam and the real routing rule it proves, not because a test needs a
// back door: this is the same "invalidate the cache for a concept" capability
// executeWrite itself uses, called through the same function.
func (e *MemQLEngine) InvalidateCacheForConcept(concept string) {
	concept = strings.TrimSpace(concept)
	if concept == "" {
		return
	}

	// Local, synchronous, surgical. Index-keyed off the concept, so a
	// cached read of an UNRELATED concept survives the write, which a full
	// clear would destroy.
	if e.cache != nil {
		if evicted := e.cache.evictConcept(concept); evicted > 0 {
			metrics.ResultCacheInvalidationEviction(evicted)
			// e.Component != nil guards the deref: Logger is PROMOTED from
			// the embedded *Component, so reading it on an engine built
			// without one panics rather than yielding nil. Same guard the
			// invalidation subscriber carries, for the same reason.
			if e.Component != nil && e.Logger != nil {
				e.Logger.Debug("resultCache: evicted on local write",
					"concept", concept,
					"keysEvicted", evicted,
				)
			}
		}
	}

	e.publishEvent(
		events.TopicCacheInvalidateForConcept(concept),
		events.KindCacheInvalidate,
		map[string]any{"concept": concept},
	)
}

// emitQueryExecutedEvent emits a query executed event with timing and result info.
func (e *MemQLEngine) emitQueryExecutedEvent(startTime time.Time, result *ExecuteResult, cached bool) {
	if e.eventBus == nil {
		return
	}

	duration := time.Since(startTime)
	resultCount := 0
	if result != nil && result.Bundle != nil {
		resultCount = len(result.Bundle.Nodes)
	}

	e.publishEvent(
		events.TopicQueryExecuted,
		events.KindQueryExecuted,
		map[string]any{
			"durationMs":  duration.Milliseconds(),
			"resultCount": resultCount,
			"cached":      cached,
		},
	)
}

func (e *MemQLEngine) Execute(ctx context.Context, query string) (*ExecuteResult, error) {
	return e.executeWith(ctx, query, e.functions)
}

// executeWith is Execute with the function registry made explicit, so a
// caller can run a query against a request-local registry (the concept
// browser does). fns is used for parse-time classification and inlining and
// for the top-level mutation/logic dispatch; everything else (db, cache,
// shapes, provenance) is the engine's.
func (e *MemQLEngine) executeWith(ctx context.Context, query string, fns *FunctionRegistry) (out *ExecuteResult, err error) {
	startTime := time.Now()
	metricName := ""
	defer func() { metrics.QueryDuration(metricName, time.Since(startTime), err != nil) }()
	// Whoever is given the error can tell a call a handler made (OwnError).
	defer func() { err = endOfCall(ctx, err) }()
	// The cursor that came with the call is for this statement. It is off the context
	// before anything is asked, so no read that is made on the way sees it (cursor.go).
	ctx, cursor := contextOfStatement(ctx)
	if err := auth.ValidateRoleTestContext(ctx); err != nil {
		return nil, err
	}

	// `took` MEANS THIS CALL, ON EVERY RETURN PATH.
	//
	// ExecuteResult stamps its clock in newExecuteResult -- wherever the
	// object is built -- and the gRPC layer turns that into ResultMeta.TookMs
	// after this function has returned. On the query path below the object is
	// built with the bundle already in hand, so its own clock would exclude
	// the parse, the plan and the database round trip; the cache-hit return a
	// little further down hands back a stored answer whose clock is older
	// still. Re-basing here, once, is what makes the field answer one
	// question from all nine returns instead of a different one from each.
	//
	// A DEFER RATHER THAN NINE ASSIGNMENTS, and a named result to reach: the
	// returns are spread across the mutation, logic, builtin, literal, cache
	// and query branches, and a stamp added to eight of them is a stamp
	// somebody forgets on the ninth.
	defer func() { out.startedAt(startTime) }()

	// ONE MEMBERSHIP READ AND ONE GRANT READ PER REQUEST. The
	// requires-capability gates run BEFORE the plan and mutation executors
	// install their scope memos, so without this a gated mutation would pay
	// the membership read twice -- once for the gate, once for the account
	// scope. Installing both holders here is idempotent: every later
	// install finds them and hands the same resolution down.
	ctx = contextWithAccountScopeMemo(ctx, e)
	ctx = auth.ContextWithGrantMemo(ctx)

	// A call made while a gated query reads is a read of its own.
	ctx = contextWithoutGatedRead(ctx)

	if !e.canResolve() {
		return nil, ErrEngineNotInitialized
	}
	db := e.database()
	if db == nil {
		return nil, fmt.Errorf("memory engine database not configured")
	}

	// The origin is read ONCE here, from the context, and handed to the
	// (ctx-free) parse path. auth.OriginFromContext defaults to OriginClient
	// for an unstamped context, so a caller keeps the restricted treatment
	// until it explicitly opts in.
	origin := auth.OriginFromContext(ctx)

	// The ambient envelope is read ONCE here too, by the same route and for
	// the same reason as the origin above -- the parse path is ctx-free, so a
	// cond predicate rooted at `actor.` / `config.` / `partition` / `now` can
	// only resolve if the values are handed down. Without it such a predicate
	// falls through to a nil scope and takes the else branch for every input:
	// a silent constant.
	//
	// buildAmbientEnvelope is built unconditionally, so an absent auth
	// context yields the DENYING envelope with every key present rather than
	// absent keys a negated predicate could read as true.
	ambient := buildAmbientEnvelope(ctx, e)

	plan, err := e.parseWithFunctionsAmbient(query, fns, origin, ambient)
	if err != nil {
		return nil, err
	}
	metricName = plan.SourceFunction

	// SURFACE AUTHORIZATION.
	// Every construct this call expanded that declares an actor-rank floor
	// or a capability grant is checked against the live caller, HERE rather
	// than at expansion, because the plan is cached and shared and "this
	// caller cleared the floor" is not a property of a plan. Both, because a
	// construct may declare both and they compose; both at the PLAN level,
	// because a query that expands a gated construct must clear its gate
	// exactly as a direct call does.
	//
	// DIRECTLY AFTER THE PARSE, BEFORE ANY EARLY RETURN. Seven branches below
	// return without reaching the query path: a top-level builtin, a literal,
	// a collection method, a dot access, an arithmetic or comparison fold, a
	// date builtin -- so on the query path a `@requiresRank` or
	// `@requiresCapability` on a construct that expanded to one of those
	// would be recorded on the plan and read by nothing.
	// The logic and mutation dispatches below carry their own direct-call
	// gates, and record nothing here, so this is a no-op for them rather
	// than a second check.
	//
	// It refuses the call outright rather than narrowing it. A floor is a
	// statement about who may call, not about which rows come back -- and
	// an empty result would be indistinguishable from "there is nothing
	// here", which is exactly the answer a caller who may not reach the
	// surface should not be handed.
	if err := e.refusePlanBelowRequiredRank(ctx, plan); err != nil {
		return nil, err
	}
	if err := e.refusePlanBelowRequiredCapability(ctx, plan); err != nil {
		return nil, err
	}
	ctx = outsideActions(ctx, plan)

	// Top-level multi-step Logic call: dispatch through the wired
	// LogicRunner. When no runner is wired (e.g. tests, stripped-down
	// binaries), surface an actionable error pointing at app bootstrap.
	if plan.LogicCall != nil {
		result, err := e.executeLogicFunctionCall(ctx, plan.LogicCall, fns)
		if err != nil {
			return nil, err
		}
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	// Top-level mutation function call: evaluate template and execute one insert.
	if plan.MutationCall != nil {
		// Disallow any query directives or modifiers around mutation calls.
		if plan.Timestamp != nil || plan.UseLatest || plan.Limit != nil || plan.Depth != nil || len(plan.Sort) > 0 ||
			len(plan.Fields) > 0 || plan.ShapeTemplate != nil || plan.PayloadSelect || (len(plan.Metadata.Fields) > 0 && !plan.Metadata.IncludeAll) {
			return nil, fmt.Errorf("mutation functions cannot be combined with query directives (sort/paginate/select/shape/asOf/withDepth)")
		}
		if len(plan.Mutations) > 0 || plan.Root != nil {
			return nil, fmt.Errorf("mutation function call cannot be combined with other query/mutation expressions")
		}
		result, err := e.executeMutationFunctionCall(ctx, plan.MutationCall, fns)
		if err != nil {
			return nil, err
		}
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	if len(plan.Mutations) > 0 {
		if plan.Root != nil {
			return nil, fmt.Errorf("MemQL query cannot mix insert() with filter/relationship expressions in this version")
		}
		if len(plan.Mutations) > 1 {
			return nil, fmt.Errorf("multiple insert() / update() mutations in a single MemQL query are not supported yet")
		}
		// Default provenance for raw insert()/update() calls -- not
		// wrapped in a named mutation, so attribute as a direct
		// engine-level insert against the concept. Higher-level
		// callers (e.g. tests that build a plan directly) should
		// stamp provenance themselves before reaching this branch.
		if provenance.FromContext(ctx).IsZero() {
			ctx = provenance.ContextWithProvenance(ctx, provenance.Direct("rawInsert:"+plan.Mutations[0].Concept))
		}
		return e.executeMutation(ctx, plan.Mutations[0])
	}

	// Top-level builtin call: a Logic whose body is a single
	// `return <builtin>({...})` expands at resolve time to a bare
	// BuiltinFunctionExpression at plan.Root. The query path below
	// would treat it as a filter and trip "expected collection
	// literal" at the SQL compile step, so dispatch it to the
	// builtin executor directly here -- same EXECUTOR the inline
	// expression evaluator uses (executor.go's
	// `case *BuiltinFunctionExpression`). The result is wrapped as
	// the function's return value, matching how
	// `executeLogicFunctionCall` packages a multi-step Logic's
	// output.
	//
	// ROW-AUTHZ. "Same executor" is not "same path". The inline spelling
	// returns its rows up through evaluateExpressionSet, which applies
	// filterRowAuthzSet; this branch returns from executeWith directly and
	// reaches NEITHER enforcement mechanism -- not the injection seam
	// (enforceRowAuthzOnPlan resolves the tier from plan.BoundConcept, and a
	// builtin call binds no concept), and not the row gate. Ungated, one builtin
	// call would be gated and the identical call one syntactic level up would not.
	// Most builtins return a synthetic result envelope under a made-up concept and
	// are unaffected, but an integration capability is a builtin too and may read
	// the node store directly, handing back real graph rows under their real
	// concept. Gated here, before setOutput, with the traversal gate's fail-closed
	// semantics: nothing filtered and nothing was injected, so there is no
	// performed join for an undecidable tier to defer to.
	//
	// refuseRowAuthzWithoutActor (further down, on the query path) is
	// deliberately NOT run here, and the omission is the honest answer
	// rather than an oversight. It refuses a read whose INJECTED term would
	// compare an owner field against an empty caller identity and match
	// every row owned by nobody -- it guards `plan.RowAuthzInjected`, and
	// nothing was injected into this plan because there was no binding to
	// inject from. There is no term here to compare against an empty
	// identity. The anonymous caller is handled where it actually arises:
	// rowAuthzAdmits denies the owned tier outright when the actor is empty,
	// which is the check this branch runs.
	if builtinCall, ok := plan.Root.(*BuiltinFunctionExpression); ok {
		nodes, err := e.evaluateBuiltinFunctionExpression(ctx, builtinCall, 0)
		if err != nil {
			return nil, err
		}
		result := newExecuteResult(nil)
		// The row-authz gate on the top-level builtin's own output. A builtin
		// binds no concept, so nothing was injected into its plan, and the row
		// gate is the whole of the enforcement for it.
		if err := e.refuseUnreadStandingFor(ctx, conceptsOf(nodes)); err != nil {
			return nil, err
		}
		result.setOutput(nodesToMap(filterRowAuthzBuiltinNodes(ctx, nodes)))
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	// Top-level literal value: a Logic whose body returns a bare scalar /
	// arg path (e.g. `return args.event.topic` or `return 1`) resolves --
	// after function-call arg substitution folds the ArgRefExpression into
	// a concrete value, or after the parser reduces a quoted literal -- to a
	// *LiteralValueNode at plan.Root. There is no node-set to evaluate: the
	// scalar IS the result. Wrap it as the function's return value, the same
	// way the BuiltinFunctionExpression branch above and
	// executeLogicFunctionCall package a Logic's output. Without this branch
	// the literal falls through to the node-set evaluator
	// (evaluateExpressionSetWithContext), which has no LiteralValueNode case
	// and fails the whole call with "unsupported expression node
	// *memql.LiteralValueNode". (The LogicRunner short-circuits the
	// bare-literal case earlier; this is the engine-level backstop that also
	// covers the single-return logic path, which never routes through the
	// LogicRunner.)
	if literal, ok := plan.Root.(*LiteralValueNode); ok {
		result := newExecuteResult(nil)
		result.setOutput(literal.Value)
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	// Top-level collection-method chain: a Logic whose body is a single
	// `return args.X.where(...).count()` expands -- after the receiver's
	// ArgRefExpression folds to a concrete collection literal -- to a
	// *CollectionMethodExpression at plan.Root. The chain is evaluated
	// in-memory here and wrapped as the function's return value, the same way
	// the BuiltinFunctionExpression and LiteralValueNode branches above
	// package a Logic's output.
	if collExpr, ok := plan.Root.(*CollectionMethodExpression); ok {
		val, err := evaluateCollectionMethodExpression(collExpr, nil)
		if err != nil {
			return nil, err
		}
		result := newExecuteResult(nil)
		result.setOutput(val)
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	// Top-level dot access: a Logic whose body is a single
	// `return args.rows.first().createdAt` resolves -- after the receiver's
	// ArgRefExpression folds to a concrete collection literal -- to a
	// *DotAccessExpression at plan.Root. Evaluated in-memory (the object is
	// a call result, never a SQL-compilable filter) and wrapped as the
	// function's return value, like the CollectionMethodExpression branch
	// above. An empty collection's .first() yields nil, so the field access
	// returns a clean nil rather than erroring.
	if dotExpr, ok := plan.Root.(*DotAccessExpression); ok {
		val, err := evalCollScalar(dotExpr, nil, nil)
		if err != nil {
			return nil, err
		}
		result := newExecuteResult(nil)
		result.setOutput(val)
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	// Top-level arithmetic: a Logic whose body is a single
	// `return args.a + args.b` resolves -- after expandExpressionWithArgs
	// folds the operand ArgRefExpressions into concrete literals -- to a
	// *ArithmeticExpression at plan.Root. There is no node-set to evaluate:
	// the computed scalar IS the result. Evaluated in-memory and wrapped as
	// the function's return value, like the LiteralValueNode and
	// CollectionMethodExpression branches above.
	if arithExpr, ok := plan.Root.(*ArithmeticExpression); ok {
		val, err := evalCollScalar(arithExpr, nil, nil)
		if err != nil {
			return nil, err
		}
		result := newExecuteResult(nil)
		result.setOutput(val)
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	// Top-level expression-led comparison: a Logic whose body is a single
	// `return (args.a - args.b) > 0` resolves -- after expandExpressionWithArgs
	// folds the operand ArgRefExpressions into concrete literals -- to a
	// *BinaryComparisonExpression at plan.Root. The computed boolean IS the
	// result; evaluate it in-memory and wrap it as the function's return
	// value, like the ArithmeticExpression branch above.
	if cmpExpr, ok := plan.Root.(*BinaryComparisonExpression); ok {
		val, err := evalCollScalar(cmpExpr, nil, nil)
		if err != nil {
			return nil, err
		}
		result := newExecuteResult(nil)
		result.setOutput(val)
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	// Top-level date/duration builtin: a Logic whose body is a single
	// `return addDuration(args.start, "P1D")` resolves -- after
	// expandExpressionWithArgs folds the operand ArgRefExpressions and
	// short-circuits the builtin call -- to a *FunctionCallExpression naming
	// a date builtin at plan.Root. Evaluated in-memory and wrapped as the
	// function's return value, like the ArithmeticExpression branch above.
	//
	// The same plan-root branch also serves a single-return `return cond(...)`:
	// expandExpressionWithArgs short-circuits the cond call and
	// folds its branch operands, so a cond wrapping a collection chain resolves
	// in-memory here.
	// coalesce / concat join cond here for the same reason: a logic body
	// whose single statement is `return args.gate.passed ?? false` leaves a
	// coalesce call at plan.Root and evaluates in-memory exactly as cond does.
	if callExpr, ok := plan.Root.(*FunctionCallExpression); ok && (IsDateBuiltin(callExpr.Name) ||
		callExpr.Name == "cond" || callExpr.Name == "coalesce" || callExpr.Name == "concat") {
		val, err := evalCollScalar(callExpr, nil, nil)
		if err != nil {
			return nil, err
		}
		result := newExecuteResult(nil)
		result.setOutput(val)
		e.emitQueryExecutedEvent(startTime, result, false)
		return result, nil
	}

	if plan.Root == nil {
		return nil, fmt.Errorf("query must include at least one filter or relationship expression")
	}

	// Row-authz enforcement, the half that needs the request context: an owned
	// tier injected against a caller with no identity would compare
	// `ownerUserId == ''` and MATCH every row stored with an empty owner.
	// Refused here, where the actor is readable, rather than degraded into a
	// filter that quietly returns somebody's rows to nobody in particular.
	// CONNECTOR RELAXATION, before the refusal below and before the read runs.
	// enforceRowAuthzOnPlan takes no context, so it ANDs a mirror's declared
	// tier into the plan even when the caller is the very connector the concept
	// names -- and the connector then reads ZERO ROWS from the mirror it
	// maintains. An empty result, not an error, which reads exactly like "the
	// mirror is empty".
	relaxRowAuthzForConnector(ctx, plan)

	if err := refuseRowAuthzWithoutActor(ctx, plan); err != nil {
		return nil, err
	}

	// The surface floors -- @requiresRank and @requiresCapability -- are
	// checked directly after the parse above, before the seven early-return
	// branches this line sits below.

	// ANONYMOUS READS. The row gate is what makes the
	// public tier correct -- it denies every row a non-public read could
	// return, including the undeclared concepts that admit everyone else.
	// This is the plan-level half, and it exists so a refused anonymous read
	// is an ERROR rather than a query that runs, scans and comes back empty:
	// empty is indistinguishable from "there is nothing here", and it would
	// make an unauthenticated visitor a free way to drive arbitrary reads.
	if err := refuseNonPublicReadForAnonymous(ctx, plan); err != nil {
		return nil, err
	}

	// Record HOW this read resolved its concept, for the row gate
	// downstream. A plan with no declared binding is a raw
	// client-supplied query string -- the generic concept browse. Filter
	// injection above resolves from plan.BoundConcept and therefore does
	// nothing for it, and a kind can say something else of its rows to a
	// query over it than to such a read.
	//
	// Stamped HERE so "unbound" means exactly what enforceRowAuthzOnPlan
	// means by it: one field, read at one seam, rather than two places
	// re-deriving boundness and drifting.
	ctx = contextWithRowAuthzBinding(ctx, plan.BoundConcept)
	if plan.RowAuthzGated {
		ctx = contextWithGatedRead(ctx, plan.BoundConcept)
		var err error
		if plan.Root, err = e.withoutTheOwnersSignIns(ctx, plan.BoundConcept, plan.Root); err != nil {
			return nil, err
		}
	}

	// One rank resolution for this whole read.
	//
	// Stamped at the same seam and for the same reason as the binding
	// above: the rank rules have a pushed-down half and a per-row half,
	// and they must answer from ONE resolution or a paginated read drops
	// rows its own WHERE clause selected -- which the cursor logic reads
	// as exhaustion. Installing the memo here, above both, is what makes
	// that structural instead of conventional.
	ctx = contextWithRankScopeMemo(ctx, e)
	// The account grant's own memo, installed here for exactly the reason
	// above: the WHERE clause and the per-row egress gate must answer from
	// ONE resolution, or a paginated read drops rows its own filter
	// selected and the cursor reads that as exhaustion.
	ctx = contextWithAccountScopeMemo(ctx, e)
	// A plan over one kind carries the kind's rule. Every other read gets it
	// where it is built (rowauthz_readable.go).
	ctx = e.contextWithRuledPlan(ctx, plan)

	effectiveTimestamp := plan.Timestamp

	limit := e.effectiveWindow(plan.Limit, e.defaultListLimit(plan))
	depth := e.effectiveDepth(plan.Depth)
	// See fresh_read.go. The depth is part of the cache key, so a shallow
	// bundle cannot answer a read that wants the relationships.
	if RootsOnlyReadFromContext(ctx) {
		depth = 0
	}

	sorter, err := compileSortFields(plan.Sort)
	if err != nil {
		return nil, err
	}
	if sorter.needsFullScan() && plan.BoundConcept != "" {
		concept, err := e.concepts.Get(plan.BoundConcept)
		if err != nil {
			return nil, err
		}
		if err := sorter.enablePayloadKeyset(concept); err != nil {
			return nil, err
		}
	} else if sorter.needsIntrinsicValueKeyset() {
		if err := sorter.enablePayloadKeyset(nil); err != nil {
			return nil, err
		}
	}

	// Keyset cursor: lift the opaque inbound cursor that came with this
	// statement onto its plan, decode it against the query's sort signature, and
	// stash the resolved keyset position so the executor pushes a
	// `WHERE (createdAt, id) <keyset> (?, ?)` predicate into SQL. A cursor
	// minted under a different ordering is rejected with a typed error rather
	// than silently returning a wrong page. A continuation supersedes the
	// first-page LIMIT window.
	//
	// The position goes with the read of the root. What is read of the rows
	// afterwards, or beside them, has no place among them.
	if plan.After == nil && cursor != "" {
		plan.After = &cursor
	}
	keysetActive := false
	rootCtx := ctx
	if plan.After != nil && strings.TrimSpace(*plan.After) != "" {
		pos, decErr := decodePageCursor(*plan.After, sorter)
		if decErr != nil {
			return nil, decErr
		}
		eligible, _ := keysetEligibleSort(sorter)
		if eligible {
			rootCtx = contextWithKeyset(ctx, pos)
			keysetActive = true
		}
	}

	if err := e.refuseOffKinds(ctx, plan); err != nil {
		return nil, err
	}
	if err := e.refuseUnreadStanding(ctx, plan); err != nil {
		return nil, err
	}

	// Aggregate count directive. The query was authored with a
	// `count` clause (no shape), so return a self-describing {count: N}
	// envelope computed server-side instead of materializing rows. The
	// count reflects the deduped, latest-version, post-filtered set --
	// the same pipeline normal queries use -- because a raw SQL COUNT(*)
	// would over-count under the time-series versioning model (multiple
	// versions per id) and skip the in-process post-filter / actor folds.
	if plan.Count {
		if plan.Refine != nil {
			// count aggregates in SQL and reads no page for refine to run
			// over; the struct-form rewriter refuses the pair, and a raw
			// query string reaching here is refused on the same terms.
			return nil, fmt.Errorf("refine cannot be combined with count: count reads no page for refine to run over")
		}
		return e.executeCountPlan(rootCtx, plan, effectiveTimestamp, sorter, startTime)
	}

	var cacheKey string
	var cacheEpoch uint64
	// NOT cached when the query refines. The refine lambda reads
	// bindings the plan signature does not carry -- the call's arguments,
	// the actor, the clock -- and its answer changes with them while plan.Root
	// does not, so a cached page would be served to a call it does not answer.
	// A refined query is a bounded page read by construction; the cache buys
	// it little and would cost correctness.
	//
	// NOR when the caller asked for a fresh read (fresh_read.go):
	// a read-modify-write under a cross-replica lock must see what the
	// previous holder committed, and this node's cache hears about that only
	// through an asynchronous broadcast. Neither consulted nor filled.
	//
	// NOR when a part of the condition does not tell what it goes by
	// (kindsOfAnswer): no write would drop the answer, and of a function the key
	// says neither what it is asked nor all that its answer goes by.
	useCache := e.cache != nil && len(plan.Mutations) == 0 && plan.Refine == nil && !FreshReadFromContext(ctx)
	// What the key is made with is what the answer is compared with before it is kept.
	var kinds, goesBy kindReach
	if useCache {
		kinds, goesBy = e.kindsOfAnswer(ctx, plan)
		useCache = !goesBy.every
	}
	// NOR when the caller's standing cannot be read, which the key says.
	if useCache {
		_, useCache = e.standingFingerprint(ctx)
	}
	fieldSignature := projectionSignature(plan.Fields, plan.ConceptFields, plan.Metadata)
	// Resolve named shape reference to a compiled template.
	if plan.ShapeTemplateName != "" && plan.ShapeTemplate == nil {
		resolved, resolveErr := e.resolveNamedShape(plan.ShapeTemplateName)
		if resolveErr != nil {
			return nil, resolveErr
		}
		plan.ShapeTemplate = resolved
	}

	shapeSignature := "graph-bundle"
	if plan.ShapeTemplate != nil {
		shapeSignature = shapeTemplateSignature(plan.ShapeTemplate)
	}
	if useCache {
		// Keyset cursor: the cursor identifies which page of a
		// paginated query this call wants. Two different pages of the same
		// `@cache`'d query share every other key field (query / sort / limit
		// / shape / ...), so without the cursor they collide on a single
		// cache entry and page 2 would be served the cached page-1 rows. Fold
		// the resolved cursor token into the cache key so each page is keyed
		// independently. Non-paginated reads carry an empty token.
		cursorKey := ""
		if plan.After != nil {
			cursorKey = strings.TrimSpace(*plan.After)
		}
		cacheKey = e.cacheKey(e.planCacheSignature(ctx, plan, kinds), effectiveTimestamp, limit, depth, sorter.signatureValue(), fieldSignature, shapeSignature, cursorKey)
		// Per-query hit/miss. Recorded HERE, on both
		// branches of the same lookup, so the two series can never
		// disagree about what counted as a cacheable read -- the
		// question an operator asks ("what is THIS query's hit ratio")
		// is only answerable if the denominator is the reads that were
		// actually eligible for the cache.
		if cached, ok := e.cache.get(cacheKey); ok {
			metrics.ResultCacheQueryRead(plan.SourceFunction, true)
			e.emitQueryExecutedEvent(startTime, cached, true)
			return cached, nil
		}
		metrics.ResultCacheQueryRead(plan.SourceFunction, false)
		cacheEpoch = e.cache.snapshot()
	}

	page, err := e.evaluateExpression(rootCtx, plan.Root, effectiveTimestamp, limit, sorter)
	if err != nil {
		return nil, err
	}

	// The refine clause: the in-process predicate over the page
	// SQL just read, between the read and the bundle (refine.go). The page
	// itself is kept for the cursor below.
	nodes := page
	if plan.Refine != nil {
		nodes, err = e.applyRefine(ctx, plan.Refine, plan.SourceFunction, page)
		if err != nil {
			return nil, err
		}
	}

	bundle, err := e.buildGraphBundle(ctx, nodes, depth, effectiveTimestamp)
	if err != nil {
		return nil, err
	}

	result := newExecuteResult(bundle)

	// Keyset cursor: when paginating and the page came back full, mint a
	// nextCursor from the last row's keyset position so the caller can continue.
	// An exhausted set (a short page) leaves the cursor empty. Only emit for
	// keyset-eligible orderings; payload-sorted full-scan queries fall back to
	// the in-memory path and carry no SQL keyset cursor. Nor does a page of what a
	// relation leads to or a builtin hands back (goesOnFromACursor).
	//
	// The SQL PAGE decides, not what refine kept: a page refine thinned (or
	// emptied) still continues from the last row the database returned, so a
	// caller paging through a refined query never skips the rows that follow.
	if limit > 0 && len(page) >= limit {
		// A full bounded page cannot prove exhaustion, even when its read
		// cannot produce a cursor. Callers requiring a complete traversal
		// must refuse that boundary instead of accepting a truncated set.
		result.SetHasMore(true)
		if e.goesOnFromACursor(plan.Root, sorter) && (keysetActive || plan.After != nil || len(plan.Sort) > 0 || plan.Limit != nil) {
			if next, encErr := encodePageCursor(page[len(page)-1], sorter); encErr == nil {
				result.SetCursor(next)
			}
		}
	}

	applyPlanProjection(result.Bundle, plan)
	if plan.ShapeTemplate != nil {
		var specs map[string]*Spec
		if e.specs != nil {
			// LookupIndex, not Snapshot: this map is KEYED into by
			// a bare spec name written in a filter conjunct, which is the
			// documented authoring surface -- so it needs both spellings.
			specs = e.specs.LookupIndex()
		}
		shaped, err := applyShapeTemplate(ctx, result.Bundle, plan.ShapeTemplate, specs)
		if err != nil {
			return nil, err
		}
		result.setOutput(shaped)
		result.setIncludeBundle(plan.IncludeBundle)
	}

	if useCache && result.Bundle != nil && !holdsWhatItsKeyDoesNotSay(kinds, result.Bundle) {
		if ttl := e.cacheTTLForBundle(result.Bundle, plan.CacheHints); ttl > 0 {
			// Record the concept(s) this result depends on so a write to
			// any of them evicts the key (via the cache.invalidate.*
			// channel). Only cache when we can name at least one dependency
			// concept -- an un-invalidatable cached result would go stale on
			// the next write with no way to drop it.
			deps := dependencyConceptsForResult(plan, result.Bundle, goesBy.names)
			// Default-on: never default-cache a result that
			// depends on a denylisted concept (auth/identity must read live).
			// An EXPLICIT positive @cache(ttl=N) still wins -- the author
			// opted in knowingly -- so the denylist gates only the no-hint
			// default path. plan.CacheHints is non-empty iff the query
			// carried @cache.
			denylisted := anyConceptCacheDenylisted(deps)
			explicitHint := len(plan.CacheHints) > 0
			// Nor a result decided by the rule for rows with no account on a
			// cut this node has replaced since the request took it: the node
			// evicted the kinds whose cut moved when it read the new state,
			// and this fill would put one back under a key that names no cut
			// (unplacedStateStillCurrent).
			if len(deps) > 0 && (explicitHint || !denylisted) && e.unplacedStateStillCurrent(ctx, deps) {
				e.cache.setAt(cacheKey, result, ttl, deps, cacheEpoch)
			}
		}
	}

	// Emit query executed event
	e.emitQueryExecutedEvent(startTime, result, false)

	return result, nil
}

// planCacheSignature renders the query half of the result-cache key: the text of the
// plan's condition, and before it what the answer goes by beyond that text.
//
// An answer holds the rows of the plan and the rows those lead to, and the row gate
// decides about each by the rule of its own kind. kinds is every kind with a part in
// the answer (kindsOfAnswer), and a term is in the key when the condition or the rule of
// one of those kinds asks for it (partsOfTheKey). Callers for whom all of them say the
// same share one entry.
//
// THE ACTOR. The canonical text renders an actor reference identically for
// every caller (the userId/role resolves later and never reaches the text), so
// a plan that depends on the actor folds the resolved actor identity in. An
// enforced plan says so by its flag, wherever the injected node landed in it. So
// does every plan with a kind whose tier is not public: its rows are each caller's
// own. For a connector and an anonymous visitor the row gate goes by a rule of its own,
// which no term says, and a request with no actor is nobody's. So the keys of these
// always say who asks (isPrincipal). All visitors are one actor and share their entries.
func (e *MemQLEngine) planCacheSignature(ctx context.Context, plan *QueryPlan, kinds kindReach) string {
	if plan == nil || plan.Root == nil {
		return ""
	}
	signature := canonicalExpression(plan.Root)
	parts := e.partsOfTheKey(ctx, plan, kinds)
	if parts.actor {
		signature = "actor:" + actorCacheKeyComponent(ctx) + "\x1f" + signature
	}
	// A RANK TERM NEEDS MORE THAN THE ACTOR IN THE KEY.
	//
	// Every other caller-dependent term above is a fact about WHO is
	// asking, so keying on the actor identifies the answer. A rank term is
	// not: it is a fact about everybody ELSE's roles. Promoting a
	// colleague changes what this actor may see WITHOUT changing who this
	// actor is, so an actor-only key would serve the pre-promotion answer
	// for the rest of the TTL -- stale in the direction of showing too
	// much, which is the one direction this must never be stale in.
	//
	// Appended when the plan carries a rank term, and when a rank decides for
	// this caller about the rows of a kind that the answer leads to
	// (aRankDecides). The roles of everybody are read for it, so no other read
	// pays for it.
	if parts.rank {
		signature = "rank:" + e.rankScopeFor(ctx).fingerprint + "\x1f" + signature
	}
	// The account grant's fingerprint, on the same terms: adding somebody to
	// a group changes what they may see without changing who they are, so a
	// key built from the actor alone would serve them the plan resolved
	// before they were a member -- for the rest of the TTL, and stale in the
	// direction of showing too little. Appended when the plan or the rule of a
	// kind in the answer carries an account term, whatever that term comes to
	// for this caller today: it comes to something else with their next place.
	if parts.account {
		signature = "account:" + e.accountScopeFor(ctx).fingerprint + ":" + e.accountAccessFingerprint(ctx) + "\x1f" + signature
		// The account-row arm (InAccount) lowers to the caller's own client
		// accounts. A place given or removed changes that answer without
		// changing who the caller is or writing the account concept, so the
		// key carries a digest of the caller's account=role pairs. Only for an
		// answer that can hold a row of v1:accounts:account, whose rule alone
		// has that arm; and absent for a caller the arm lowers to false for
		// (clientAccountRolesFingerprint).
		if parts.clientAccounts {
			if digest := e.clientAccountRolesFingerprint(ctx); digest != "" {
				signature = "clientAccounts:" + digest + "\x1f" + signature
			}
		}
	}
	if parts.account {
		signature = "organization:" + e.organizationAuthorizationFingerprint(ctx) + "\x1f" + signature
	}
	// WHO MADE A ROW is told to some callers and not to others, in a kind that is
	// open to everybody (rowauthz_maker.go), and who is told changes with a right
	// that is given or taken.
	if parts.told {
		signature = fmt.Sprintf("told:%t\x1f", mayReadPeople(ctx)) + signature
	}
	// A PLAN THAT DOES NOT TELL ITS KINDS, or that is over none, carries every
	// term above. Rows with personal fields go by two facts more: whether the
	// read is over a kind, and whether it is the server's own
	// (rowAuthzPIIUnboundDenies).
	if parts.everything {
		signature = fmt.Sprintf("unbound:%t internal:%t\x1f", planIsUnbound(plan), auth.OriginFromContext(ctx).IsInternal()) + signature
	}
	// THE CLIENT BOUNDARY'S ANSWER (clientBoundaryFingerprint). Last, and on
	// EVERY plan of a caller the boundary judges, bound or not and whatever it
	// reads: an expansion from a kind with no boundary can reach a client's
	// rows, and the row gate drops them per caller, so no plan of theirs can be
	// shared on the strength of its own nodes. The term names the person, each
	// account they may reach with the role it gave them, and the unattended
	// mark: being added to an account or removed from it changes the answer
	// without changing who the caller is or writing the kind read, and the next
	// read must miss. It is computed from the actor's one answer for the
	// request, the one its predicates are lowered from (allowedSetFor), so the
	// key always names the set the cached rows were read with. A caller the
	// boundary does not judge gets no `boundary:` term, so their entries are
	// shared as if there were no boundary: the plan text a key is built from
	// does gain the boundary node, lowered to an empty AND child for every such
	// caller, but it gains it for all of them alike and so splits no entry.
	//
	// The term also keys the CLUSTER-OWNER ARM INSIDE A CLIENT ACCOUNT
	// (client_boundary_cluster_owner.go), which needs no term of its own: its
	// node lowers by whether the boundary judges the caller, which this term
	// states by being there, by the role on the context, which the actor
	// term carries for every answer with a kind that has a tier, and, on the owner
	// role's operator records, by whether the caller acts in the owner role by
	// their stored role, which this term names: a demoted owner whose session
	// still says owner keeps their id, their places and the actor term, and
	// must miss.
	//
	// THE RULE FOR ROWS WITH NO ACCOUNT (unplacedFingerprint) comes before it.
	// The rule decides a row by the job's progress, read from this node's copy,
	// and by whether it binds the reader, and the actor says neither: the job's
	// next pass changes what a reader may read without changing who they are,
	// and the primary owner and the cluster read leftovers that a reader the
	// rule binds must not be served under a key they share. So a reader the
	// rule binds gets the term on every plan while the rule is in force for any
	// kind, an expansion reaching kinds the plan does not name, and the term
	// names each ruled kind of the tree with the cut its lowered node compares,
	// so a bound read's key moves with the job's progress. A kind the tree does
	// not name is evicted from this node's cache when its cut moves instead
	// (evictUnplacedKindsThatMoved). A reader the rule exempts, and everybody
	// while it is in force for no kind, gets no term, so their keys carry
	// nothing of the rule; two readers it binds share an entry wherever they
	// would without it.
	if fp := e.unplacedFingerprint(ctx, plan.Root); fp != "" {
		signature = "unplaced:" + fp + "\x1f" + signature
	}
	if fp := e.clientBoundaryFingerprint(ctx); fp != "" {
		signature = "boundary:" + fp + "\x1f" + signature
	}
	// A BADGE (badgeFingerprint), on every plan of one, for the boundary's reason:
	// what counts of its wearer's place decides rows that an expansion reaches,
	// whatever the plan names. A badge at a terminal of its wearer's own role or a
	// higher one is the same person with the same role as their own session, in which
	// all of their place counts, so no term above tells these apart.
	if fp := badgeFingerprint(ctx); fp != "" {
		signature = "badge:" + fp + "\x1f" + signature
	}
	// THE STANDING (standingFingerprint), on every plan of a person where places decide: a
	// tick that is given or taken changes what they may read, and neither who they are nor
	// the role on the call. So does an app by license that comes or goes.
	if fp, _ := e.standingFingerprint(ctx); fp != "" {
		signature = "standing:" + fp + "\x1f" + signature
	}
	// AND THE ACCOUNT ITS WORK IS MARKED FOR (markedFor), on every plan too: the person reaches
	// that account's rows while the server works for one of them, and no rows of it otherwise.
	if auth.PlacesDecide() {
		if account := markedFor(ctx); account != "" {
			signature = "marked:" + account + "\x1f" + signature
		}
	}
	return signature
}

// badgeFingerprint is what a badge's own term in the result cache's key says: who
// acts, with which role, and the highest place in an account that counts at the
// terminal (highestPlaceOnCall), which the role on the call does not say. "" for
// everybody else.
func badgeFingerprint(ctx context.Context) string {
	if !auth.BadgeCredential(ctx) {
		return ""
	}
	return actorCacheKeyComponent(ctx) + "|" + string(highestPlaceOnCall(ctx))
}

// planIsUnbound reports whether the plan resolved no declared concept
// binding -- a raw client-supplied query string.
//
// It is a CACHE-KEY input because such a read is actor-dependent beyond what
// its condition and the rules of its kinds say. The row gate withholds a row
// with personal fields from it, for everybody but the person themselves, an
// owner or admin and the server's own reads (rowAuthzPIIUnboundDenies), and a
// kind can have such fields and declare nothing. So the key of an unbound read
// carries every term (partsOfTheKey).
//
// Keyed on boundness rather than on "does this query touch a PII concept",
// deliberately. Boundness is a single field the planner already
// computed. The cost is cache-key granularity on the raw-query surface, which
// is the operator inspector path, not a hot path.
func planIsUnbound(plan *QueryPlan) bool {
	return plan != nil && strings.TrimSpace(plan.BoundConcept) == ""
}

// executeCountPlan computes a numeric {count: N} aggregate for a query
// authored with the `count` directive. It runs the same
// dedup + latest-version + post-filter pipeline a normal query uses
// (via evaluateExpressionSet), then returns the cardinality of the
// matching set rather than the rows. We fetch up to MaxWindow
// candidates so the count is not silently capped at the smaller
// default page size (MaxResults) the row path uses. A true SQL-pushdown
// COUNT(*) is a future optimization; a source that reaches its window
// is reported as atLeast even when later filtering makes the result short. It cannot be
// a naive COUNT because the versioned hypertable stores multiple rows
// per id and the latest-version re-filter happens in Go.
func (e *MemQLEngine) executeCountPlan(ctx context.Context, plan *QueryPlan, timestamp *time.Time, sorter *compiledSort, startTime time.Time) (*ExecuteResult, error) {
	if plan.Root == nil {
		return nil, ErrEmptyQuery
	}

	completeness := &countCompleteness{}
	ctx = context.WithValue(ctx, countCompletenessKey{}, completeness)
	window := e.config.MaxWindow
	if window <= 0 {
		window = e.config.MaxResults
	}
	// Probe one extra candidate to distinguish an exactly full window from
	// an incomplete scan. Keep source completeness as well: authorization or
	// latest-version filtering may shorten an otherwise truncated source.
	target := window
	if target > 0 && target < int(^uint(0)>>1) {
		target++
	}
	set, err := e.evaluateExpressionSet(ctx, plan.Root, timestamp, target, sorter)
	if err != nil {
		return nil, err
	}

	count := int64(len(set))
	if window > 0 && len(set) > window {
		count = int64(window)
		completeness.truncated.Store(true)
	}
	result := newExecuteResult(nil)
	output := map[string]any{"count": count}
	if completeness.truncated.Load() {
		output["atLeast"] = true
	}
	result.setOutput(output)
	result.setIncludeBundle(false)
	result.SetCount(count)

	e.emitQueryExecutedEvent(startTime, result, false)
	return result, nil
}

// executeLogicFunctionCall dispatches a top-level multi-step Logic
// call through the wired LogicRunner. The runner walks the parsed
// AutomationDef body's intermediate `name := <call>` steps in order
// (via the automation step registry), binds each step's result so
// later steps can reference it, and returns the `_return` step's
// evaluated value as the Logic's return.
//
// When no runner is wired the call surfaces an actionable error
// pointing at the bootstrap wiring, so stripped-down binaries that
// don't load automations fail loudly instead of returning nil
// silently.
func (e *MemQLEngine) executeLogicFunctionCall(ctx context.Context, call *FunctionCallExpression, fns *FunctionRegistry) (*ExecuteResult, error) {
	if call == nil {
		return nil, fmt.Errorf("logic call is nil")
	}
	if fns == nil {
		return nil, fmt.Errorf("function registry is not initialized")
	}

	fn, err := fns.Get(call.Name)
	if err != nil {
		return nil, err
	}
	if fn == nil {
		return nil, fmt.Errorf("function %q not found", call.Name)
	}
	if !strings.EqualFold(strings.TrimSpace(fn.FunctionKind), "logic") {
		return nil, fmt.Errorf("function %q is not a logic", call.Name)
	}
	if !fn.Enabled {
		return nil, fmt.Errorf("function %q is disabled", call.Name)
	}
	// @serverOnly bars client-originated calls. Mutations and logic
	// dispatch here rather than through the query expansion path, so the gate
	// is repeated at each entry point the same way @disabled is -- a single
	// check in one of the three would leave the other two open.
	if fn.ServerOnly && !auth.OriginFromContext(ctx).IsInternal() {
		return nil, fmt.Errorf("function %q is server-only and cannot be called by a client", call.Name)
	}
	// The actor-rank floor. Repeated at each entry point for the reason
	// @serverOnly is: mutations and logic dispatch here rather than through the
	// query expansion path, so a single check in one of the three would leave
	// the other two open.
	if err := e.refuseBelowRequiredRank(ctx, fn, call.Name); err != nil {
		return nil, err
	}
	// The capability grant, repeated at each entry point for the reason the
	// rank floor is.
	if err := e.refuseBelowRequiredCapability(ctx, fn, call.Name, call.Args); err != nil {
		return nil, err
	}
	ctx, endAction := insideAction(ctx, fn.RequiresCapability)
	defer endAction()
	if fn.LogicBody == nil {
		return nil, fmt.Errorf("function %q has no statement body", call.Name)
	}
	if e.logicRunner == nil {
		return nil, fmt.Errorf("function %q is a logic, and no LogicRunner is wired -- call engine.SetLogicRunner from app bootstrap (the automations package registers one against the live step registry)", call.Name)
	}

	args := call.Args
	if args == nil {
		args = make(map[string]any)
	}

	// Validate args using the function's args-block schema.
	validator := newFunctionValidator(fns.LookupIndex(), nil)
	if err := validator.validateFunctionArgs(fn, args); err != nil {
		return nil, err
	}

	out, err := e.logicRunner.RunLogicBody(ctx, fn.Name, fn.LogicBody, args)
	if err != nil {
		return nil, fmt.Errorf("logic %q: %w", fn.Name, err)
	}

	result := newExecuteResult(nil)
	result.setOutput(out)
	return result, nil
}

func (e *MemQLEngine) executeMutationFunctionCall(ctx context.Context, call *FunctionCallExpression, fns *FunctionRegistry) (*ExecuteResult, error) {
	if call == nil {
		return nil, fmt.Errorf("mutation call is nil")
	}
	if fns == nil {
		return nil, fmt.Errorf("function registry is not initialized")
	}

	fn, err := fns.Get(call.Name)
	if err != nil {
		return nil, err
	}
	if fn == nil {
		return nil, fmt.Errorf("function %q not found", call.Name)
	}
	if !strings.EqualFold(strings.TrimSpace(fn.FunctionKind), "mutation") {
		return nil, fmt.Errorf("function %q is not a mutation", call.Name)
	}
	if !fn.Enabled {
		return nil, fmt.Errorf("function %q is disabled", call.Name)
	}
	// @serverOnly bars client-originated calls. Mutations and logic
	// dispatch here rather than through the query expansion path, so the gate
	// is repeated at each entry point the same way @disabled is -- a single
	// check in one of the three would leave the other two open.
	if fn.ServerOnly && !auth.OriginFromContext(ctx).IsInternal() {
		return nil, fmt.Errorf("function %q is server-only and cannot be called by a client", call.Name)
	}
	// The actor-rank floor. Repeated at each entry point for the reason
	// @serverOnly is: mutations and logic dispatch here rather than through the
	// query expansion path, so a single check in one of the three would leave
	// the other two open.
	if err := e.refuseBelowRequiredRank(ctx, fn, call.Name); err != nil {
		return nil, err
	}
	// The capability grant, repeated at each entry point for the reason the
	// rank floor is.
	if err := e.refuseBelowRequiredCapability(ctx, fn, call.Name, call.Args); err != nil {
		return nil, err
	}
	ctx, endAction := insideAction(ctx, fn.RequiresCapability)
	defer endAction()
	if fn.MutationTemplate == nil {
		return nil, fmt.Errorf("function %q has no mutation template", call.Name)
	}

	args := call.Args
	if args == nil {
		args = make(map[string]any)
	}

	// Argument validation reads only this function's schema. Copying the whole
	// registry here adds work proportional to every unrelated loaded function
	// to each mutation.
	validator := &functionValidator{}
	if err := validator.validateFunctionArgs(fn, args); err != nil {
		return nil, err
	}

	mutation, err := e.renderMutationTemplate(ctx, fn.MutationTemplate, args)
	if err != nil {
		return nil, fmt.Errorf("function %q: %w", fn.Name, err)
	}
	mutation.Name = fn.Name
	mutation.Construct = QualifyConstruct(ConstructNamespaceForOrigin(fn.Origin), fn.Name)

	// Stamp default provenance on ctx if the caller didn't already
	// supply one. The default {kind: "mutation", name: <mutationName>}
	// captures the actual named mutation that executed -- meaningful
	// attribution for direct calls (cockpit, web UI, CLI) without
	// requiring every gRPC handler to thread it explicitly. Higher-
	// level callers (SeedMaterializer, automation step runner) wrap
	// ctx with provenance.Seed / provenance.Automation BEFORE
	// Execute, so their more-specific intent wins here.
	if provenance.FromContext(ctx).IsZero() {
		ctx = provenance.ContextWithProvenance(ctx, provenance.Mutation(fn.Name))
	}

	// Dispatch on Kind: insert appends a fresh full-payload row;
	// update reads the latest existing row, splats the partial
	// payload on top, validates the merged result, and inserts.
	result, err := e.executeMutation(ctx, mutation)
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (e *MemQLEngine) buildConceptPayload(c *concept.Concept) map[string]any {
	if c == nil {
		return nil
	}

	metadata := map[string]any{
		"name":        c.Name,
		"description": c.Description,
		"type":        c.NodeType,
	}
	if len(c.Relationships) > 0 {
		// Convert []RelationshipDefinition to []any for protobuf compatibility
		relationships := make([]any, len(c.Relationships))
		for i, rel := range c.Relationships {
			relationships[i] = map[string]any{
				"type":          rel.Type,
				"field":         rel.Field,
				"fieldSource":   rel.FieldSource,
				"targetConcept": rel.TargetConcept,
				"direction":     rel.Direction,
				"as":            rel.As,
			}
		}
		metadata["relationships"] = relationships
	}

	// Convert map[string]json.RawMessage to map[string]any for protobuf compatibility
	schemas := make(map[string]any, len(c.Schemas))
	for key, raw := range c.Schemas {
		var parsed any
		if err := json.Unmarshal(raw, &parsed); err == nil {
			schemas[key] = parsed
		}
	}

	return map[string]any{
		"concept":  c.Name,
		"metadata": metadata,
		"schemas":  schemas,
	}
}

// ConfigSnapshot returns the stashed snapshot as an opaque any.
// Callers (the policy evaluator) cast to the bus-protobuf type.
// nil indicates no snapshot has been wired yet — policy bodies see
// the all-zero ctx.config in that state.
func (e *MemQLEngine) ConfigSnapshot() any {
	if e == nil {
		return nil
	}
	return e.configSnapshot
}

// ResolvePartitionFromContext returns the active partition for the given context.
// Priority: context override > engine default > "default".
func (e *MemQLEngine) ResolvePartitionFromContext(ctx context.Context) string {
	return e.resolvePartition(ctx)
}

func (e *MemQLEngine) resolvePlanSpecs(plan *QueryPlan, inline map[string]*Spec) error {
	if plan == nil {
		return nil
	}
	inlineCount := len(inline)
	if inlineCount > 0 && e.specs != nil {
		for name := range inline {
			if e.specs.Has(name) {
				return fmt.Errorf("inline spec %q conflicts with registered spec", name)
			}
		}
	}

	// rejectAuthzSpecInFilter is a no-op (trait_spec_role.go): spec and
	// trait references in a query filter are governed by the binding model
	// and the spec resolver.
	if err := rejectAuthzSpecInFilter(plan.Root, e.specs); err != nil {
		return err
	}

	var globalSpecs map[string]*Spec
	if e.specs != nil {
		// The specValidator KEYS INTO this map by the bare name an author wrote
		// as a filter conjunct (`filter ... && isActiveRecord`). A bare spec
		// conjunct is the DOCUMENTED authoring surface, not a fixture
		// convenience, so it has to keep resolving -- namespacing the registry
		// must not quietly make it a language change.
		globalSpecs = e.specs.LookupIndex()
	}
	validator := newSpecValidator(e.schemaIndex(), globalSpecs, inline)

	if inlineCount > 0 {
		for name := range inline {
			if err := validator.validateInlineSpec(name); err != nil {
				return err
			}
		}
	}

	allowInline := inlineCount > 0
	resolvedRoot, err := validator.resolveExpression(plan.Root, allowInline)
	if err != nil {
		return err
	}
	plan.Root = resolvedRoot
	if inlineCount > 0 {
		plan.InlineSpecs = cloneSpecMap(inline)
	}
	return nil
}

func (e *MemQLEngine) cacheTTLForBundle(bundle *memqlv1.GraphBundle, hints map[string]int64) time.Duration {
	if bundle == nil {
		return 0
	}

	globalMax := e.globalCacheMaxTTL()

	// If explicit cache hints are provided, use them directly.
	// The query author knows what they want - if they say @cache(30), cache for 30s.
	// We use the minimum positive hint value. If any hint is 0, caching is disabled.
	if len(hints) > 0 {
		var hintTTL time.Duration
		for _, seconds := range hints {
			// Explicit @cache(0) means "don't cache"
			if seconds == 0 {
				return 0
			}

			// Skip negative values (invalid)
			if seconds < 0 {
				continue
			}

			hint := time.Duration(seconds) * time.Second

			// Clamp to global max if configured
			if globalMax > 0 && hint > globalMax {
				hint = globalMax
			}

			// Use minimum of all hints
			if hintTTL == 0 || hint < hintTTL {
				hintTTL = hint
			}
		}
		return hintTTL
	}

	// No explicit hints: default-on caching. A pure read (no mutation -- the
	// caller already gated on len(plan.Mutations)==0) caches by default with a
	// conservative backstop TTL, relying on write invalidation + the
	// cache.invalidate.* broadcast channel for freshness. The two further guards
	// -- the "at least one dependency concept must be named" invariant and the
	// staleness denylist -- are enforced at the cache-set call site in execute(),
	// where the dependency concept set is in hand.
	def := time.Duration(cmp.Or(e.config.CacheTTLSeconds, defaultResultCacheTTLSeconds)) * time.Second
	if globalMax > 0 && def > globalMax {
		def = globalMax
	}
	return def
}

func (e *MemQLEngine) globalCacheMaxTTL() time.Duration {
	if e.config.CacheMaxTTLSeconds <= 0 {
		return 0
	}
	return time.Duration(e.config.CacheMaxTTLSeconds) * time.Second
}

func hasRelationshipOfType(defs []RelationshipDefinition, types ...string) bool {
	if len(defs) == 0 || len(types) == 0 {
		return false
	}

	typeSet := make(map[string]struct{}, len(types))
	for _, t := range types {
		if canonical, ok := canonicalRelationshipType(t); ok {
			typeSet[canonical] = struct{}{}
		}
	}
	if len(typeSet) == 0 {
		return false
	}

	for _, def := range defs {
		if _, ok := typeSet[def.Type]; ok {
			return true
		}
	}

	return false
}

func normalizeRelationshipDefinition(def RelationshipDefinition) (RelationshipDefinition, error) {
	relType, ok := canonicalRelationshipType(def.Type)
	if !ok {
		if strings.TrimSpace(def.Type) == "" {
			return RelationshipDefinition{}, fmt.Errorf("type is required")
		}
		// A spelling that was RENAMED gets its own hint. The generic message
		// below suggests as="<whatever you wrote>", which for a renamed
		// structural type is actively misleading -- it would send the author to
		// write as="interactsWith" on an edge whose structural type is the thing
		// that actually moved.
		if renamed, ok := renamedRelationshipTypes[strings.ToLower(strings.ReplaceAll(strings.TrimSpace(def.Type), "_", ""))]; ok {
			return RelationshipDefinition{}, fmt.Errorf(
				"relationship type %q was renamed to %q. Change type=%q to type=%q; nothing else about the edge changes",
				def.Type, renamed, def.Type, renamed)
		}

		// The error has to name the way OUT, not just the refusal. `type` is a
		// closed structural set and always will be, so an author reaching for a
		// domain verb has to be told where it belongs -- otherwise their only
		// visible options are to guess another type or to patch an engine they
		// may not own.
		return RelationshipDefinition{}, fmt.Errorf(
			"relationship type %q is invalid. Structural types are: %s. "+
				"For a domain verb, use: type=\"references\", as=%q",
			def.Type, strings.Join(structuralRelationshipTypes(), ", "), def.Type)
	}

	field := strings.TrimSpace(def.Field)
	if field == "" {
		return RelationshipDefinition{}, fmt.Errorf("field is required")
	}

	fieldSource, err := deriveRelationshipFieldSource(field)
	if err != nil {
		return RelationshipDefinition{}, err
	}

	// `fieldSource` is DERIVED from `field` and is never an input. The refusal
	// below therefore only fires on a value that CONTRADICTS the derivation --
	// the only value that can do harm, since one that agrees cannot change the
	// outcome.
	//
	// Refusing ANY non-empty fieldSource would make this function
	// non-idempotent: the caller writes the normalized definition back onto
	// Concept.Relationships (so `concepts()` metadata reports canonical values),
	// which means a SECOND normalization of the same definition is handed the
	// fieldSource this function itself derived. A concept added to a running
	// engine re-derives the whole registry, so every concept with a
	// relationship would fail on that second pass.
	//
	// Residual, stated rather than papered over: an author who writes
	// `fieldSource="payload"` on a payload field is not told the annotation is
	// redundant, because the engine cannot distinguish that from its own prior
	// output. No client reads the field, and the value they wrote is the value
	// that gets used. "Remove the redundant annotation" is a house-style lint,
	// not a load-time refusal.
	if existing := strings.TrimSpace(def.FieldSource); existing != "" && existing != fieldSource {
		return RelationshipDefinition{}, fmt.Errorf(
			"fieldSource is no longer supported and %q contradicts the %q derived from field %q; remove it from concept metadata",
			existing, fieldSource, field)
	}

	if fieldSource == concept.FieldSourceTable && relType != relationshipTypeCreatedBy {
		return RelationshipDefinition{}, fmt.Errorf("relationship type %q does not support metadata field %q", def.Type, field)
	}

	target := strings.TrimSpace(def.TargetConcept)
	if target == "" {
		return RelationshipDefinition{}, fmt.Errorf("targetConcept is required")
	}

	direction := strings.TrimSpace(def.Direction)
	direction = strings.ToLower(direction)
	switch direction {
	case relationshipDirectionOutgoing, relationshipDirectionIncoming:
	default:
		return RelationshipDefinition{}, fmt.Errorf(
			"direction %q is invalid; a relationship is %q (this concept's field holds the target id) "+
				"or %q (the target's field holds this concept's id). An edge carried on both sides is "+
				"two relationships, one declared from each concept",
			def.Direction, relationshipDirectionOutgoing, relationshipDirectionIncoming)
	}

	if relType == relationshipTypeContains && direction == relationshipDirectionIncoming {
		return RelationshipDefinition{}, fmt.Errorf(
			"contains relationships must declare %q direction", relationshipDirectionOutgoing)
	}

	asLabel := strings.TrimSpace(def.As)
	if err := validateRelationshipAsLabel(asLabel); err != nil {
		return RelationshipDefinition{}, err
	}

	return RelationshipDefinition{
		Type:          relType,
		Field:         field,
		FieldSource:   fieldSource,
		TargetConcept: target,
		Direction:     direction,
		As:            asLabel,
	}, nil
}

func checkDuplicateRelationship(tracker map[string]map[string]map[string]struct{}, conceptName string, def RelationshipDefinition) error {
	fieldMap, ok := tracker[conceptName]
	if !ok {
		fieldMap = make(map[string]map[string]struct{})
		tracker[conceptName] = fieldMap
	}

	fieldKey := def.Field + "|" + def.FieldSource
	typeSet, ok := fieldMap[fieldKey]
	if !ok {
		typeSet = make(map[string]struct{})
		fieldMap[fieldKey] = typeSet
	}

	if _, exists := typeSet[def.Type]; exists {
		return fmt.Errorf("concept %q relationship field %q: duplicate type %q", conceptName, def.Field, def.Type)
	}

	typeSet[def.Type] = struct{}{}
	return nil
}

func checkRelationshipDirection(edges map[string]relationshipEdge, conceptName string, def RelationshipDefinition) error {
	reverseKey := relationshipKey(def.TargetConcept, conceptName, def.Type, def.FieldSource)

	if existing, ok := edges[reverseKey]; ok {
		if !relationshipDirectionsCompatible(existing.Definition.Direction, def.Direction) {
			return fmt.Errorf(
				"concept %q relationship field %q type %q to %q conflicts with direction %q declared in concept %q",
				conceptName,
				def.Field,
				def.Type,
				def.TargetConcept,
				existing.Definition.Direction,
				existing.Source,
			)
		}
	}

	forwardKey := relationshipKey(conceptName, def.TargetConcept, def.Type, def.FieldSource)

	edges[forwardKey] = relationshipEdge{
		Source:     conceptName,
		Definition: def,
	}

	return nil
}

func deriveRelationshipFieldSource(field string) (string, error) {
	if strings.TrimSpace(field) == "" {
		return "", fmt.Errorf("field is required")
	}

	firstSegment := strings.ToLower(strings.TrimSpace(field))
	if dot := strings.Index(firstSegment, "."); dot >= 0 {
		firstSegment = firstSegment[:dot]
	}

	if concept.IsReservedPayloadField(firstSegment) {
		if strings.Contains(field, ".") {
			return "", fmt.Errorf("relationship field %q cannot reference nested paths under reserved property %q", field, firstSegment)
		}
		return concept.FieldSourceTable, nil
	}

	return concept.FieldSourcePayload, nil
}

func relationshipKey(source, target, relType, fieldSource string) string {
	return source + "|" + target + "|" + relType + "|" + fieldSource
}

// relationshipDirectionsCompatible reports whether two declarations of the same
// edge, one from each end, agree about which side carries the pointer field.
// One must be outgoing and the other incoming; two declarations claiming the
// same side contradict each other.
//
// Nothing else passes, `bidirectional` included: a word that matched anything
// would switch reverse-direction consistency off for that edge entirely.
func relationshipDirectionsCompatible(a, b string) bool {
	return (a == relationshipDirectionOutgoing && b == relationshipDirectionIncoming) ||
		(a == relationshipDirectionIncoming && b == relationshipDirectionOutgoing)
}

func (e *MemQLEngine) run(ctx context.Context, markStarted func()) error {
	if !e.initialized {
		e.Logger.Error("start aborted; memory engine not initialized")

		return ErrEngineNotInitialized
	}

	if e.database() == nil {
		e.Logger.Error("start aborted; database handle not configured")

		return fmt.Errorf("memory engine database not configured")
	}

	ctx = common.EnsureContext(ctx)
	e.life.Store(&ctx)

	// Start the bus handler goroutine if wiring is configured
	if e.wiring != nil {
		go e.runBus(ctx)
	}

	// The result cache logs its hit/miss/eviction stats every 5 minutes, the
	// no-metrics fallback beside its Prometheus counters. The emitter stays
	// silent while the cache is untouched, so a quiet system logs nothing.
	const statsInterval = 5 * time.Minute
	if e.cache != nil {
		e.cache.startStatsEmitter(ctx, e.Logger, statsInterval)
	}

	// Load the role + capability catalog, install it as the
	// resolver every Capable call reads, and keep it current on role and
	// capability events. WITHOUT THE RELOAD HALF THIS IS WORSE THAN ABSENT: a
	// role created on replica A would hold its grants there and nothing on
	// replica B, so the person who created it sees it work on one page and
	// refuse on the next, with both replicas reporting healthy.
	e.StartCapabilityCatalog(ctx)

	// The license, where this instance names a licensor: before anybody is served as well.
	e.StartInstanceLicense(ctx)

	// Wire result-cache invalidation to the graph event bus. A
	// write to a concept evicts the dependent cached query results so a
	// cached read can never go stale. Scoped to the engine lifecycle
	// context (the subscription is torn down when ctx is cancelled).
	e.StartCacheInvalidationSubscriber(ctx)

	// Account switching: a switch announced by any node drops this
	// node's memo of the session's account (session_account_announce.go).
	e.StartSessionAccountSubscriber(ctx)

	markStarted()

	<-common.EnsureContext(ctx).Done()

	return nil
}

// lifetime ends when the engine stops. It has no end for an engine that nobody
// has started.
func (e *MemQLEngine) lifetime() context.Context {
	if life := e.life.Load(); life != nil {
		return *life
	}
	return context.Background()
}

func (e *MemQLEngine) onStarted() {
	e.Logger.Info("memory engine ready")
}

func (e *MemQLEngine) onStop() {
	if e.cache != nil {
		e.cache.close()
	}
	e.Logger.Info("memory engine stopped")
}

// SetDatabaseGetter configures a function that returns the current DB handle.
// The getter function is called for each query, ensuring the engine always uses
// the current database connection even after reconnection.
func (e *MemQLEngine) SetDatabaseGetter(getter func() *bun.DB) {
	e.dbMu.Lock()
	e.dbGetter = getter
	e.db = nil // Clear static reference when using getter
	e.dbMu.Unlock()
}

// SetServiceVersion configures the service version exposed by memqlVersion()/queryVersion().
func (e *MemQLEngine) SetServiceVersion(version string) {
	if e == nil {
		return
	}
	e.serviceVersion = strings.TrimSpace(version)
}

// SetInvitationPage says, before the node serves anybody, whether the sign-in node has the
// page that the link of an invitation opens. Without it an account's managers read that
// they can invite nobody (accountAccess).
func (e *MemQLEngine) SetInvitationPage(there bool) { e.invitationPage = there }

func (e *MemQLEngine) currentServiceVersion() string {
	if e == nil {
		return "dev"
	}
	if v := strings.TrimSpace(e.serviceVersion); v != "" {
		return v
	}
	return "dev"
}

func (e *MemQLEngine) database() *bun.DB {
	if e == nil {
		return nil
	}
	e.dbMu.RLock()
	defer e.dbMu.RUnlock()

	// Prefer getter function if set (handles reconnection)
	if e.dbGetter != nil {
		return e.dbGetter()
	}
	return e.db
}

// defaultListLimit returns the implicit row limit the engine applies
// when a query declares NO explicit window. A query whose author wrote
// neither a `paginate` directive (plan.Limit set) nor a `sort` directive
// (plan.Sort populated) is an UNMARKED list read: the pagination runtime
// backstop caps it at config.DefaultListCap (50 by default) so it can
// never pull the whole table. Everything else -- explicit paginate,
// explicit sort, the count aggregate, or an `@unbounded("reason")` query
// (rewritten to an explicit paginate) -- states its own window and falls
// back to MaxResults.
//
// The cap is intentionally a backstop, not a hard window: it only
// changes the DEFAULT, so a query that genuinely needs more rows opts
// in by paginating, sorting, or marking @unbounded. It bounds blast
// radius without requiring every query to state a window.
func (e *MemQLEngine) defaultListLimit(plan *QueryPlan) int {
	if plan != nil && plan.Limit == nil && len(plan.Sort) == 0 {
		return e.config.DefaultListCap
	}
	return e.config.MaxResults
}

func (e *MemQLEngine) effectiveWindow(limitPtr *int, defaultLimit int) int {
	limit := defaultLimit
	if limit <= 0 {
		limit = e.config.MaxResults
	}
	if limitPtr != nil && *limitPtr > 0 {
		limit = *limitPtr
	}

	if limit > e.config.MaxWindow {
		limit = e.config.MaxWindow
	}
	// The evaluator already clamps to MaxResults. Cursor emission and cache
	// identity must use that SAME window; otherwise a clamped full page looks
	// short and silently claims exhaustion.
	if e.config.MaxResults > 0 && limit > e.config.MaxResults {
		limit = e.config.MaxResults
	}

	if limit < 0 {
		limit = 0
	}

	return limit
}

func (e *MemQLEngine) effectiveDepth(depthPtr *int) int {
	if depthPtr == nil || *depthPtr <= 0 {
		return 1
	}
	return *depthPtr
}

func (e *MemQLEngine) fetchTarget(limit int) int {
	target := limit
	if target <= 0 {
		target = e.config.MaxResults
	}
	if target > e.config.MaxWindow {
		target = e.config.MaxWindow
	}
	if target <= 0 {
		target = e.config.MaxResults
	}
	return target
}

func (e *MemQLEngine) cacheKey(query string, timestamp *time.Time, limit, depth int, sortSignature, selectSignature, shapeSignature, cursor string) string {
	tsKey := "latest"
	if timestamp != nil {
		tsKey = timestamp.UTC().Format(time.RFC3339Nano)
	}
	if strings.TrimSpace(sortSignature) == "" {
		sortSignature = "createdAt:desc"
	}
	if strings.TrimSpace(selectSignature) == "" {
		selectSignature = "none"
	}
	if strings.TrimSpace(shapeSignature) == "" {
		shapeSignature = "graph-bundle"
	}
	return string(cacheIdEngine.MustFromMap(map[string]any{
		"query":     query,
		"timestamp": tsKey,
		"limit":     limit,
		"depth":     depth,
		"sort":      sortSignature,
		"select":    selectSignature,
		"shape":     shapeSignature,
		// Keyset cursor: distinct continuation pages must not
		// collide on one key. Empty for non-paginated reads.
		"cursor": cursor,
	}))
}

// logBootValidationSummary emits a structured log entry summarizing component loading at boot.
// This provides visibility into system health from startup logs alone.
func (e *MemQLEngine) logBootValidationSummary(
	functions *FunctionRegistry,
	shapes *ShapeRegistry,
	specs *SpecRegistry,
) {
	if e.Logger == nil {
		return
	}

	conceptCount := 0
	if e.concepts != nil {
		conceptCount = len(e.concepts.List())
	}
	functionCount := 0
	if functions != nil {
		functionCount = functions.Count()
	}
	shapeCount := 0
	if shapes != nil {
		shapeCount = shapes.Count()
	}
	specCount := 0
	if specs != nil {
		specCount = specs.Count()
	}

	e.Logger.Info("boot validation complete",
		"component", ComponentName,
		"status", "healthy",
		"concepts", conceptCount,
		"functions", functionCount,
		"specs", specCount,
		"shapes", shapeCount,
	)
}
