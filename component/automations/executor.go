package automations

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/component/provenance"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// systemActorPrefix is the prefix for system-generated actor identifiers.
const systemActorPrefix = "system:automation:"

// contextWithSystemActor injects a system actor into the context for automation execution.
// This allows automations to execute mutations without requiring user authentication.
// The actor identifier includes the automation name for audit trail purposes.
//
// It stamps THREE surfaces, not two (memql#3620). Claims + TokenInfo are what
// `createdBy` and the engine's mutation-actor presence check read; the
// AccessContext is what `actor.userId` reads in a DSL `stamp { }` or filter.
// Setting only the first two is the trap auth.ContextWithUserActor's own doc
// comment describes: `actor.userId` then rendered as the EMPTY STRING, and an
// automation's audit writes stamped `actorUserId: ""` on every run -- a
// required field, on a `@relationship(target=user)`, naming nobody. An
// automation IS a principal; writing its name is honest, writing "" is not.
//
// ONLY WHEN ABSENT, and that is load-bearing in both directions:
//
//   - A run started under a caller's AccessContext keeps it, precisely so
//     per-row authz confines the run to what that caller may touch.
//     Overwriting it would hand the run the engine's system principal
//     instead.
//   - Conversely this must not INVENT one over an inherited caller: the
//     documented behaviour (memql#2888 / #2890) is that this replaces claims +
//     TokenInfo and leaves an AccessContext alone.
//
// RoleReader, not "system": Role is a closed enum (auth.AllRoles) and "system"
// is not in it, so stamping it would leave every rank comparison reading a role
// that ranks below nothing. Reader is the least-privileged valid role, which
// keeps actor.isClusterOwner FALSE -- the property memql#2801 made the envelope
// guarantee for an absent caller, and which must not weaken now that the caller
// is present.
//
// THE ONE EXCEPTION is the cluster's MAINTENANCE PRINCIPAL
// (component/auth/maintenance_actor.go, memql#4366 / memql#4406): a named,
// engine-owned, compiled-in list of automations whose reads span every owner by
// nature -- a retention sweep -- and which therefore run as a synthetic cluster
// owner. Read that file before adding to the list; the short version is that
// RoleReader makes a sweep over an owned-tier concept retire NOTHING, silently,
// with every gate green.
//
// The elevation applies only in the branch below where NO AccessContext was
// inherited, so the invariant above is untouched: a run started under a
// caller's envelope keeps it, and a maintenance name it happened to share
// could not lift it.
//
// And it follows the automation's ORIGIN, never its name: the list is asked
// with where the loader found the definition (maintenanceOrigin), so only the
// engine's own tree is granted. A pack's or a runtime domain's automation
// that carries a listed name runs as the ordinary system actor below.
func contextWithSystemActor(ctx context.Context, automation *Automation) context.Context {
	_, inherited := auth.AccessFromContext(ctx)

	// The actor is the one the constructor minted, used as it was minted:
	// the maintenance principal for a listed automation of the engine's own
	// tree, and otherwise the ordinary automation actor, which carries the
	// engine's mark only when the automation is the engine's. Rebuilding it
	// field by field would drop the mark every decision about it reads.
	actor := auth.AutomationActor(maintenanceOrigin(automation), automation.Name)
	role := "system"
	// Gated on !inherited as well as on the list. Elevating the CLAIMS while
	// leaving an inherited AccessContext alone would leave the two surfaces
	// describing different principals -- and the surface that decides row
	// authz is the one we would not have touched.
	if !inherited {
		if ma := auth.MaintenanceActor(maintenanceOrigin(automation), automation.Name); ma != nil {
			actor = ma
			role = string(ma.Role)
		}
	}
	claims := map[string]any{
		"sub":   actor.UserId,
		"email": actor.UserId,
		"role":  role,
	}
	token := auth.BuildTokenInfo(claims)
	ctx = auth.ContextWithClaims(ctx, claims)
	ctx = auth.ContextWithToken(ctx, token)
	if !inherited {
		ctx = auth.ContextWithAccess(ctx, actor)
	}
	return ctx
}

// installRunActor installs the run's actor on ctx (contextWithSystemActor) and
// answers who that is, for the execution to record (AutomationExecution.Actor).
// The record is read off the context the run's steps receive, so it is who
// they act as and not a second derivation of it.
func installRunActor(ctx context.Context, automation *Automation) (context.Context, RunActor) {
	_, inherited := auth.AccessFromContext(ctx)
	ctx = contextWithSystemActor(ctx, automation)
	ac, ok := auth.AccessFromContext(ctx)
	if !ok || ac == nil {
		return ctx, RunActor{}
	}
	return ctx, RunActor{
		UserId:               ac.UserId,
		Role:                 string(ac.Role),
		Inherited:            inherited,
		MaintenancePrincipal: auth.IsMaintenancePrincipalOf(ac, automation.Name),
	}
}

// maintenanceOrigin is the origin the maintenance list is asked with: the
// engine's own only for an automation the loader read from the engine's own
// tree (Automation.Source). Every other automation -- a pack's, a runtime
// domain's, a caller-supplied one, one built in Go -- is not.
func maintenanceOrigin(a *Automation) auth.AutomationOrigin {
	if a != nil && a.Source == memqldsl.SourceEngine {
		return auth.AutomationOriginEngine
	}
	return auth.AutomationOriginOther
}

// triggerAccountField is the payload key a triggering row carries its account
// under: the one field every account-scoped concept records it in.
const triggerAccountField = languageParser.BelongsToAccountField

// contextWithTriggerAccount states the account a run acts in: the account of the
// ROW THAT TRIGGERED IT. It is the only thing that can say. The run's actor,
// set just above, is the cluster, and the cluster belongs to no account, so a
// row the run writes that has no parent to follow would record none; and the
// run usually executes with nothing of the write that fired it but the event.
//
// Four conditions, and each one refuses something that looks like an account
// and is not a row's statement of one.
//
//   - A ROW'S EVENT, BY TOPIC AND BY KIND. The write path publishes a row on
//     graph.node.<action>.<concept> with one of the node kinds, and that pair
//     is what makes an event the engine's own account of a row it wrote. Both
//     are asked for. A topic is a string and names the concept; the kind is
//     what says the event came from a write.
//   - THE CONCEPT DECLARES AN ACCOUNT FORM, AND SOMETHING STANDS BEHIND THE
//     VALUE (memql.TriggerAccountTrusted). Readers of a row's account go
//     through @belongsTo, never through the name of a field: a cluster-wide
//     concept may carry an `accountId` that means something else entirely
//     (a user id, say). A concept that declares nothing is treated as
//     cluster-wide, the rule the load reports it under. And the declaration
//     alone is not enough: the account has to be one the engine filled in, or
//     one the organization rules held to the accounts its writer may work in.
//     A `stated` concept outside those rules records whatever its own
//     mutations wrote, with no check against the writer, so a row of one
//     places nothing: a run acts in an account, and every row it writes is
//     recorded there.
//   - THE ROW HAS AN ACCOUNT. One written before accounts were recorded has
//     none yet, and then nothing is stated: the run keeps whatever the frame
//     around it was acting in, which for a run the bus fired is nothing.
//   - THE CALLER DID NOT SUPPLY THE PAYLOAD. The run paths that take an event
//     from a caller (ExecuteWithClientEvent) hand over topic, kind and payload
//     alike, so none of the above can be believed of it. It is the rule that
//     keeps such a run at client origin, applied to the same input for the same
//     reason.
//
// The concept comes off the TOPIC and not the payload's `concept` key. The
// payload is the row's fields flattened over the event's own, so a row with a
// field of that name would answer for it.
//
// Nothing is cleared. A sub-automation's call and a scheduled tick state no
// account here and inherit their caller's, which is what
// auth.ContextWithCallAccount leaves in place for an empty id.
func contextWithTriggerAccount(ctx context.Context, trigger *events.Event, callerSuppliedPayload bool) context.Context {
	if trigger == nil || callerSuppliedPayload {
		return ctx
	}
	switch trigger.Kind {
	case events.KindNodeCreated, events.KindNodeUpdated, events.KindNodeDeleted:
	default:
		return ctx
	}
	conceptName, ok := events.ConceptFromGraphNodeTopic(trigger.Topic)
	if !ok {
		return ctx
	}
	concept, err := memoryNodes.Get(conceptName)
	if err != nil || concept == nil || !memql.TriggerAccountTrusted(concept) {
		return ctx
	}
	account, _ := trigger.Payload[triggerAccountField].(string)
	return auth.ContextWithCallAccount(ctx, memql.BareShortId(account))
}

// Executor orchestrates automation execution.
type Executor struct {
	logger            *slog.Logger
	engine            *memql.MemQLEngine
	eventBus          *events.Bus
	stepRegistry      StepExecutorRegistry
	automationTrigger AutomationTrigger

	// borrowedRun preserves the native owner's context in ExecuteInScope.
	borrowedRun bool

	// Chain tracking (enabled via ExecutorOptions.ChainTrackingEnabled)
	chainTrackingEnabled bool

	// Dedup tracking (enabled via ExecutorOptions.DedupEnabled)
	// Separate from chain tracking - dedup blocks duplicate executions,
	// chain tracking just computes the key it reads
	dedupEnabled bool
	dedup        *executionDedup

	// clusterGuard, when set, extends dedup ACROSS replicas (#561): after the
	// per-process dedup passes, it claims the (automation, dedup-key) in the
	// DB so only one replica executes when an event reaches several. nil =
	// single-replica behaviour (no cross-replica claim).
	clusterGuard executionClaimer

	// Concurrency control (limits concurrent automation executions)
	concurrencySem chan struct{}

	// Execution tracking for storm detection
	executionTracker *executionTracker
}

// Close releases executor resources (e.g., deduplication cleanup goroutines).
// Safe to call multiple times.
func (e *Executor) Close() {
	if e == nil {
		return
	}
	if e.dedup != nil {
		e.dedup.stop()
	}
}

// StepExecutorRegistry provides step executors.
type StepExecutorRegistry interface {
	Execute(ctx context.Context, step *Step, stepCtx *StepContext) (*StepResult, error)
}

// AutomationTrigger allows steps to invoke other automations.
type AutomationTrigger interface {
	// TriggerAutomation starts an automation by name.
	// Returns the execution result and any error.
	TriggerAutomation(ctx context.Context, name string) (*AutomationExecution, error)

	// TriggerAutomationWithArgs starts an automation by name and
	// passes the supplied args as the sub-automation's input
	// envelope. The args appear under `event.X` from the
	// sub-automation's perspective, the same way an event-triggered
	// invocation would see the event payload. Used by the
	// automation-within-automation step kind for procedural
	// composition.
	TriggerAutomationWithArgs(ctx context.Context, name string, args map[string]any) (*AutomationExecution, error)
}

// StepContext holds the context for step execution.
type StepContext struct {
	Logger            *slog.Logger
	Engine            *memql.MemQLEngine
	EventBus          *events.Bus
	Evaluator         *Evaluator
	Execution         *AutomationExecution
	AutomationTrigger AutomationTrigger
	TriggeringEvent   *events.Event // The event that triggered this automation (if any)
}

// ExecutorOptions configures the automation executor.
type ExecutorOptions struct {
	Logger            *slog.Logger
	Engine            *memql.MemQLEngine
	EventBus          *events.Bus
	StepRegistry      StepExecutorRegistry
	AutomationTrigger AutomationTrigger

	// ChainTrackingEnabled computes each execution's initial chain head: a
	// content-addressed key of the automation and its trigger, which
	// execution dedup and the cluster guard read.
	// This is separate from deduplication - computing the key does not by
	// itself block a duplicate execution.
	ChainTrackingEnabled bool

	// DedupEnabled enables execution deduplication based on initial chain head.
	// When true, executions with the same automation + trigger context
	// will be skipped within the DedupTTL window.
	// Should only be enabled for event-triggered automations where idempotency matters.
	// Scheduled and manual runs should NOT use dedup (same schedule = same fingerprint).
	DedupEnabled bool

	// DedupTTL configures how long to remember executions for deduplication.
	// Defaults to 10 minutes if DedupEnabled is true and this is zero.
	DedupTTL time.Duration

	// MaxConcurrentExecutions limits how many automations can run simultaneously.
	// Prevents database connection exhaustion during event storms.
	// Defaults to 10 if not set (0 means use default, not unlimited).
	MaxConcurrentExecutions int

	// ClusterGuard extends dedup across replicas (#561): after the per-process
	// dedup passes, the executor claims the (automation, dedup-key) in the DB
	// so an event reaching multiple replicas executes once cluster-wide. nil =
	// single-replica behaviour. Only set on the EVENT executor.
	ClusterGuard executionClaimer
}

// executionClaimer is the cross-replica execution gate (#561). Claim returns
// true when THIS node should run the automation, false when another replica
// already owns this (automation, event).
type executionClaimer interface {
	Claim(ctx context.Context, automationName, dedupKey string) bool
}

// NewExecutor creates a new automation executor.
func NewExecutor(opts ExecutorOptions) *Executor {
	e := &Executor{
		logger:               opts.Logger,
		engine:               opts.Engine,
		eventBus:             opts.EventBus,
		stepRegistry:         opts.StepRegistry,
		automationTrigger:    opts.AutomationTrigger,
		chainTrackingEnabled: opts.ChainTrackingEnabled,
		dedupEnabled:         opts.DedupEnabled,
		clusterGuard:         opts.ClusterGuard,
	}

	// Initialize dedup tracker if dedup is enabled
	// Note: dedup requires chain tracking to compute fingerprints,
	// but chain tracking can be used without dedup
	if opts.DedupEnabled {
		ttl := opts.DedupTTL
		if ttl == 0 {
			ttl = 10 * time.Minute // default TTL
		}
		e.dedup = newExecutionDedup(ttl)
	}

	// Initialize concurrency limiter
	maxConcurrent := opts.MaxConcurrentExecutions
	if maxConcurrent <= 0 {
		maxConcurrent = 10 // Default to 10 concurrent automations
	}
	e.concurrencySem = make(chan struct{}, maxConcurrent)

	// Initialize execution tracker for storm detection
	e.executionTracker = newExecutionTracker(1 * time.Minute)

	return e
}

// Execute runs an automation and returns the execution result.
func (e *Executor) Execute(ctx context.Context, automation *Automation, triggeredBy string) (*AutomationExecution, error) {
	return e.ExecuteWithEvent(ctx, automation, triggeredBy, nil)
}

// buildEventEnvelope produces the object that gets seeded into the
// evaluator under the `event` global (and as ctx.input) for an
// automation run.
//
// For an EVENT-triggered run it carries the real triggering event's
// topic / kind / payload. For a SCHEDULE-, manual-, or startup-
// triggered run (triggeringEvent == nil) it returns a SYNTHETIC
// object envelope rather than leaving `event` unset.
//
// Why synthetic-but-non-nil matters (issue #418): scheduled
// automations whose step passes the conventional
// `logic xxx { event: event }` argument (e.g. magicLinkExpirySweep)
// compile that argument to the runtime reference "event". If `event`
// is unseeded the reference fails to resolve, the function-arg
// renderer emits the unresolved literal token `event=event`, the
// engine coerces it to a STRING, and the receiving logic function's
// `event: object` validation trips with
// `argument "event": expected object, got string` on every cron tick.
// Returning an object here keeps BOTH trigger paths' `event` argument
// an object, so one dispatch-level fix covers every scheduled
// automation uniformly. The trigger source rides on the payload
// (`triggeredBy`) so logic bodies can branch on it if needed.
func buildEventEnvelope(triggeringEvent *events.Event, triggeredBy, trigger string) map[string]any {
	if triggeringEvent != nil {
		envelope := map[string]any{
			"topic":   triggeringEvent.Topic,
			"kind":    triggeringEvent.Kind.String(),
			"payload": triggeringEvent.Payload,
		}
		// G4 (memql#2366 / ADR Decision 4): expose the acting identity and
		// the event's occurrence time on the envelope. `event.actor` is only
		// present when the emitter stamped Metadata["actor"] -- an absent
		// actor stays ABSENT (no empty map), so exists(event.actor) checks
		// stay honest. `event.timestamp` (RFC3339, including fractional seconds) is distinct from the
		// reserved `now` captured at eval start.
		if actorId := triggeringEvent.Metadata["actor"]; actorId != "" {
			envelope["actor"] = map[string]any{"id": actorId}
		}
		if !triggeringEvent.Timestamp.IsZero() {
			envelope["timestamp"] = triggeringEvent.Timestamp.UTC().Format(time.RFC3339Nano)
		}
		return envelope
	}
	return map[string]any{
		"topic":   trigger,
		"kind":    triggeredBy,
		"payload": map[string]any{"triggeredBy": triggeredBy},
	}
}

// ExecuteWithEvent runs an automation with an optional triggering event, from a
// SERVER-ORIGINATED trigger: a graph event, a cron tick, a sub-automation. The
// automation's source decides whether its steps reach the engine with internal
// origin.
func (e *Executor) ExecuteWithEvent(ctx context.Context, automation *Automation, triggeredBy string, triggeringEvent *events.Event) (*AutomationExecution, error) {
	return e.executeWithEvent(ctx, automation, triggeredBy, triggeringEvent, false)
}

// ExecuteWithClientEvent runs an automation whose TRIGGER PAYLOAD came from a
// caller, and therefore never grants internal origin however trusted the
// automation's source is (memql#2888).
//
// The #2800 rule -- "trust rides on the automation's SOURCE, not on which
// function does the dispatching" -- is right and is not sufficient. Its earlier
// phrasing carried the half that explains why:
//
//	a client can certainly cause an automation to fire, but it cannot choose
//	which constructs the authored body invokes.
//
// A caller who runs an automation still cannot choose the CONSTRUCT, but it
// chooses the ARGUMENT -- and for a @serverOnly construct the argument IS the
// authorization decision, because @serverOnly is the bucket that EXEMPTS a
// construct from carrying any caller-scope filter. Origin is the only gate, so
// an unchecked argument is an unchecked query.
//
// Concretely: an automation that read a @serverOnly query with a user id taken
// from its trigger payload, and then updated every row it returned through a
// mutation with no owner predicate, would let the caller choose whose rows it
// read and wrote -- a cross-user write, not just a read leak. @filter does not
// help: it is not evaluated here, and the caller supplies the payload it would
// test.
//
// So the rule is: internal origin requires BOTH a trusted source AND a trigger
// payload the caller did not supply.
func (e *Executor) ExecuteWithClientEvent(ctx context.Context, automation *Automation, triggeredBy string, triggeringEvent *events.Event) (*AutomationExecution, error) {
	return e.executeWithEvent(ctx, automation, triggeredBy, triggeringEvent, true)
}

func (e *Executor) executeWithEvent(ctx context.Context, automation *Automation, triggeredBy string, triggeringEvent *events.Event, callerSuppliedPayload bool) (*AutomationExecution, error) {
	if automation == nil {
		return nil, fmt.Errorf("automation is nil")
	}
	if err := ensurePrepared(automation); err != nil {
		return nil, err
	}

	triggeringEvent = toldTo(automation, triggeringEvent)

	exec := NewExecution(automation.Name, triggeredBy)
	// Internal origin requires a trusted SOURCE and a trigger payload the
	// caller did not supply. See ExecuteWithClientEvent for why the source
	// alone is not enough (memql#2888).
	exec.SourceTrusted = automation.Trusted && !callerSuppliedPayload
	exec.CallerSuppliedPayload = callerSuppliedPayload

	// The run's place in its causal chain (epic memql#5380): its parent -- the
	// triggering event's cause, else the calling run's for a sub-automation --
	// and its own, one deeper. The loop bound is decided here and acted on
	// after the dedup gates below; until then the fire runs under the cause
	// contextWithRunCause picks. See loop_runtime.go.
	parentCause, cause := runCause(ctx, automation, exec.ID, triggeringEvent)
	loopRefusal := loopBound(automation, cause, maxChainDepth())
	ctx = contextWithRunCause(ctx, parentCause, cause, loopRefusal)

	// Reserve the event before acquiring a mode: a redelivery must not
	// cancel a valid in-flight restart run. Every later refusal releases it.
	// Chain tracking initialization (when enabled)
	if e.chainTrackingEnabled {
		// Build event data for fingerprinting
		eventData := chainEventData(triggeringEvent, automation, cause)

		// Compute initial chain head
		exec.InitialChainHead = ComputeInitialChainHead(
			automationModeIdentity(automation),
			triggeredBy,
			eventData,
			"",
		)

		// Check for duplicate execution (only when dedup is explicitly enabled)
		// Dedup should only be used for event-triggered automations where
		// idempotency matters. Scheduled/manual runs should NOT use dedup.
		duplicate, echo := false, false
		if e.dedupEnabled && e.dedup != nil {
			identity := cause.CorrelationId
			if !parentCause.IsZero() {
				identity = rootCorrelation(triggeringEvent)
			}
			duplicate, echo = e.dedup.claimOrDuplicate(automation.Name, exec.InitialChainHead, identity, exec.ID)
			if !duplicate {
				defer func() {
					if exec.Status != "completed" {
						e.dedup.release(automation.Name, exec.InitialChainHead, exec.ID)
					}
				}()
			}
		}
		if duplicate {
			if echo {
				metrics.AutomationLoopStopped(automation.Name, metrics.LoopStopEcho)
			}
			if e.logger != nil {
				// DEBUG: the per-process gate collapsing a second delivery of
				// the same event (a mesh copy, a relay by a shorter route) is
				// the gate working on every broadcast. The execution is
				// recorded "skipped" below, and an echo that would have looped
				// is counted on its own metric above.
				e.logger.Debug("skipping duplicate execution",
					"component", ComponentName,
					"automation", automation.Name,
					"initialChainHead", exec.InitialChainHead,
				)
			}
			exec.Status = "skipped"
			exec.Error = "duplicate execution detected"
			exec.CompletedAt = time.Now()
			exec.Duration = exec.CompletedAt.Sub(exec.StartedAt)
			return exec, nil
		}

	}

	// A fire already refused by its chain must not cancel a healthy restart
	// run or wait for an ancestor's concurrency slot. Claim it first, just as
	// on the ordinary event admission path.
	if loopRefusal != nil {
		if e.chainTrackingEnabled && e.clusterGuard != nil && exec.InitialChainHead != "" && !e.clusterGuard.Claim(ctx, automation.Name, exec.InitialChainHead) {
			exec.Status = "skipped"
			exec.Error = "duplicate execution (cluster guard -- claimed by another replica)"
			exec.CompletedAt = time.Now()
			exec.Duration = exec.CompletedAt.Sub(exec.StartedAt)
			return exec, nil
		}
		return e.stopLoop(automation, exec, loopRefusal)
	}

	modeCtx, releaseMode, modeErr := sharedModeGate.acquire(ctx, automation, exec.ID)
	if modeErr != nil {
		if refusal, ok := modeErr.(*ModeRefusal); ok {
			if e.logger != nil {
				e.logger.Warn("automation mode refused fire", "automation", automation.Name, "error", refusal)
			}
			metrics.AutomationLoopStopped(automation.Name, metrics.LoopStopMode)
			exec.Status = "skipped"
			exec.Error = refusal.Error()
			exec.CompletedAt = time.Now()
			exec.Duration = exec.CompletedAt.Sub(exec.StartedAt)
			return exec, nil
		}
		return nil, modeErr
	}
	ctx = modeCtx
	defer releaseMode()
	// Acquire concurrency slot (blocks if limit reached)
	// This prevents database connection exhaustion during event storms
	select {
	case e.concurrencySem <- struct{}{}:
		defer func() { <-e.concurrencySem }() // Release on completion
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	// Inject system actor for automation execution
	// This allows automations to execute mutations without user authentication
	ctx, exec.Actor = installRunActor(ctx, automation)

	// WHO the run acts as is set above; WHERE it acts is the account of the row
	// that triggered it, when one did (contextWithTriggerAccount). Stated here,
	// so every step beneath it finds it on the context.
	ctx = contextWithTriggerAccount(ctx, triggeringEvent, callerSuppliedPayload)

	// Stamp Automation provenance on every row this run writes. The
	// engine reads this off ctx and stores it on the row intrinsic
	// (see component/provenance). Trigger = the event topic that
	// fired the automation, or "cron"/"manual" when no event.
	trigger := "manual"
	if triggeringEvent != nil {
		trigger = triggeringEvent.Topic
	} else if triggeredBy != "" {
		trigger = triggeredBy
	}
	ctx = provenance.ContextWithProvenance(ctx, provenance.Automation(automation.Name, trigger))

	// Global execution budget (memql#1142). The storm WARN is a
	// SIGNAL; this is the STOP. A process-global, cross-executor ceiling
	// (total + per-automation executions/window) hard-skips the execution
	// once a storm blows past it, so a misfiring automation can't re-fire
	// hundreds of times a minute. Checked here (after the concurrency slot,
	// before any step work) so a skipped run is cheap; the deferred
	// concurrency-slot release still fires.
	if allowed, reason, alert := sharedAutomationBudget.admitRow(automationModeIdentity(automation), budgetRowId(triggeringEvent)); !allowed {
		if alert && e.logger != nil {
			e.logger.Error("automation execution budget exceeded -- SKIPPING executions to stop a storm (memql#1142)",
				"component", ComponentName,
				"automation", automation.Name,
				"dimension", reason,
			)
		}
		exec.Status = "skipped"
		exec.Error = "automation execution budget exceeded (memql#1142)"
		if reason == "per-row" {
			metrics.AutomationLoopStopped(automation.Name, metrics.LoopStopRowBudget)
			exec.Error = "automation execution budget exceeded for this row (per-row, memql#5382)"
		}
		exec.CompletedAt = time.Now()
		exec.Duration = exec.CompletedAt.Sub(exec.StartedAt)
		return exec, nil
	}

	evaluator := NewEvaluator()
	bindActorEnvelope(ctx, evaluator)

	// The resolvers the catalog's var(), systemVar(), secret() and
	// systemSecret() read.
	evaluator.SetVariableResolver(e.createVariableResolver())
	evaluator.SetSystemVariableResolver(e.createSystemVariableResolver())
	evaluator.SetSecretResolver(e.createSecretResolver())
	evaluator.SetSystemSecretResolver(e.createSystemSecretResolver())
	evaluator.SetCanonicalIdResolver(e.createCanonicalIdResolver())
	evaluator.SetLogger(e.logger)

	// The run's one clock, which `now` reads (runClock).
	evaluator.SetCustom("now", time.Now().UTC().Format(time.RFC3339))

	// The triggering event, under the `event` root.
	evaluator.SetCustom("event", buildEventEnvelope(triggeringEvent, triggeredBy, trigger))

	// Fire-time args validation (event-payload-binding ADR Decision 2,
	// memql#2363). This is the universal entry gate for every trigger mode:
	// a path that validated before it re-validates here idempotently, and
	// the invoke-by-reference path (TriggerAutomationWithArgs) reaches here
	// directly, so this is the single point of enforcement for it. A
	// violation REFUSES the run -- no steps execute -- and the validated map
	// is exposed to the statements as `args`. An automation without an args
	// block binds nothing.
	boundArgs, extraArgs, argErr := bindEventArgs(automation, triggeringEvent)
	if argErr != nil {
		topic := trigger
		if triggeringEvent != nil {
			topic = triggeringEvent.Topic
		}
		refuseFireForArgs(e.logger, automation.Name, topic, argErr)
		exec.Status = "skipped"
		exec.Error = fmt.Sprintf("args contract violation: %v", argErr)
		exec.CompletedAt = time.Now()
		exec.Duration = exec.CompletedAt.Sub(exec.StartedAt)
		return exec, nil
	}
	if len(extraArgs) > 0 && e.logger != nil {
		e.logger.Debug("automation: undeclared payload fields ignored (tolerant-reader)",
			"component", ComponentName,
			"automation", automation.Name,
			"extraFields", extraArgs,
		)
	}
	if boundArgs != nil {
		evaluator.SetCustom("args", boundArgs)
	}
	bindRunAmbient(ctx, e.engine, evaluator)

	// Debug, not Info: a scheduled automation fires on every tick, so on an
	// idle instance this line would be one per tick.
	if e.logger != nil {
		e.logger.Debug("starting automation execution",
			"component", ComponentName,
			"automation", automation.Name,
			"executionId", exec.ID,
			"triggeredBy", triggeredBy,
		)
	}

	// Publish automation started event
	e.publishEvent(ctx, events.TopicAutomationStarted, events.KindAutomationStarted, map[string]any{
		"automationName": automation.Name,
		"executionId":    exec.ID,
		"triggeredBy":    triggeredBy,
	})

	// First-class precondition gate (Epic 4 / memql#2139). Evaluate every
	// precondition deterministically BEFORE any step runs. A miss aborts the
	// run cleanly -- no steps fire -- and emits the structured
	// healing.precondition.missed signal. A miss is the cross-machine
	// portability signal: a literal asserted here that does not hold on this
	// machine is a precondition that misses here.
	if missed, isMiss := EvaluatePreconditions(automation.Preconditions, evaluator); isMiss {
		e.emitPreconditionMiss(ctx, automation, exec, triggeringEvent, missed)
		exec.Status = "skipped"
		exec.Error = fmt.Sprintf("precondition %q missed", missed.ID)
		exec.CompletedAt = time.Now()
		exec.Duration = exec.CompletedAt.Sub(exec.StartedAt)
		if e.logger != nil {
			e.logger.Info("automation precondition missed -- run aborted (precondition signal emitted)",
				"component", ComponentName,
				"automation", automation.Name,
				"precondition", missed.ID,
				"check", missed.Check,
			)
		}
		return exec, nil
	}

	if e.chainTrackingEnabled {
		// Cross-replica dedup (#561): the per-process check above only covers
		// THIS pod. When a node-type runs >=2 replicas an event can reach more
		// than one; the cluster guard claims the (automation, chain-head) in
		// the DB so exactly one replica executes. Only the event executor
		// carries a guard.
		if e.clusterGuard != nil && exec.InitialChainHead != "" {
			if !e.clusterGuard.Claim(ctx, automation.Name, exec.InitialChainHead) {
				exec.Status = "skipped"
				exec.Error = "duplicate execution (cluster guard -- claimed by another replica)"
				exec.CompletedAt = time.Now()
				exec.Duration = exec.CompletedAt.Sub(exec.StartedAt)
				return exec, nil
			}
		}
	}

	// Count admitted executions, not attempts another replica already claimed.
	// Warn once when this process crosses the threshold in each fixed window.
	if e.executionTracker != nil {
		if count := e.executionTracker.record(automation.Name); count == 21 && e.logger != nil {
			e.logger.Warn("automation storm detected", "component", ComponentName,
				"automation", automation.Name, "executionsInWindow", count, "window", "1m")
		}
	}

	// The executor keeps no work journal, so an automation that must not run
	// without one is refused here, before any of its steps runs.
	if automation.JournalRequired {
		err := fmt.Errorf("%w: automation %s has no journal", ErrJournalRequired, automation.Name)
		exec.Fail(err)
		return exec, err
	}

	// Execute steps
	stepCtx := &StepContext{
		Logger:            e.logger,
		Engine:            e.engine,
		EventBus:          e.eventBus,
		Evaluator:         evaluator,
		Execution:         exec,
		AutomationTrigger: e.automationTrigger,
		TriggeringEvent:   triggeringEvent,
	}

	// The statements run through runSequence (sequence.go), the one loop.
	return e.runStatementAutomation(ctx, automation, exec, triggeringEvent, stepCtx)
}

// originForSource applies the #2800 trust rule: an automation body reaches the
// engine with INTERNAL origin only when its source came from the registered
// tree. Caller-submitted source (an inline automation) stays
// at client origin, so it cannot launder itself into reaching a @serverOnly
// construct.
//
// This is a named function rather than an inline `if` because the inline form
// was DELETABLE WITH A GREEN SUITE: no end-to-end test entered the untrusted
// branch. The Executor holds a
// concrete *memql.MemQLEngine rather than an interface, so there is no seam to
// inject a capturing engine through -- extracting the decision is what makes it
// assertable at all. See TestOriginForSource.
// The untrusted branch stamps CLIENT explicitly rather than passing ctx
// through. Passing through looks equivalent -- OriginClient is the zero value
// -- but it is not: it INHERITS whatever the parent context carried. An
// untrusted body executed on a context descended from server-side Go (a nested
// automation dispatched from an already-internal step) would then reach a @serverOnly construct on trust it was
// explicitly denied. That is the same laundering ContextWithClientOrigin
// exists to stop at the wire, and it was live here until a test asserted the
// inherited case.
func originForSource(ctx context.Context, trusted bool) context.Context {
	if trusted {
		return auth.ContextWithInternalOrigin(ctx)
	}
	return auth.ContextWithClientOrigin(ctx)
}

// executeStep runs a single step using the registry.
func (e *Executor) executeStep(ctx context.Context, step *Step, stepCtx *StepContext) (*StepResult, error) {
	if e.stepRegistry == nil {
		return nil, fmt.Errorf("step registry not configured")
	}

	// Publish step started event
	e.publishEvent(ctx, events.TopicAutomationStepStarted, events.KindAutomationStepStarted, map[string]any{
		"automationName": stepCtx.Execution.AutomationName,
		"executionId":    stepCtx.Execution.ID,
		"stepId":         step.ID,
		"stepType":       string(step.Type),
	})

	// Execute the step.
	//
	// #2800: a step whose automation came from the REGISTERED DSL TREE may
	// reach @serverOnly constructs; one whose body was supplied by a caller
	// may not. The first half matters for a construct that reads rows of a
	// user other than the actor: it cannot be scoped to actor.userId, so it
	// is barred from the wire instead.
	//
	// THE CONDITION IS THE SECURITY PROPERTY. Do not simplify it to an
	// unconditional stamp; two earlier attempts were wrong in opposite
	// directions and the reasoning for each looked sound at the time:
	//
	//   1. Stamped the automation's input evaluation only. No step went
	//      through that path -- every step type dispatches via
	//      stepRegistry.Execute -- so a @serverOnly read was refused as a
	//      client call and silently did nothing. Closed-looking but open.
	//
	//   2. Stamped HERE unconditionally, justified by "executeStep is
	//      reachable only from automation execution". That is TRUE and is
	//      NOT a security argument: automation execution includes
	//      automations whose body the caller supplied, and such a body could
	//      wrap a @serverOnly read in a step and have it execute with
	//      internal origin.
	//
	// Trust therefore rides on the automation's SOURCE (Automation.Trusted,
	// granted only by the unified tree loader), not on which function does
	// the dispatching.
	//
	// It also must not go any deeper. LogicRunner is shared with the
	// client-callable `logic foo(...)` path, so stamping there would let a
	// caller launder client origin by wrapping a @serverOnly read in a logic.
	//
	// Routed through originForSource so the untrusted branch stamps CLIENT
	// rather than inheriting whatever the parent carried -- see that
	// function's comment.
	trusted := stepCtx != nil && stepCtx.Execution != nil && stepCtx.Execution.SourceTrusted
	stepExecCtx := originForSource(ctx, trusted)
	result, err := e.stepRegistry.Execute(stepExecCtx, step, stepCtx)

	// A cancelled executor may return no result. Lifecycle reporting must not
	// turn cooperative cancellation into a nil-pointer panic.
	var stepDuration time.Duration
	if result != nil {
		stepDuration = result.Duration
	}
	// Publish step completed/failed event
	var stepTopic string
	var stepKind events.Kind
	if err != nil {
		stepTopic = events.TopicAutomationStepFailed
		stepKind = events.KindAutomationStepFailed
	} else {
		stepTopic = events.TopicAutomationStepCompleted
		stepKind = events.KindAutomationStepCompleted
	}
	e.publishEvent(ctx, stepTopic, stepKind, map[string]any{
		"automationName": stepCtx.Execution.AutomationName,
		"executionId":    stepCtx.Execution.ID,
		"stepId":         step.ID,
		"stepType":       string(step.Type),
		"duration":       stepDuration.Milliseconds(),
	})

	return result, err
}

// handleAutomationError logs a failed run and publishes the failure event.
func (e *Executor) handleAutomationError(ctx context.Context, automation *Automation, exec *AutomationExecution, triggeringEvent *events.Event, err error) {
	if e.logger != nil {
		e.logger.Error("automation execution failed",
			"component", ComponentName,
			"automation", automation.Name,
			"executionId", exec.ID,
			"error", err,
		)
	}

	// Publish automation failed event
	e.publishEvent(ctx, events.TopicAutomationFailed, events.KindAutomationFailed, map[string]any{
		"automationName": automation.Name,
		"executionId":    exec.ID,
		"error":          err.Error(),
		"duration":       exec.Duration.Milliseconds(),
	})
}

// publishEvent publishes an automation event to the event bus, stamping the
// run's cause (component/events/cause.go, epic memql#5380) onto it when ctx
// carries one. These are the executor's own lifecycle events
// (automation.started/completed/failed, the per-step started/completed/failed
// pair) and the precondition-missed signal -- every one of them a downstream
// consequence of the run in ctx, so they belong on its chain exactly as a
// step's own writes and publishes do.
func (e *Executor) publishEvent(ctx context.Context, topic string, kind events.Kind, payload map[string]any) {
	if e.eventBus == nil {
		return
	}
	event := events.NewEvent(topic, kind, payload)
	if cause, ok := events.CauseFromContext(ctx); ok {
		event = event.WithCause(cause)
	}
	e.eventBus.Publish(event)
}

// emitPreconditionMiss publishes the structured signal (Epic 4 /
// memql#2139) when a first-class precondition misses. It rides the
// dedicated healing.precondition.missed topic (NOT automation.#, which the
// mesh blocks).
//
// The payload carries what a listener needs to see why: the automation +
// precondition identity, the deterministic check that failed, the asserted
// machine-specific literal, and which row triggered the run (rowOf). The value
// that did not satisfy the check on THIS machine is in that row.
func (e *Executor) emitPreconditionMiss(ctx context.Context, automation *Automation, exec *AutomationExecution, triggeringEvent *events.Event, missed *Precondition) {
	if missed == nil {
		return
	}
	// The same fact the event carries, kept on the execution as a value.
	if exec != nil {
		exec.PreconditionMissed = true
	}
	payload := map[string]any{
		"automationName":          automation.Name,
		"automationOrigin":        automation.Origin,
		"executionId":             exec.ID,
		"preconditionId":          missed.ID,
		"check":                   missed.Check,
		"literal":                 missed.Literal,
		"preconditionDescription": missed.Description,
	}
	if triggeringEvent != nil {
		payload["triggerTopic"] = triggeringEvent.Topic
		if row := rowOf(triggeringEvent); row != nil {
			payload["triggerPayload"] = row
		}
		if triggeringEvent.Partition != "" {
			payload["partition"] = triggeringEvent.Partition
		}
	}
	e.publishEvent(ctx, events.TopicPreconditionMissed, events.KindPreconditionMissed, payload)
}

// rowOf names the row an event is about by its concept and id, and holds nothing of
// what is in it. What a row holds is told by the row's own event, to those its concept
// lets read it. The executor's events are no rows, and go to others. It is nil for an
// event that is about no row.
func rowOf(event *events.Event) map[string]any {
	if !strings.HasPrefix(event.Topic, events.TopicGraphNode+".") {
		return nil
	}
	row := map[string]any{}
	for _, key := range []string{"concept", "id"} {
		if name, isText := event.Payload[key].(string); isText {
			row[key] = name
		}
	}
	return row
}

// createVariableResolver returns a resolver that delegates to
// engine.ResolveVariable (v1:platform:partitionVariable with fallback to
// v1:platform:globalVariable).
func (e *Executor) createVariableResolver() VariableResolver {
	return func(ctx context.Context, name string) (string, error) {
		if e.engine == nil {
			return "", fmt.Errorf("MemQL engine not configured")
		}
		return e.engine.ResolveVariable(ctx, name)
	}
}

// createSystemVariableResolver returns a resolver for $systemVar.X
// expressions (v1:platform:globalVariable, global plaintext).
func (e *Executor) createSystemVariableResolver() VariableResolver {
	return func(ctx context.Context, name string) (string, error) {
		if e.engine == nil {
			return "", fmt.Errorf("MemQL engine not configured")
		}
		return e.engine.ResolveSystemVariable(ctx, name)
	}
}

// createSecretResolver returns a resolver for $secret.X expressions
// (v1:platform:partitionSecret with fallback to v1:platform:globalSecret, decrypted
// under MEMQL_MASTER_KEY).
func (e *Executor) createSecretResolver() VariableResolver {
	return func(ctx context.Context, name string) (string, error) {
		if e.engine == nil {
			return "", fmt.Errorf("MemQL engine not configured")
		}
		return e.engine.ResolveSecret(ctx, name)
	}
}

// createSystemSecretResolver returns a resolver for $systemSecret.X
// expressions (v1:platform:globalSecret, global encrypted).
func (e *Executor) createSystemSecretResolver() VariableResolver {
	return func(ctx context.Context, name string) (string, error) {
		if e.engine == nil {
			return "", fmt.Errorf("MemQL engine not configured")
		}
		return e.engine.ResolveSystemSecret(ctx, name)
	}
}

// createCanonicalIdResolver returns a resolver for canonicalId(value,
// "<conceptType>") expressions in automation step bodies. Delegates
// to the engine's id-canonicalization helper, which reads the
// concept's @scope to pick the right partition prefix.
//
// Required wiring: without this, automation-derived ids (like
// `concat("ga-", hash(canonicalId(ctx.actor, "v1:identity:user")))`)
// would fall back to identity-mapping the value, producing different
// hashes than the mutation-side path when the input is a bare slug --
// defeating the whole point of canonicalId.
func (e *Executor) createCanonicalIdResolver() CanonicalIdResolver {
	return func(ctx context.Context, value, conceptType string) (string, error) {
		if e.engine == nil {
			return value, fmt.Errorf("MemQL engine not configured")
		}
		return e.engine.CanonicalizeIdValue(ctx, value, conceptType)
	}
}

// executionTracker tracks execution counts per automation for storm detection.
// It uses fixed windows to detect when an automation fires excessively.
type executionTracker struct {
	mu         sync.Mutex
	counts     map[string]*executionCount
	windowSize time.Duration
}

// executionCount tracks executions within a time window.
type executionCount struct {
	count       int
	windowStart time.Time
}

// newExecutionTracker creates a new execution tracker with the specified window size.
func newExecutionTracker(windowSize time.Duration) *executionTracker {
	return &executionTracker{
		counts:     make(map[string]*executionCount),
		windowSize: windowSize,
	}
}

// record increments the execution count for an automation and returns the current count.
// If the window has expired, it resets the count.
func (t *executionTracker) record(automationName string) int {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()

	if ec, ok := t.counts[automationName]; ok {
		// Check if window has expired
		if now.Sub(ec.windowStart) > t.windowSize {
			// Reset window
			ec.count = 1
			ec.windowStart = now
		} else {
			ec.count++
		}
		return ec.count
	}

	// First execution for this automation
	t.counts[automationName] = &executionCount{
		count:       1,
		windowStart: now,
	}
	return 1
}
