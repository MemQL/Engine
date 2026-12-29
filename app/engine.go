package app

import (
	"context"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/automations"
	automationSteps "github.com/MemQL/Engine/component/automations/steps"
	"github.com/MemQL/Engine/component/bus"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/node"
)

// engineAndBus creates the MemQL engine, the component bus wiring and the
// event bus, loads the automation tree and builds its scheduler.
func (a *App) engineAndBus() {
	memEngine, err := a.overrides.NewEngine(nil)
	if err != nil {
		a.fatal("failed to create memory engine", "error", err, "component", memql.ComponentName)
	}
	a.engine = memEngine

	// Start the database synchronously and wire its handle into the engine
	// BEFORE Init: Init's loaders read rows. Database.Start is idempotent, so
	// the later start of every dependency is safe.
	//
	// The context passed to a.db.Start becomes the lifetime context of the
	// database's run loop, so it MUST NOT be cancelled when this function
	// returns: that would close the handle under every later query. The wait
	// for ready is bounded by a SEPARATE short-lived timeout, so a stuck
	// database still fails the start fast.
	a.db.Start(context.Background())
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer waitCancel()
	select {
	case <-a.db.Ready():
	case <-waitCtx.Done():
		a.fatal("database did not become ready before engine init", "error", waitCtx.Err(), "component", memql.ComponentName)
	}
	if a.db.BunDB() == nil {
		a.fatal("memory nodes database bun handle not available", "component", memql.ComponentName)
	}
	a.engine.SetDatabaseGetter(a.db.BunDB)

	if err := a.engine.Init(a.registry); err != nil {
		a.fatal("failed to initialize memory engine", "error", err, "component", memql.ComponentName)
	}
	a.checkAppPermissions()
	a.checkOpenByPlace()
	if a.licensor.Named() {
		a.engine.SetLicensor(a.licensor)
	}
	a.checkLicensedApps()
	a.engine.SetServiceVersion(a.Version)

	a.eventBus = events.NewBus()

	// The channel-based component bus.
	channelCfg := bus.DefaultChannelConfig()
	a.busWiring = bus.NewWiring(channelCfg)

	// Bridge channel-based EventPublish messages into the event bus.
	go a.eventBus.RunWithChannel(context.Background(), a.busWiring.EventPublishCh)

	a.Logger.Info("channel-based component bus initialized",
		"default_buffer", channelCfg.Default,
		"channels", len(a.busWiring.Channels()),
	)

	a.engine.SetWiring(a.busWiring)
	a.engine.SetEventBus(a.eventBus)

	a.automationLoader = automations.NewLoader(automations.LoaderOptions{
		Logger:    a.Logger,
		Registry:  a.registry,
		Functions: a.engine.Functions(),
	})

	// Strict automation boot (memql#2830). The scheduler loads automations
	// from its own goroutine, where a load error can only be LOGGED -- the
	// node would come up green with the broken automation silently missing.
	// So gate it here, synchronously, where a.fatal can still refuse the
	// boot. This is the automation-tree half of the same strict-boot
	// contract engine.Init enforces for every other construct kind;
	// MEMQL_DSL_ALLOW_SKIPS is the shared operator break-glass.
	loadedAutomations, err := a.automationLoader.LoadAll()
	if err != nil {
		a.fatal("automation tree failed to load", "error", err, "component", automations.ComponentName)
	}

	a.stepRegistry = automationSteps.NewRegistry()

	// #561: elect one cluster-wide owner of SCHEDULED (cron) automations via
	// a Postgres advisory lock, so the daily purges run once across the whole
	// cluster instead of once per node-type (and once per replica once the
	// node-types scale). Started BEFORE the scheduler so the lock is held by
	// the time the first cron can fire.
	//
	// memql#1930: the lock is session-scoped and held for the leader's
	// LIFETIME, so it resolves its connection via the DIRECT (non-pooled)
	// endpoint -- a transaction-mode pooler would recycle the backend out
	// from under the held lock. Unchanged when DIRECT_DSN is unset.
	cronLeader := automations.NewCronLeader(a.directDBGetter(), a.Logger)
	a.Dependencies = append(a.Dependencies, cronLeader)
	if a.licensor.Named() && a.nodeType == node.NodeTypeBFF {
		a.licenseFetcher = memql.NewLicenseFetcher(a.engine, a.licensor, cronLeader.ScopedGate(memql.LicenseLease), a.Logger)
		a.Dependencies = append(a.Dependencies, a.licenseFetcher)
	}

	// #561: cross-replica idempotency for EVENT-triggered automations. When a
	// node-type runs >=2 replicas an event can reach more than one (the
	// EventBridge dedup is per-process); the guard claims each execution in
	// the DB so exactly one replica runs it, and logs/counts any prevented
	// duplicate so a double-fire is always observable.
	clusterGuard := automations.NewClusterExecutionGuard(a.db.BunDB, a.Logger)
	a.Dependencies = append(a.Dependencies, clusterGuard)

	scheduleGate, err := a.scheduledAutomationGate(cronLeader, loadedAutomations)
	if err != nil {
		a.fatal("invalid automation schedule placement", "error", err)
	}
	a.automationScheduler, err = automations.NewScheduler(automations.SchedulerOptions{
		Logger:       nil,
		Loader:       a.automationLoader,
		Engine:       a.engine,
		EventBus:     a.eventBus,
		StepRegistry: a.stepRegistry,
		LeaderGate:   cronLeader.IsLeader,
		ScheduleGate: scheduleGate,
		ClusterGuard: clusterGuard,
	})
	if err != nil {
		a.fatal("failed to create automation scheduler", "error", err, "component", automations.ComponentName)
	}
	a.automationScheduler.SetWiring(a.busWiring)
	a.engine.SetAutomationGraphSource(a.automationScheduler)

	// The multi-step logic dispatcher, over the same step registry the
	// automation runtime uses.
	a.engine.SetLogicRunner(automations.NewLogicRunner(a.engine, a.stepRegistry, a.Logger))

	a.Dependencies = append(a.Dependencies, a.engine)
	a.Dependencies = append(a.Dependencies, a.automationScheduler)

	// Account stamping's rollout switch (component/memql/account_ownership_runner.go).
	// The engine records the account of a row only once every live node runs
	// an engine that knows the accountId field, and a node learns that from
	// the database through this runner. On EVERY node type: the stamp is in
	// the write path every node type runs. Registered after the engine, so it
	// is started after it and stopped before it.
	accountOwnership, err := memql.NewAccountOwnershipRunner(a.engine, a.BunDB, a.Logger)
	if err != nil {
		a.fatal("invalid account-stamping activation configuration", "error", err, "component", memql.ComponentName)
	}
	a.Dependencies = append(a.Dependencies, accountOwnership)

	// Required accounts' day-one list (component/memql/account_required.go).
	// Once per installation the engine records who is in no account on the
	// day this release first runs. On EVERY node type: whichever node asks
	// first records the list, and the others find it recorded and stop.
	accountRequired := memql.NewAccountRequiredRunner(a.engine, a.BunDB, a.Logger)
	a.Dependencies = append(a.Dependencies, accountRequired)

	// The seed materializer starts in the background once the engine is
	// ready: the engine's database getter is live only then. Failures are
	// logged and do not stop the start.
	if sm := a.engine.SeedMaterializer(); sm != nil {
		go func() {
			<-a.engine.Ready()
			if err := sm.Start(context.Background()); err != nil {
				a.Logger.Warn("seed materializer failed to start",
					"component", "memql.seedMaterializer", "error", err)
			}
		}()
	}
}

// checkLicensedApps refuses the start of a node with a licensor while an app that it was built
// with has not said whether it is core, by license or an instance's own. No operator can go
// around it: what is asked of a compiled app was written with the app.
func (a *App) checkLicensedApps() {
	if !auth.LicensorNamed() {
		return
	}
	if err := memql.CheckLicensedApps(); err != nil {
		a.fatal("with a licensor, every app says how an instance comes by it", "error", err)
	}
}

// checkOpenByPlace refuses the start when something is open by place that is no builtin with a
// right to read. Under the break-glass that boots despite skipped DSL it logs that instead, as
// checkAppPermissions does: whatever is skipped is called by nobody, and a builtin with another
// right goes on asking for it.
func (a *App) checkOpenByPlace() {
	err := a.engine.CheckOpenByPlace()
	if err == nil {
		return
	}
	if memql.DSLAllowSkips() {
		a.Logger.Error(memql.AllowSkipsEnvVar+" set: booting although what is open by place does not match (operator break-glass)", "error", err)
		return
	}
	a.fatal("what is open by place does not match", "error", err)
}

// checkAppPermissions refuses the start when a right of an app has no permission,
// or a permission opens a right that nothing asks for. Every type of node builds
// its engine through engineAndBus, so it holds for each of them, before anything
// is served.
//
// Under the break-glass that boots despite skipped DSL it logs the problems
// instead: a construct that was skipped asks for nothing, so the permission that
// opens its right would stop the very start the operator asked for. Nobody may do
// more for it, because a permission decides no call.
func (a *App) checkAppPermissions() {
	err := a.engine.CheckAppPermissions()
	if err == nil {
		return
	}
	if memql.DSLAllowSkips() {
		a.Logger.Error(memql.AllowSkipsEnvVar+" set: booting although the apps' rights and their permissions do not match (operator break-glass)",
			"error", err)
		return
	}
	a.fatal("the apps' rights and their permissions do not match", "error", err)
}
