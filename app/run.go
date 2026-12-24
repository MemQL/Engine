package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/core/common"
)

// DefaultRunShutdownTimeout bounds the final stop of the dependencies.
const DefaultRunShutdownTimeout = 30 * time.Second

// DefaultShutdownDrainDelay is how long a node keeps serving after it turns
// its readiness off, so the platform can take it out of rotation before it
// stops accepting work.
const DefaultShutdownDrainDelay = 5 * time.Second

// DefaultShutdownGracePeriod bounds the wait for in-flight user streams to
// finish once the node is out of rotation.
const DefaultShutdownGracePeriod = 25 * time.Second

// DefaultStartupReadyWarningInterval is how often start-up logs which
// dependency it is still waiting for.
const DefaultStartupReadyWarningInterval = 30 * time.Second

// RunConfig configures Run. Logger and Version are required; every other
// field has a default.
type RunConfig struct {
	Logger    *slog.Logger
	Version   string
	Overrides Overrides
	// ShutdownTimeout bounds the stop of the dependencies.
	ShutdownTimeout time.Duration
	// BeginDrain turns the node's readiness off, so the platform stops
	// routing to it.
	BeginDrain func()
	// DrainDelay is how long the node keeps serving after BeginDrain.
	DrainDelay time.Duration
	// GracePeriod bounds the wait for ActiveWork to reach zero.
	GracePeriod time.Duration
	// ActiveWork counts the user streams still open.
	ActiveWork func() int64
	// WaitForReady blocks until every dependency reports ready.
	WaitForReady func(ctx context.Context, deps []common.Dependency) error
	// Start and Stop start and stop the dependencies.
	Start func(deps ...common.Dependency)
	Stop  func(ctx context.Context, deps ...common.Dependency)
	// WaitForSignal returns the signal that triggers a shutdown.
	WaitForSignal func(ctx context.Context) os.Signal
	// SetHealth hands the dependencies to the health endpoint.
	SetHealth func(deps []common.Dependency)
}

// Run builds the node and runs it until a shutdown is triggered.
func Run(cfg RunConfig) {
	if cfg.Logger == nil {
		panic("app.Run: Logger is required")
	}
	if cfg.Version == "" {
		panic("app.Run: Version is required")
	}
	runApplication(cfg, Build(cfg.Logger, cfg.Version, cfg.Overrides))
}

func runApplication(cfg RunConfig, application *App) {
	timeout := cfg.ShutdownTimeout
	if timeout <= 0 {
		timeout = DefaultRunShutdownTimeout
	}
	start := cfg.Start
	if start == nil {
		start = DefaultStartDependencies
	}
	stop := cfg.Stop
	if stop == nil {
		stop = DefaultStopDependencies
	}
	waitForReady := cfg.WaitForReady
	if waitForReady == nil {
		waitForReady = func(ctx context.Context, deps []common.Dependency) error {
			return waitForDependenciesReady(ctx, deps, cfg.Logger)
		}
	}

	// The shutdown watcher starts before the dependencies, so a signal during
	// a slow start-up still stops the node cleanly.
	runCtx, shutdown, stopWatching := watchShutdownTrigger(cfg.WaitForSignal, application.OperatorDrainSignal())
	defer stopWatching()

	if cfg.SetHealth != nil {
		cfg.SetHealth(application.Dependencies)
	}
	start(application.Dependencies...)

	// A node is ready only when every dependency is: until then it does not
	// advertise itself as ready.
	readyErr := waitForReady(runCtx, application.Dependencies)
	if readyErr == nil {
		readyErr = runCtx.Err()
	}
	if readyErr != nil {
		cfg.Logger.Warn("startup interrupted before dependencies were ready", "error", readyErr)
		application.BeginNodeDrain()
		if cfg.BeginDrain != nil {
			cfg.BeginDrain()
		}
		application.MarkNodeStopped()
		application.releaseDatabasePools(timeout)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		stop(shutdownCtx, application.Dependencies...)
		return
	}

	application.MarkNodeReady()
	application.EmitSystemStartup()

	// A signal and an owner's maintenance request take the same drain path.
	trigger := <-shutdown
	cfg.Logger.Info("shutdown triggered", "trigger", trigger,
		"reason", application.OperatorDrainReason())

	application.BeginNodeDrain()
	applyShutdownDrain(cfg.Logger, cfg.BeginDrain, cfg.DrainDelay, time.Sleep)
	waitForInflightDrain(cfg.Logger, cfg.ActiveWork, cfg.GracePeriod, time.Sleep)
	application.waitForShutdownHandlers(timeout)
	// Stopped is written before the pools close, so the node's own last
	// status write lands.
	application.MarkNodeStopped()
	application.releaseDatabasePools(timeout)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stop(shutdownCtx, application.Dependencies...)
	cfg.Logger.Info("shutdown complete")
}

// releaseDatabasePools stops what reads the instance's nodes on its own clock,
// closes the user streams that still hold a request and then the database pool,
// so a drained node gives its connections back before the process ends.
func (a *App) releaseDatabasePools(timeout time.Duration) {
	if a == nil || a.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// A read under way needs the pool until it ends, so the node waits for it.
	// First, because a stream that is held may use up the time there is. And both
	// at once, so a database that does not answer is waited for once.
	var readers sync.WaitGroup
	for _, dep := range a.Dependencies {
		switch dep.(type) {
		case *node.WorkerDialer, *node.TopologyReconciler:
			readers.Go(func() { dep.Stop(ctx) })
		}
	}
	readers.Wait()
	if a.grpcServer != nil {
		a.grpcServer.Stop(ctx)
	}
	stats := a.db.ClosePool(ctx)
	a.Logger.Info("released database connection pool on drain",
		"openConnections", stats.OpenConnections,
		"inUse", stats.InUse,
		"idle", stats.Idle,
		"maxOpenConnections", stats.MaxOpenConnections,
		"waitCount", stats.WaitCount,
	)
}

// applyShutdownDrain turns readiness off, then keeps serving for the drain
// delay. A zero delay means the default; a negative one skips the wait.
func applyShutdownDrain(logger *slog.Logger, beginDrain func(), delay time.Duration, sleep func(time.Duration)) {
	if beginDrain != nil {
		beginDrain()
	}
	if delay == 0 {
		delay = DefaultShutdownDrainDelay
	}
	if delay <= 0 {
		return
	}
	if logger != nil {
		logger.Info("draining before shutdown", "delay", delay.String())
	}
	sleep(delay)
}

const inflightPollInterval = 250 * time.Millisecond

// waitForInflightDrain waits, bounded by grace, for the in-flight user work
// to finish. A zero grace means the default; a negative one skips the wait.
func waitForInflightDrain(logger *slog.Logger, activeWork func() int64, grace time.Duration, sleep func(time.Duration)) {
	if grace == 0 {
		grace = DefaultShutdownGracePeriod
	}
	if grace < 0 || activeWork == nil {
		return
	}
	if n := activeWork(); n <= 0 {
		return
	}
	if logger != nil {
		logger.Info("waiting for in-flight work to drain",
			"grace", grace.String(), "active", activeWork())
	}
	deadline := grace
	for deadline > 0 {
		step := inflightPollInterval
		if step > deadline {
			step = deadline
		}
		sleep(step)
		deadline -= step
		if n := activeWork(); n <= 0 {
			if logger != nil {
				logger.Info("in-flight work drained; proceeding to shutdown")
			}
			return
		}
	}
	if logger != nil {
		logger.Warn("in-flight grace period elapsed; proceeding to shutdown with work still active",
			"grace", grace.String(), "active", activeWork())
	}
}

// DefaultWaitForDependenciesReady blocks until every dependency is ready.
func DefaultWaitForDependenciesReady(ctx context.Context, deps []common.Dependency) error {
	return waitForDependenciesReady(ctx, deps, slog.Default())
}

func waitForDependenciesReady(ctx context.Context, deps []common.Dependency, logger *slog.Logger) error {
	warning := time.NewTicker(DefaultStartupReadyWarningInterval)
	defer warning.Stop()
	for _, dep := range deps {
		if dep == nil {
			continue
		}
		ready := dep.Ready()
		waiting := true
		for waiting {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("waiting for %s: %w", dep.ComponentName(), err)
			}
			select {
			case <-ready:
				waiting = false
			case <-ctx.Done():
				return fmt.Errorf("waiting for %s: %w", dep.ComponentName(), ctx.Err())
			case <-warning.C:
				logger.Warn("startup is waiting for a dependency", "dependency", dep.ComponentName())
			}
		}
	}
	return ctx.Err()
}

// DefaultStartDependencies starts every dependency in order.
func DefaultStartDependencies(dependencies ...common.Dependency) {
	for _, dep := range dependencies {
		dep.Start(context.Background())
	}
}

// DefaultStopDependencies stops the dependencies by Order, highest first; a
// tie stops in reverse registration order. A dependency stopped without a
// deadline gets DefaultRunShutdownTimeout.
func DefaultStopDependencies(ctx context.Context, dependencies ...common.Dependency) {
	if len(dependencies) == 0 {
		return
	}
	ordered := append([]common.Dependency(nil), dependencies...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Order() == ordered[j].Order() {
			return i > j
		}
		return ordered[i].Order() > ordered[j].Order()
	})
	for _, dep := range ordered {
		stopCtx := ctx
		if stopCtx == nil {
			stopCtx = context.Background()
		}
		var cancel context.CancelFunc
		if _, hasDeadline := stopCtx.Deadline(); !hasDeadline {
			stopCtx, cancel = context.WithTimeout(context.Background(), DefaultRunShutdownTimeout)
		}
		dep.Stop(stopCtx)
		if cancel != nil {
			cancel()
		}
	}
}

// DefaultWaitForShutdownSignal waits for SIGINT or SIGTERM.
func DefaultWaitForShutdownSignal(ctx context.Context) os.Signal {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case sig := <-signals:
		return sig
	case <-ctx.Done():
		return nil
	}
}

// watchShutdownTrigger returns a context cancelled by the first trigger, a
// channel that names it, and a cleanup that joins the watcher. With no wait
// function the signals are registered before it returns, so none is missed.
func watchShutdownTrigger(wait func(context.Context) os.Signal, opDrain <-chan struct{}) (context.Context, <-chan string, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 1)
	waitDone := make(chan struct{})
	if wait == nil {
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
		close(waitDone)
	} else {
		go func() {
			defer close(waitDone)
			if sig := wait(ctx); sig != nil {
				signals <- sig
			}
		}()
	}
	trigger := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(trigger)
		label := "cancelled"
		select {
		case sig := <-signals:
			label = "signal:" + sig.String()
		case <-opDrain:
			label = "operator"
		case <-ctx.Done():
		}
		cancel()
		if wait == nil {
			signal.Stop(signals)
		}
		<-waitDone
		trigger <- label
	}()
	return ctx, trigger, func() {
		cancel()
		<-done
	}
}
