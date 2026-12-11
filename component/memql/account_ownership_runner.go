package memql

// account_ownership_runner.go -- this node's background work for account
// ownership. Every interval it reads again the state the rule for rows with no
// account decides on (unplaced_rows.go): how far the assignment job has judged
// each kind, and who the primary owner is. Then it runs one batch of the
// assignment job, which also carries the rows that follow a parent whose
// account changed (account_follow.go).
//
// Every node runs its own runner, on every node type. The rule cannot ask the
// database on every request, so each node keeps a copy of its state, read on
// every tick so that every replica holds the same snapshot within one tick of
// the others, and once before the node reports ready, so a node restarting
// does not serve its first seconds without it. A reading that fails keeps the
// previous snapshot, which cuts fewer rows than a newer one and never more,
// and is logged at most once per backoff. It does not fail the tick: the
// assignment must not stop because a read for that rule failed.

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/core/common"
	"github.com/MemQL/Engine/core/component"
)

const (
	// accountOwnershipInterval is the time between two ticks.
	accountOwnershipInterval = 5 * time.Second
	// accountOwnershipDeadline bounds one tick, and the first reading of the
	// rule's state, which is the only thing here a node waits for before it
	// serves (run). A tick that cannot finish in the time before the next one
	// is due is better abandoned than stacked.
	accountOwnershipDeadline = 5 * time.Second
	// accountOwnershipBackoff is how long a node waits after a tick that
	// failed, so that a failure is not logged twelve times a minute.
	accountOwnershipBackoff = time.Minute
)

// AccountOwnershipRunner runs the assignment of rows one batch per tick, and
// keeps this node's copy of the state of the rule for rows with no account.
// One per node; see the file header.
//
// It keeps the default component order, which is the engine's, and is
// registered after the engine, so it is started after the engine and stopped
// before it, while the database it reads is still up.
type AccountOwnershipRunner struct {
	*component.Component
	engine   *MemQLEngine
	provider func() *bun.DB
	logger   *slog.Logger
	// interval and assign are accountOwnershipInterval and the engine's
	// runAccountAssignmentBatch. Seams, not configuration: nothing sets them
	// outside a test, where a loop has to tick in milliseconds and a batch has
	// to be counted.
	interval time.Duration
	assign   func(context.Context) error
	// lastUnplacedWarn spaces the warnings of a failing read of the rows with
	// no account rule's state (refreshUnplacedRows): that failure fails no
	// tick, so nothing else backs it off. Only run's goroutine touches it.
	lastUnplacedWarn time.Time
}

// NewAccountOwnershipRunner builds the runner for one node. provider is
// resolved on every tick, because the database connects and reconnects after
// the runner is built. With no database a tick does nothing: the state's
// refresh and the assignment batch each return at once.
func NewAccountOwnershipRunner(e *MemQLEngine, provider func() *bun.DB, logger *slog.Logger) (*AccountOwnershipRunner, error) {
	if e == nil || provider == nil {
		return nil, errors.New("account ownership runner: the engine and the database provider are both required")
	}
	comp, err := component.New(common.ComponentName("accountOwnershipRunner"))
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	r := &AccountOwnershipRunner{
		Component: comp,
		engine:    e,
		provider:  provider,
		logger:    logger,
		interval:  accountOwnershipInterval,
		assign:    e.runAccountAssignmentBatch,
	}
	if err := r.ConfigureLifecycle(component.WithRunHook(r.run)); err != nil {
		return nil, err
	}
	return r, nil
}

// run reads the rule's state once before the node reports ready, then ticks.
func (r *AccountOwnershipRunner) run(ctx context.Context, markStarted func()) error {
	retryAfter := r.pass(ctx, time.Now(), func(ctx context.Context) error {
		r.refreshUnplacedRows(ctx)
		return nil
	})
	markStarted()
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			if now.Before(retryAfter) {
				continue
			}
			retryAfter = r.pass(ctx, now, r.tick)
		}
	}
}

// pass runs one step under the tick deadline, and answers when the next may
// run: at once after a step that worked, after the backoff after one that
// failed.
func (r *AccountOwnershipRunner) pass(ctx context.Context, now time.Time, step func(context.Context) error) time.Time {
	stepCtx, cancel := context.WithTimeout(ctx, accountOwnershipDeadline)
	defer cancel()
	if err := step(stepCtx); err != nil && ctx.Err() == nil {
		r.logger.Warn("account ownership pass failed", "error", err, "retryIn", accountOwnershipBackoff.String())
		return now.Add(accountOwnershipBackoff)
	}
	return time.Time{}
}

// tick reads the rule's state again and runs one batch of the assignment.
func (r *AccountOwnershipRunner) tick(ctx context.Context) error {
	r.refreshUnplacedRows(ctx)
	return r.assign(ctx)
}

// refreshUnplacedRows reads the state of the rule for rows with no account into
// the engine (refreshUnplacedRowState). A node with no database yet keeps its
// snapshot. A failure keeps it too and is logged, at
// most once per accountOwnershipBackoff while it goes on: it fails no tick, so
// the tick's own backoff never spaces it, and a warning every five seconds
// says nothing the first did not. A read cut short because the runner is
// stopping is not a failure.
func (r *AccountOwnershipRunner) refreshUnplacedRows(ctx context.Context) {
	db := r.provider()
	if db == nil {
		return
	}
	err := r.engine.refreshUnplacedRowState(ctx, db)
	if err == nil {
		r.lastUnplacedWarn = time.Time{}
		return
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	if now := time.Now(); r.lastUnplacedWarn.IsZero() || now.Sub(r.lastUnplacedWarn) >= accountOwnershipBackoff {
		r.lastUnplacedWarn = now
		r.logger.Warn("rows with no account: reading the state of their rule failed; this node keeps the snapshot it has",
			"error", err, "nextWarningIn", accountOwnershipBackoff.String())
	}
}
