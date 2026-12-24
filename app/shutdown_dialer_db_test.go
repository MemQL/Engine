package app

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/core/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

// heldNodeRead holds one read of the instance's nodes at the database until
// whoever asked breaks it off, and then for as long as goesOn takes.
type heldNodeRead struct {
	held    atomic.Bool
	entered chan struct{}
	goesOn  func()
}

func (h *heldNodeRead) BeforeQuery(ctx context.Context, event *bun.QueryEvent) context.Context {
	if strings.Contains(event.Query, "v1:cluster:node") && h.held.CompareAndSwap(false, true) {
		close(h.entered)
		<-ctx.Done()
		h.goesOn()
	}
	return ctx
}
func (*heldNodeRead) AfterQuery(context.Context, *bun.QueryEvent) {}

// watchedPool connects like the connector it has, and says when its pool closes.
type watchedPool struct {
	driver.Connector
	closes func()
}

func (p *watchedPool) Close() error { p.closes(); return nil }

// The dialer and the reconciler read the instance's nodes on their own clock,
// also while their node stops. The pool is there until both have ended. They are
// told to stop at once, so a database that does not answer is waited for once.
func TestShutdownDBWaitsForAReadOfTheInstancesNodes(t *testing.T) {
	engine, _ := testEngineAndDB(t)
	db, err := memorynodes.NewMemoryNodesDatabase(database.WithDSN(dbtest.DSN()))
	require.NoError(t, err)
	// As in shutdownStreamFixture: a real pool, closed as production closes it.
	watched := &watchedPool{Connector: pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))}
	pool := bun.NewDB(sql.OpenDB(watched), pgdialect.New())
	db.DB, db.Bun, db.Logger = pool.DB, pool, engine.Logger
	engine.SetDatabaseGetter(db.BunDB)

	identity := &node.Identity{ID: "shutdown-dialer-fixture", Type: node.NodeTypeBFF}
	peers := node.NewPeerManager(identity, engine.Logger)
	dialer := node.NewWorkerDialer(identity, peers, engine, nil, nil, engine.Logger)
	reconciler := node.NewTopologyReconciler(identity, peers, engine, db.BunDB, engine.Logger)

	atOnce, stillReading := make(chan bool, 1), make(chan []common.ComponentName, 1)
	read := &heldNodeRead{entered: make(chan struct{}), goesOn: func() {
		limit := time.Now().Add(5 * time.Second)
		for reconciler.IsRunning() && time.Now().Before(limit) {
			time.Sleep(5 * time.Millisecond)
		}
		atOnce <- !reconciler.IsRunning()
		time.Sleep(50 * time.Millisecond) // whoever does not wait for the read closes the pool now
	}}
	pool.AddQueryHook(read)
	watched.closes = func() {
		running := []common.ComponentName{}
		if dialer.IsRunning() {
			running = append(running, dialer.ComponentName())
		}
		if reconciler.IsRunning() {
			running = append(running, reconciler.ComponentName())
		}
		stillReading <- running
	}
	t.Cleanup(func() { _ = pool.Close() })

	a := &App{
		Logger: engine.Logger, db: db, engine: engine, nodeIdentity: identity,
		eventBus:     events.NewBus(events.WithLogger(engine.Logger)),
		Dependencies: []common.Dependency{dialer, reconciler},
	}
	started := make(chan struct{})
	unsubscribe := a.eventBus.Subscribe(events.TopicSystemStartup, func(events.Event) { close(started) })
	defer unsubscribe()

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		runApplication(RunConfig{
			Logger: a.Logger, ShutdownTimeout: 20 * time.Second, DrainDelay: -1, GracePeriod: -1,
			// The node is told to stop once it runs and the dialer reads.
			WaitForSignal: func(ctx context.Context) os.Signal {
				for _, reached := range []chan struct{}{started, read.entered} {
					select {
					case <-reached:
					case <-ctx.Done():
						return nil
					}
				}
				return syscall.SIGTERM
			},
		}, a)
	}()
	select {
	case <-finished:
	case <-time.After(30 * time.Second):
		t.Fatal("the node did not stop")
	}
	require.Nil(t, a.db.BunDB(), "the connection pool must actually be released")
	assert.Empty(t, <-stillReading, "this still read the instance's nodes when the pool closed")
	assert.True(t, <-atOnce, "the reconciler was told to stop only after the dialer's read had ended")
}
