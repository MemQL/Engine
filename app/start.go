package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/buildinfo"
	"github.com/MemQL/Engine/core/common"
)

// Node is a node program running in this process, started with Start.
type Node struct {
	app      *App
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

// startRefused carries a start-up refusal out of Build, which reports one
// through Overrides.FatalWithLogger, to Start, which returns it.
type startRefused struct{ err error }

// Start builds the node program this process's environment names, as Main
// does (the build tag, else MEMQL_NODE_TYPE), runs it in this process, and
// returns once every part of it is ready. Stop stops it.
//
// It is for a program that runs a node beside work of its own, and for tests
// that start nodes, such as an app's test that starts the sign-in, API and
// app nodes on one database. Unlike Main it watches no signal, skips the
// drain delays and does not make the node's parts the process's health
// report, so one process may run several nodes: start them one after
// another, with each one's environment set before its Start, its own
// MEMQL_NODE_ID among it (the mesh takes a peer under a node's own id for the
// node itself). A start-up Main would end the process for is returned as an
// error instead.
func Start(ctx context.Context, logger *slog.Logger) (node *Node, err error) {
	if logger == nil {
		return nil, errors.New("app.Start: a logger is required")
	}
	defer func() {
		if r := recover(); r != nil {
			refused, ok := r.(startRefused)
			if !ok {
				panic(r)
			}
			node, err = nil, refused.err
		}
	}()
	a := Build(logger, buildinfo.Version(), Overrides{
		FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			panic(startRefused{err: fmt.Errorf("the node did not start: %s %v", msg, args)})
		},
	})

	n := &Node{app: a, stop: make(chan struct{}), done: make(chan struct{})}
	ready := make(chan error, 1)
	go func() {
		defer close(n.done)
		runApplication(RunConfig{
			Logger:          logger,
			ShutdownTimeout: DefaultRunShutdownTimeout,
			DrainDelay:      -1,
			GracePeriod:     -1,
			WaitForReady: func(readyCtx context.Context, deps []common.Dependency) error {
				err := waitForDependenciesReady(readyCtx, deps, logger)
				ready <- err
				return err
			},
			WaitForSignal: func(runCtx context.Context) os.Signal {
				select {
				case <-n.stop:
					return syscall.SIGTERM
				case <-runCtx.Done():
					return nil
				}
			},
		}, a)
	}()

	select {
	case err := <-ready:
		if err != nil {
			<-n.done
			return nil, fmt.Errorf("the node did not become ready: %w", err)
		}
		return n, nil
	case <-ctx.Done():
		_ = n.Stop(context.Background())
		return nil, fmt.Errorf("the node did not become ready: %w", ctx.Err())
	}
}

// Stop stops the node: it is marked stopped in the mesh, its parts stop in
// order, and its database pools close. It returns once the node has stopped,
// or with the context's error if that comes first. Calling it again waits
// for the same stop.
func (n *Node) Stop(ctx context.Context) error {
	n.stopOnce.Do(func() { close(n.stop) })
	select {
	case <-n.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Type is the node's type: "identity", "bff", or an app's node type.
func (n *Node) Type() string { return string(n.app.nodeType) }

// Engine is the node's engine.
func (n *Node) Engine() *memql.MemQLEngine { return n.app.engine }

// SeedsDone waits for the node's start-up seeding, which runs beside the
// ready node, to finish its sweep.
func (n *Node) SeedsDone(ctx context.Context) error {
	seeds := n.app.engine.SeedMaterializer()
	if seeds == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	return seeds.Start(ctx)
}
