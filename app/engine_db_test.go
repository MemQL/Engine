package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/automations"
	"github.com/MemQL/Engine/component/automations/steps"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// testEngineAndDB opens its own pool on the test database and builds an engine
// on it, as a node does: one call is one replica, with its own pool, engine
// and caches over the shared rows.
func testEngineAndDB(t *testing.T) (*memql.MemQLEngine, *bun.DB) {
	t.Helper()
	dsn := dbtest.DSN()
	if dsn == "" {
		dbtest.Unreachable(t, "a node's engine", dsn, errors.New("no server is named"))
	}
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		dbtest.Unreachable(t, "a node's engine", dsn, err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := memql.LoadUnifiedConcepts(nil); err != nil {
		t.Fatal(err)
	}
	e, err := memql.New(db)
	if err != nil {
		t.Fatal(err)
	}
	e.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	if err = e.Init(memorynodes.DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
	e.SetLogicRunner(automations.NewLogicRunner(e, steps.NewRegistry(), e.Logger))
	return e, db
}

// testMutation runs the named mutation with its arguments as JSON literals,
// and fails the test when the engine refuses it.
func testMutation(t *testing.T, e *memql.MemQLEngine, ctx context.Context, name string, args map[string]any) {
	t.Helper()
	var values []string
	for k, v := range args {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, k+":"+string(b))
	}
	if _, err := e.Execute(ctx, "mutation "+name+"("+strings.Join(values, ",")+")"); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// loopbackAddress is a free loopback address for a test server to listen on.
func loopbackAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}
