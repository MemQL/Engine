// Package dbtest gives the database tests of a process a brand-new database of
// their own, made the way an instance's database is made.
//
// MEMQL_DATABASE_DSN names a PostgreSQL server: any database on it that its
// user can connect to, and the user needs CREATEDB. The first EnsureSchema of
// a process creates a new database on that server with the engine's own
// database.CreateInstanceDatabase, builds the engine's tables in it by starting
// the engine's database on it, and points MEMQL_DATABASE_DSN at it for the rest
// of the process. Main, which a package's TestMain calls, drops it when the
// tests have run.
//
// So no two test processes share a database, nothing is written into the
// database the variable named, and every run starts from nothing.
//
// MEMQL_REQUIRE_DB=1, which `make test` sets, turns a missing or unreachable
// server into a failure instead of a skip.
package dbtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/core/common"
)

// dsnEnv is the environment variable that names the server, and, once
// EnsureSchema has run, the process's own database.
const dsnEnv = "MEMQL_DATABASE_DSN"

// RequireDBEnv is the opt-in that turns database skips into failures.
const RequireDBEnv = "MEMQL_REQUIRE_DB"

// buildWait bounds the first start that builds the engine's tables.
const buildWait = 90 * time.Second

var (
	once          sync.Once
	onceReachable bool
	onceErr       error
	onceDrop      func()
)

// Main runs a package's tests on a database of their own: it calls
// EnsureSchema, runs the tests, and drops the database. A package whose tests
// need the database calls it from TestMain:
//
//	func TestMain(m *testing.M) { os.Exit(dbtest.Main(m)) }
func Main(m *testing.M) int {
	reachable, err := EnsureSchema(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "dbtest: %v\n", err)
		return 1
	}
	code := m.Run()
	if reachable && onceDrop != nil {
		onceDrop()
	}
	return code
}

// EnsureSchema gives the process its database the first time it is called, and
// gives every later call the first call's answer. It reports reachable=false
// with no error when no server is named or none answers, so each test can skip
// on its own; under MEMQL_REQUIRE_DB those are errors.
func EnsureSchema(ctx context.Context) (reachable bool, err error) {
	once.Do(func() {
		onceReachable, onceDrop, onceErr = ensureSchema(ctx)
	})
	return onceReachable, onceErr
}

// openPool opens a pool on what MEMQL_DATABASE_DSN names. The driver panics at a DSN
// that it cannot read, and quotes it. That would put the password into the output of the
// tests, so the error here names the variable and says no more of the DSN.
func openPool(dsn string) (pool *sql.DB, err error) {
	defer func() {
		if recover() != nil {
			pool, err = nil, fmt.Errorf("%s: %w", dsnEnv, database.ErrUnreadableDSN)
		}
	}()
	return sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), nil
}

// ensureSchema creates and builds the process's database, and returns how to
// drop it. It is EnsureSchema without the once, so its cases can be tested.
func ensureSchema(ctx context.Context) (reachable bool, drop func(), err error) {
	server := strings.TrimSpace(os.Getenv(dsnEnv))
	if server == "" {
		if RequireDB() {
			return false, nil, fmt.Errorf("%s=1 but %s is unset: it must name a PostgreSQL server "+
				"the tests may create databases on (`make test` starts one)", RequireDBEnv, dsnEnv)
		}
		return false, nil, nil
	}

	admin, err := openPool(server)
	if err != nil {
		return false, nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	perr := admin.PingContext(pingCtx)
	cancel()
	_ = admin.Close()
	if perr != nil {
		if RequireDB() {
			return false, nil, fmt.Errorf("%s=1 but Postgres is UNREACHABLE at %s: %w%s",
				RequireDBEnv, SafeDSN(server), perr, reachabilityHint(perr))
		}
		return false, nil, nil
	}

	name, err := processDatabaseName(os.Args[0])
	if err != nil {
		return true, nil, err
	}
	dsn, err := database.CreateInstanceDatabase(ctx, server, name)
	if err != nil {
		return true, nil, err
	}
	drop = func() {
		if derr := dropDatabase(server, name); derr != nil {
			fmt.Fprintf(os.Stderr, "dbtest: could not drop the test database %s (drop it by hand): %v\n", name, derr)
		}
	}
	if err := buildTables(ctx, dsn); err != nil {
		drop()
		return true, nil, fmt.Errorf("build the engine's tables in %s: %w", name, err)
	}
	if err := os.Setenv(dsnEnv, dsn); err != nil {
		drop()
		return true, nil, err
	}
	return true, drop, nil
}

// processDatabaseName names the database of one test process: test_, the test
// binary's name, and eight random hex digits, within the 63 bytes PostgreSQL
// keeps and the characters database.CreateInstanceDatabase accepts.
func processDatabaseName(binary string) (string, error) {
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(filepath.Base(binary), ".exe"), ".test"))
	base = strings.Trim(strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, base), "_")
	if base == "" {
		base = "pkg"
	}
	const room = 63 - len("test_") - len("_") - 8
	if len(base) > room {
		base = strings.TrimRight(base[:room], "_")
	}
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return "", fmt.Errorf("name the test database: %w", err)
	}
	return "test_" + base + "_" + hex.EncodeToString(suffix), nil
}

// buildTables takes the new database through one engine start, which creates
// the extension, runs the migrations and the hooks, and reports the outcome.
func buildTables(ctx context.Context, dsn string) error {
	var base database.Database
	db, err := database.NewTimescaleDBDatabase(common.ComponentName("dbtest"),
		database.WithDSN(dsn), base.WithLoggerWriter(io.Discard))
	if err != nil {
		return err
	}
	db.Start(ctx)
	defer db.Stop(context.Background())
	select {
	case <-db.Ready():
	case <-time.After(buildWait):
		return fmt.Errorf("the database did not become ready within %v", buildWait)
	}
	return db.MigrationError()
}

// dropDatabase drops the process's database from the server, closing whatever
// connections the tests left open on it.
func dropDatabase(server, name string) error {
	admin, err := openPool(server)
	if err != nil {
		return err
	}
	defer admin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, err = admin.ExecContext(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
	return err
}

// EmptyDatabase creates a database for one test alone on the server
// MEMQL_DATABASE_DSN names, and returns its DSN. It holds no tables: the nodes
// the test starts build them, as on a new instance. It is dropped when the
// test ends. A test of a node's start-up needs one, because the process's own
// database holds what other tests wrote. purpose names the test in a skip or
// a failure, as Unreachable's does.
func EmptyDatabase(t testing.TB, purpose string) string {
	t.Helper()
	server := DSN()
	if server == "" {
		Unreachable(t, purpose, server, fmt.Errorf("%s is unset", dsnEnv))
		return ""
	}
	probe, err := openPool(server)
	if err != nil {
		t.Fatalf("%s: %v", purpose, err)
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err = probe.PingContext(ctx)
	cancel()
	_ = probe.Close()
	if err != nil {
		Unreachable(t, purpose, server, err)
		return ""
	}
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("%s: name the database: %v", purpose, err)
	}
	name := "fresh_" + hex.EncodeToString(suffix)
	dsn, err := database.CreateInstanceDatabase(context.Background(), server, name)
	if err != nil {
		t.Fatalf("%s: create the database: %v", purpose, err)
	}
	t.Cleanup(func() {
		if err := dropDatabase(server, name); err != nil {
			t.Logf("could not drop the test database %s (drop it by hand): %v", name, err)
		}
	})
	return dsn
}

// DSN returns what MEMQL_DATABASE_DSN names: the server before EnsureSchema,
// the process's own database after it, and "" when it is unset.
func DSN() string {
	return strings.TrimSpace(os.Getenv(dsnEnv))
}

// RequireDB reports whether MEMQL_REQUIRE_DB demands a reachable database.
func RequireDB() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(RequireDBEnv))) {
	case "", "0", "false", "no":
		return false
	}
	return true
}

// SafeDSN redacts the password in a DSN so it can appear in test output.
// Returns the input unchanged when it carries no credentials.
func SafeDSN(dsn string) string {
	at := strings.LastIndex(dsn, "@")
	if at < 0 {
		return dsn
	}
	scheme := strings.Index(dsn, "://")
	if scheme < 0 || scheme+3 > at {
		return dsn
	}
	creds := dsn[scheme+3 : at]
	colon := strings.Index(creds, ":")
	if colon < 0 {
		return dsn // user only, no password to hide
	}
	return dsn[:scheme+3] + creds[:colon] + ":***" + dsn[at:]
}

// Unreachable is the single decision point for a database test whose ping
// failed: it FAILS the test when MEMQL_REQUIRE_DB is set, and otherwise skips
// with a message naming the redacted DSN and the underlying error -- so an
// authentication failure reads as one instead of looking like an absent
// database. purpose describes the suite ("gate pool").
func Unreachable(t testing.TB, purpose, dsn string, err error) {
	t.Helper()
	hint := reachabilityHint(err)
	if RequireDB() {
		// Explicit return rather than relying on Fatalf's implicit
		// Goexit: the control flow must be correct for any testing.TB,
		// not just the stdlib one.
		t.Fatalf("%s: %s=1 but Postgres is UNREACHABLE at %s: %v%s", purpose, RequireDBEnv, SafeDSN(dsn), err, hint)
		return
	}
	t.Skipf("%s: no Postgres reachable at %s (%v) -- set %s=1 to make this a failure%s", purpose, SafeDSN(dsn), err, RequireDBEnv, hint)
}

// reachabilityHint names the SHAPE of the failure when the two common ones are
// distinguishable, because they call for opposite next steps and only one of
// them looks like a mistake.
//
// "Nothing is listening" is the honest, obvious case: no database, start one.
//
// "Something is listening and it is not Postgres" is the dangerous one: the TCP
// connect SUCCEEDS and the failure is a bare EOF partway through the startup
// handshake rather than a refusal. That does not read as "no database"; it
// reads as nothing at all. Naming it is the whole point: the port being open is
// not evidence that a database is there.
func reachabilityHint(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused"):
		return " (nothing is listening on that port -- no database is running there)"
	case strings.Contains(msg, "eof"), strings.Contains(msg, "connection reset"), strings.Contains(msg, "broken pipe"):
		return " (the port is OPEN but the peer did not complete the Postgres handshake --" +
			" something else is listening on it. Point " + dsnEnv + " at a PostgreSQL server.)"
	}
	return ""
}
