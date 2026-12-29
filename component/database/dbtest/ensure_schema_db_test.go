package dbtest

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

// unreachableDSN points at port 1, which nothing listens on, so a connection
// is refused at once and these cases need no database.
const unreachableDSN = "postgres://memql:memql_dev@127.0.0.1:1/memql?sslmode=disable"

func open(t *testing.T, dsn string) *bun.DB {
	t.Helper()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func publicTables(t *testing.T, db *bun.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// TestEnsureSchemaGivesTheProcessABrandNewDatabase: the database the tests of a
// process run on is created for that process on the server MEMQL_DATABASE_DSN
// names, holds the engine's tables, and is dropped at the end. The database the
// variable named before is not touched.
func TestEnsureSchemaGivesTheProcessABrandNewDatabase(t *testing.T) {
	server := strings.TrimSpace(os.Getenv(dsnEnv))
	if server == "" {
		Unreachable(t, "EnsureSchema", server, errors.New(dsnEnv+" is unset"))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverDB := open(t, server)
	if err := serverDB.PingContext(ctx); err != nil {
		Unreachable(t, "EnsureSchema", server, err)
		return
	}
	t.Setenv(dsnEnv, server)
	before := publicTables(t, serverDB)

	reachable, drop, err := ensureSchema(context.Background())
	if err != nil || !reachable {
		t.Fatalf("ensureSchema: reachable=%v err=%v", reachable, err)
	}
	dropped := false
	defer func() {
		if !dropped {
			drop()
		}
	}()

	dsn := os.Getenv(dsnEnv)
	if dsn == server {
		t.Fatalf("%s still names the server's database, want the new one", dsnEnv)
	}
	newDB := open(t, dsn)
	var name string
	if err := newDB.QueryRowContext(context.Background(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatalf("the new database does not answer: %v", err)
	}
	if !regexp.MustCompile(`^test_[a-z0-9_]+_[0-9a-f]{8}$`).MatchString(name) {
		t.Errorf("the new database is named %q, want test_<binary>_<8 hex>", name)
	}
	if got, want := publicTables(t, newDB), []string{"MemoryNodes", "SecretMemoryNodes",
		"account_assignment_conflict", "account_assignment_progress", "account_follow_tasks", "account_last_used",
		"account_notice", "account_required_list", "account_required_state", "account_row_moves",
		"automation_execution_claims", "bun_migration_locks", "bun_migrations", "chunk_compaction_progress", "concept_retention_progress", "erasing_waits",
		"identity_bootstrap_enrollment", "identity_email_transfers", "identity_first_owner", "identity_letter", "identity_ownership", "identity_way_back", "identity_webauthn_challenges",
		"instance_hostnames", "memory_node_schemas", "memql_access_request_notices", "session_account"}; !slices.Equal(got, want) {
		t.Errorf("the new database holds %v, want the engine's tables %v", got, want)
	}
	if after := publicTables(t, serverDB); !slices.Equal(after, before) {
		t.Errorf("the server's own database changed: tables %v before, %v after", before, after)
	}

	_ = newDB.Close()
	drop()
	dropped = true
	var left int
	if err := serverDB.QueryRowContext(context.Background(), `SELECT count(*) FROM pg_database WHERE datname = ?`, name).Scan(&left); err != nil || left != 0 {
		t.Errorf("the new database %s is still there after the drop (%d, %v)", name, left, err)
	}
}

// TestEnsureSchemaWithoutADSN: with no server named there is nothing to create
// a database on. Under MEMQL_REQUIRE_DB that is an error naming the variable;
// otherwise the tests skip.
func TestEnsureSchemaWithoutADSN(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(RequireDBEnv, "")
	if reachable, _, err := ensureSchema(context.Background()); err != nil || reachable {
		t.Fatalf("no DSN, no MEMQL_REQUIRE_DB: want (false, nil), got (%v, %v)", reachable, err)
	}
	t.Setenv(RequireDBEnv, "1")
	_, _, err := ensureSchema(context.Background())
	if err == nil || !strings.Contains(err.Error(), dsnEnv) {
		t.Fatalf("no DSN under %s=1: want an error naming %s, got %v", RequireDBEnv, dsnEnv, err)
	}
}

// TestEnsureSchemaWithAnUnreachableServer: a server that does not answer is an
// error under MEMQL_REQUIRE_DB and a skip otherwise; either way the variable is
// left as it was and the password is never shown.
func TestEnsureSchemaWithAnUnreachableServer(t *testing.T) {
	t.Setenv(dsnEnv, unreachableDSN)
	t.Setenv(RequireDBEnv, "1")
	_, _, err := ensureSchema(context.Background())
	if err == nil || !strings.Contains(err.Error(), RequireDBEnv) {
		t.Fatalf("an unreachable server under %s=1: want an error naming %s, got %v", RequireDBEnv, RequireDBEnv, err)
	}
	if strings.Contains(err.Error(), "memql_dev") {
		t.Errorf("the error shows the password: %v", err)
	}
	if got := os.Getenv(dsnEnv); got != unreachableDSN {
		t.Errorf("%s = %q, want it left as %q", dsnEnv, got, unreachableDSN)
	}

	t.Setenv(RequireDBEnv, "")
	if reachable, _, err := ensureSchema(context.Background()); err != nil || reachable {
		t.Fatalf("an unreachable server without %s: want (false, nil), got (%v, %v)", RequireDBEnv, reachable, err)
	}
	if got := os.Getenv(dsnEnv); got != unreachableDSN {
		t.Errorf("%s = %q, want it left as %q", dsnEnv, got, unreachableDSN)
	}
}

// TestTheProcessDatabaseNameIsAlwaysAValidName: whatever the test binary is
// called, the name it gives its database is one PostgreSQL keeps whole and the
// engine accepts.
func TestTheProcessDatabaseNameIsAlwaysAValidName(t *testing.T) {
	valid := regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	for _, binary := range []string{"database.test", "/tmp/go-build1/b001/dbtest.test", "My-Package.test", "x", "", strings.Repeat("long", 40) + ".test"} {
		name, err := processDatabaseName(binary)
		if err != nil {
			t.Fatalf("processDatabaseName(%q): %v", binary, err)
		}
		if !valid.MatchString(name) {
			t.Errorf("processDatabaseName(%q) = %q, not a valid database name", binary, name)
		}
	}
	a, _ := processDatabaseName("database.test")
	b, _ := processDatabaseName("database.test")
	if a == b {
		t.Errorf("two processes of one binary got the same name %q", a)
	}
}

// TestEmptyDatabaseIsATestsOwnAndGoesWithIt: the database is new, holds no
// table, and is dropped when the test that asked for it ends.
func TestEmptyDatabaseIsATestsOwnAndGoesWithIt(t *testing.T) {
	var name string
	t.Run("the test", func(t *testing.T) {
		dsn := EmptyDatabase(t, "an empty database")
		db := open(t, dsn)
		if err := db.QueryRowContext(context.Background(), `SELECT current_database()`).Scan(&name); err != nil {
			t.Fatalf("the new database does not answer: %v", err)
		}
		if !regexp.MustCompile(`^fresh_[0-9a-f]{8}$`).MatchString(name) {
			t.Errorf("the new database is named %q, want fresh_<8 hex>", name)
		}
		if tables := publicTables(t, db); len(tables) != 0 {
			t.Errorf("the new database holds %v, want no table", tables)
		}
		if dsn == DSN() {
			t.Error("EmptyDatabase returned the database every test shares")
		}
	})
	if t.Failed() || name == "" {
		return
	}
	server := open(t, DSN())
	var left int
	if err := server.QueryRowContext(context.Background(), `SELECT count(*) FROM pg_database WHERE datname = ?`, name).Scan(&left); err != nil || left != 0 {
		t.Errorf("the database %s is still there after its test ended (%d, %v)", name, left, err)
	}
}
