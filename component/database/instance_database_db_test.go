package database_test

// instance_database_db_test.go -- every instance starts on a brand-new
// database, which the engine creates itself on the PostgreSQL server it is
// given, and builds its tables in on its first start. Nothing comes from
// before: the database is made from template0 and its tables from the engine's
// own migrations.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/core/common"
)

// instanceServer is the server the instance databases are created on: the one
// dbtest.DSN names, which answers, or the test is skipped (failed under
// MEMQL_REQUIRE_DB).
func instanceServer(t *testing.T) string {
	t.Helper()
	server := dbtest.DSN()
	if server == "" {
		dbtest.Unreachable(t, "instance databases", server, errors.New("MEMQL_DATABASE_DSN is unset"))
		return ""
	}
	db := openScratch(t, server)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		dbtest.Unreachable(t, "instance databases", server, err)
		return ""
	}
	return server
}

// newInstance creates an instance database under a fresh name and drops it
// when the test ends.
func newInstance(t *testing.T, server string) (name, dsn string) {
	t.Helper()
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name = "instance_" + hex.EncodeToString(suffix)
	dsn, err := database.CreateInstanceDatabase(context.Background(), server, name)
	if err != nil {
		t.Fatalf("create the instance database %s: %v", name, err)
	}
	t.Cleanup(func() { dropInstance(t, server, name) })
	return name, dsn
}

func dropInstance(t *testing.T, server, name string) {
	admin := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(server))), pgdialect.New())
	defer admin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := admin.ExecContext(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`); err != nil {
		t.Logf("could not drop the instance database %s (drop it by hand): %v", name, err)
	}
}

func queryStrings(t *testing.T, db *bun.DB, q string, args ...any) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), q, args...)
	if err != nil {
		t.Fatalf("%s: %v", strings.Join(strings.Fields(q), " "), err)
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
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestANewInstanceDatabaseIsEmptyAndUTF8(t *testing.T) {
	server := instanceServer(t)
	name, dsn := newInstance(t, server)

	// The new DSN is the server's, with the new database as its path.
	su, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	nu, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("the returned DSN does not parse: %v", err)
	}
	if nu.Path != "/"+name || nu.Host != su.Host || nu.User.String() != su.User.String() || nu.RawQuery != su.RawQuery {
		t.Errorf("the returned DSN is %s, want %s with the path /%s", dbtest.SafeDSN(dsn), dbtest.SafeDSN(server), name)
	}

	db := openScratch(t, dsn)
	var current, encoding string
	if err := db.QueryRowContext(context.Background(), `SELECT current_database(),
		pg_encoding_to_char(encoding) FROM pg_database WHERE datname = current_database()`).Scan(&current, &encoding); err != nil {
		t.Fatalf("connect to the new database: %v", err)
	}
	if current != name {
		t.Errorf("the returned DSN reaches %q, want %q", current, name)
	}
	if encoding != "UTF8" {
		t.Errorf("the new database is encoded %s, want UTF8", encoding)
	}
	if ext := queryStrings(t, db, `SELECT extname FROM pg_extension ORDER BY extname`); !slices.Equal(ext, []string{"plpgsql"}) {
		t.Errorf("the new database has the extensions %v, want only plpgsql (template0)", ext)
	}
	if tables := queryStrings(t, db, `SELECT schemaname || '.' || tablename FROM pg_tables
		WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`); len(tables) != 0 {
		t.Errorf("the new database already holds tables: %v", tables)
	}
}

func TestATakenNameIsRefusedAndTheDatabaseIsLeftAlone(t *testing.T) {
	server := instanceServer(t)
	name, dsn := newInstance(t, server)
	db := openScratch(t, dsn)
	execScratch(t, db, `CREATE TABLE kept (note text)`)
	execScratch(t, db, `INSERT INTO kept VALUES ('written before the second create')`)

	_, err := database.CreateInstanceDatabase(context.Background(), server, name)
	if !errors.Is(err, database.ErrDatabaseExists) {
		t.Fatalf("creating %s a second time: want ErrDatabaseExists, got %v", name, err)
	}
	if strings.Contains(err.Error(), "memql_dev") {
		t.Errorf("the error shows the password: %v", err)
	}
	var note string
	if err := db.QueryRowContext(context.Background(), `SELECT note FROM kept`).Scan(&note); err != nil || note != "written before the second create" {
		t.Fatalf("the existing database was changed: note=%q err=%v", note, err)
	}
}

// bootInstance takes a database through one engine start: the extension, the
// migrations, the hooks.
func bootInstance(t *testing.T, dsn string) {
	t.Helper()
	var base database.Database
	db, err := database.NewTimescaleDBDatabase(common.ComponentName("instance-test"),
		database.WithDSN(dsn), base.WithLoggerWriter(io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	db.Start(context.Background())
	defer db.Stop(context.Background())
	select {
	case <-db.Ready():
	case <-time.After(3 * time.Minute):
		t.Fatal("the database did not become ready within three minutes")
	}
	if err := db.MigrationError(); err != nil {
		t.Fatalf("the first start: %v", err)
	}
}

func TestANewInstanceDatabaseGetsTheEngineTablesOnItsFirstStart(t *testing.T) {
	server := instanceServer(t)
	_, dsn := newInstance(t, server)
	bootInstance(t, dsn)
	db := openScratch(t, dsn)
	ctx := context.Background()

	tables := queryStrings(t, db, `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`)
	slices.Sort(tables)
	if want := []string{"MemoryNodes", "SecretMemoryNodes",
		"account_assignment_conflict", "account_assignment_progress", "account_follow_tasks", "account_last_used",
		"account_notice", "account_required_list", "account_required_state", "account_row_moves",
		"automation_execution_claims", "bun_migration_locks", "bun_migrations", "chunk_compaction_progress", "concept_retention_progress", "erasing_waits",
		"identity_bootstrap_enrollment", "identity_email_transfers", "identity_first_owner", "identity_letter", "identity_ownership", "identity_way_back", "identity_webauthn_challenges",
		"instance_hostnames", "memory_node_schemas", "memql_access_request_notices", "session_account"}; !slices.Equal(tables, want) {
		t.Errorf("the first start made the tables %v, want %v", tables, want)
	}
	if applied := queryStrings(t, db, `SELECT name FROM bun_migrations ORDER BY name`); !slices.Equal(applied, []string{"20261210000000", "20261210100000", "20261211000000", "20261211100000", "20261211200000", "20261211210000", "20261219000000", "20261219120000", "20261219140000", "20261229100000", "20261229110000", "20261229120000"}) {
		t.Errorf("the first start applied the migrations %v, want the engine's own", applied)
	}

	for table, want := range map[string]bool{"MemoryNodes": true, "SecretMemoryNodes": false} {
		c := readCompression(t, db, table)
		if !c.hypertable {
			t.Errorf("%s is not a hypertable", table)
		}
		if c.enabled != want {
			t.Errorf("%s compression_enabled = %v, want %v", table, c.enabled, want)
		}
	}
	if c := readCompression(t, db, "MemoryNodes"); c.settings != intendedSettings ||
		len(c.policies) != 1 || c.policies[0].compressAfter != "90 days" {
		t.Errorf("MemoryNodes compression = %+v, want %q and one policy compressing after 90 days", c, intendedSettings)
	}
	var interval string
	if err := db.QueryRowContext(ctx, `SELECT time_interval::text FROM timescaledb_information.dimensions
		WHERE hypertable_schema = 'public' AND hypertable_name = 'MemoryNodes'`).Scan(&interval); err != nil || interval != "28 days" {
		t.Errorf("MemoryNodes chunks are %q wide (%v), want 28 days", interval, err)
	}
	var installed string
	if err := db.QueryRowContext(ctx, `SELECT payload->>'installed' FROM "MemoryNodes"
		WHERE id = 'system.timescaledb.status'`).Scan(&installed); err != nil || installed != "true" {
		t.Errorf("the TimescaleDB status node says installed=%q (%v), want true", installed, err)
	}
}

// TestTheEngineTablesHaveTheirReviewedShape pins the columns and the indexes of
// the two node tables a new instance starts with, the table their schemas are
// stored in, and the triggers that store them. An index is copied to every chunk
// and planned by every read, so a new one is added here on purpose or not at all.
func TestTheEngineTablesHaveTheirReviewedShape(t *testing.T) {
	server := instanceServer(t)
	_, dsn := newInstance(t, server)
	bootInstance(t, dsn)
	db := openScratch(t, dsn)

	wantColumns := []string{
		"id text NOT NULL",
		"createdAt timestamp with time zone NOT NULL",
		"createdBy text NOT NULL",
		"schema jsonb NOT NULL",
		"payload jsonb NOT NULL",
		"metadata jsonb NOT NULL DEFAULT '{}'::jsonb",
		"type text NOT NULL DEFAULT 'object'::text",
		"concept text NOT NULL",
		`provenance jsonb NOT NULL DEFAULT '{"kind": "system", "name": "migration-bootstrap"}'::jsonb`,
	}
	wantIndexes := map[string][]string{
		"MemoryNodes": {
			`MemoryNodes_pkey btree (id, "createdAt")`,
			`idx_memorynodes_account btree (((payload ->> 'accountId'::text)), concept) WHERE (((payload ->> 'accountId'::text) IS NOT NULL) AND ((payload ->> 'accountId'::text) <> ''::text))`,
			`memory_nodes_concept_id_created_at_desc_idx btree (concept, id, "createdAt" DESC)`,
			`memory_nodes_concept_idx btree (concept)`,
			`memory_nodes_id_created_at_desc_idx btree (id, "createdAt" DESC)`,
		},
		"SecretMemoryNodes": {
			`SecretMemoryNodes_createdAt_idx btree ("createdAt" DESC)`,
			`SecretMemoryNodes_pkey btree (id, "createdAt")`,
			`secret_memory_nodes_concept_idx btree (concept)`,
			`secret_memory_nodes_id_created_at_desc_idx btree (id, "createdAt" DESC)`,
		},
	}
	for table, indexes := range wantIndexes {
		columns := queryStrings(t, db, `SELECT column_name || ' ' || data_type
			|| CASE WHEN is_nullable = 'NO' THEN ' NOT NULL' ELSE '' END
			|| COALESCE(' DEFAULT ' || column_default, '')
			FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = ? ORDER BY ordinal_position`, table)
		if !slices.Equal(columns, wantColumns) {
			t.Errorf("%s columns:\n got  %q\n want %q", table, columns, wantColumns)
		}
		got := queryStrings(t, db, `SELECT indexname || ' ' || substring(indexdef FROM 'USING (.*)$')
			FROM pg_indexes WHERE schemaname = 'public' AND tablename = ?`, table)
		slices.Sort(got)
		if !slices.Equal(got, indexes) {
			t.Errorf("%s indexes:\n got  %q\n want %q", table, got, indexes)
		}
	}

	schemaColumns := queryStrings(t, db, `SELECT column_name || ' ' || data_type
		|| CASE WHEN is_nullable = 'NO' THEN ' NOT NULL' ELSE '' END
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'memory_node_schemas' ORDER BY ordinal_position`)
	if want := []string{"fingerprint text NOT NULL", "document jsonb NOT NULL"}; !slices.Equal(schemaColumns, want) {
		t.Errorf("memory_node_schemas columns:\n got  %q\n want %q", schemaColumns, want)
	}
	schemaIndexes := queryStrings(t, db, `SELECT indexname || ' ' || substring(indexdef FROM 'USING (.*)$')
		FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'memory_node_schemas'`)
	if want := []string{"memory_node_schemas_pkey btree (fingerprint)"}; !slices.Equal(schemaIndexes, want) {
		t.Errorf("memory_node_schemas indexes:\n got  %q\n want %q", schemaIndexes, want)
	}

	triggers := queryStrings(t, db, `SELECT c.relname || ' ' || t.tgname || ' ' || p.proname
		FROM pg_trigger t
		JOIN pg_class c ON c.oid = t.tgrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_proc p ON p.oid = t.tgfoid
		WHERE n.nspname = 'public' AND NOT t.tgisinternal`)
	slices.Sort(triggers)
	if want := []string{
		"MemoryNodes memory_node_shared_schema memory_node_compact_schema",
		"SecretMemoryNodes secret_memory_node_shared_schema memory_node_compact_schema",
	}; !slices.Equal(triggers, want) {
		t.Errorf("triggers:\n got  %q\n want %q", triggers, want)
	}
}
