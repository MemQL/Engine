package database_test

import (
	"os"
	"testing"

	"github.com/MemQL/Engine/component/database/dbtest"
)

// TestMain runs this package's tests on a brand-new database of their own,
// dropped when they end (dbtest.Main). It lives in the external test package
// because dbtest imports this package; both test packages compile into one
// binary, so it governs the in-package tests too.
//
// The database cases skip when no Postgres is reachable and fail under
// MEMQL_REQUIRE_DB=1.
func TestMain(m *testing.M) {
	// A helper process playing a migrating replica that the parent test kills
	// (migration_lock_killed_holder_db_test.go) works in a scratch schema of the
	// parent's database, which MEMQL_DATABASE_DSN already names.
	if os.Getenv("MEMQL_TEST_MIGRATION_HOLDER") != "" {
		os.Exit(m.Run())
	}
	os.Exit(dbtest.Main(m))
}
