package automations

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/MemQL/Engine/component/database/dbtest"
)

// TestMain guarantees the shared test schema is fully migrated before any
// Postgres-gated test in this package runs: make test runs the packages' test
// binaries as parallel processes against one shared database, so without this
// the suites race each other's migration and fail intermittently with
// `relation "MemoryNodes" does not exist` (memql#2551). When no database is
// reachable EnsureSchema is a no-op and the individual tests self-skip.
func TestMain(m *testing.M) {
	if _, err := dbtest.EnsureSchema(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "dbtest.EnsureSchema: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
