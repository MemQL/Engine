package database

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/MemQL/Engine/component/database/dbtest"
)

// Give the process its test database before any test runs: the database
// tests below open the database it names.
func TestMain(m *testing.M) {
	if _, err := dbtest.EnsureSchema(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "dbtest.EnsureSchema: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
