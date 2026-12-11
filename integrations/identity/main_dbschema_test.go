package identity

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/MemQL/Engine/component/database/dbtest"
)

// Give the process its database before any test runs. Each package's test
// binary is a process of its own, and the transfer's database tests read and
// write the database EnsureSchema creates and migrates for it (memql#2551).
func TestMain(m *testing.M) {
	if _, err := dbtest.EnsureSchema(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "dbtest.EnsureSchema: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
