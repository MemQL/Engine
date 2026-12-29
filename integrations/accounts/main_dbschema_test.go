package accounts

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
)

// Share the database lane's migration lock before any test runs, so the
// account tables of 20261210100000_accounts exist to copy.
func TestMain(m *testing.M) {
	if _, err := dbtest.EnsureSchema(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "dbtest.EnsureSchema: %v\n", err)
		os.Exit(1)
	}
	// These tests are about people in several accounts by their roles there, which decide where
	// places do not.
	auth.SetPlacesDecide(false)
	os.Exit(m.Run())
}
