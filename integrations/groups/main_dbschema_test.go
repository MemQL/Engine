package groups

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
)

// Share the database lane's migration lock before any real-engine test runs.
func TestMain(m *testing.M) {
	if _, err := dbtest.EnsureSchema(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "dbtest.EnsureSchema: %v\n", err)
		os.Exit(1)
	}
	// Most tests here are about groups that give people rights and accounts, which they do where
	// places do not decide. One about places lets them decide itself.
	auth.SetPlacesDecide(false)
	os.Exit(m.Run())
}
