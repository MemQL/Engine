//go:build !e7

package app

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/MemQL/Engine/component/database/dbtest"
)

// Serialize schema migrations with the other db-tests packages before the
// execution-hop tests open their independent engine instances.
//
// A test that runs the node program as a process of its own runs this program
// again, with that program's arguments (runNodeProgram).
func TestMain(m *testing.M) {
	if os.Getenv(nodeProgramEnv) != "" {
		Main()
		return
	}
	if _, err := dbtest.EnsureSchema(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "dbtest.EnsureSchema: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
