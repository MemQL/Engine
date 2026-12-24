//go:build !e7

package app

import (
	"os"
	"testing"

	"github.com/MemQL/Engine/component/database/dbtest"
)

// The tests have a database of this process's own, with the engine's tables in it, and it
// goes when they have ended.
//
// A test that runs the node program as a process of its own runs this program
// again, with that program's arguments (runNodeProgram).
func TestMain(m *testing.M) {
	if os.Getenv(nodeProgramEnv) != "" {
		Main()
		return
	}
	os.Exit(dbtest.Main(m))
}
