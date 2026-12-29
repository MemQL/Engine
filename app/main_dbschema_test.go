//go:build !e7

package app

import (
	"os"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database/dbtest"
)

// rolesDecide runs a test the way of an instance where MEMQL_PLACES is "off", and so does
// every node program and test program that it starts. The tests here run where places decide.
// One that is about a role, a grant, an account beside the organization's own or a second
// owner says so with this.
func rolesDecide(t *testing.T) {
	t.Helper()
	t.Setenv(auth.PlacesEnv, "off")
	authtest.RolesDecide(t)
}

// bothWays runs a test where places decide and where roles do. It is for one that says the same
// of both.
func bothWays(t *testing.T, test func(*testing.T)) {
	t.Helper()
	t.Run("where places decide", test)
	t.Run("where roles decide", func(t *testing.T) {
		rolesDecide(t)
		test(t)
	})
}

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
