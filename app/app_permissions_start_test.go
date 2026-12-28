package app

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/memql"
)

// A node does not start with an app's permission that opens a right nothing asks
// for. Under the operator's break-glass it starts, and logs the same problem as an
// error.
func TestANodeDoesNotStartWithAPermissionThatDoesNotMatch(t *testing.T) {
	const problem = "permission send opens execute app:desk/send, which nothing asks for"
	t.Cleanup(func() { auth.UnregisterPermissions("desk") })
	auth.RegisterPermissions("desk", auth.Core, auth.Permission{
		ID: "send", Says: "Send from the desk", For: auth.ForTeam, Money: auth.NotMoney,
		Opens: []auth.VerbResource{{Verb: auth.VerbExecute, Resource: "app:desk/send"}},
	})
	engine, err := memql.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	for allowed, starts := range map[string]bool{"": false, "0": false, "1": true} {
		t.Setenv(memql.AllowSkipsEnvVar, allowed)
		var fatal string
		var log bytes.Buffer
		a := newApp(slog.New(slog.NewTextHandler(&log, nil)), "test", Overrides{
			FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
				fatal = msg + " " + fmt.Sprint(args...)
			},
		})
		a.engine = engine
		a.checkAppPermissions()
		if starts {
			if fatal != "" {
				t.Errorf("under %s=%s the node refused to start: %s", memql.AllowSkipsEnvVar, allowed, fatal)
			}
			if got := log.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, problem) {
				t.Errorf("under %s=%s the problem is not logged as an error: %q", memql.AllowSkipsEnvVar, allowed, got)
			}
		} else if !strings.Contains(fatal, problem) {
			t.Errorf("under %s=%q the node started, fatal: %q", memql.AllowSkipsEnvVar, allowed, fatal)
		}
	}
}
