package app

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/memql"
)

// A node does not start with something open by place that is no builtin. Under the operator's
// break-glass it starts, and logs the same problem as an error.
func TestANodeDoesNotStartWithSomethingElseOpenByPlace(t *testing.T) {
	const problem = "desk.deskSection is open by place, and is no builtin"
	t.Cleanup(func() { memql.UnregisterOpenByPlace("desk.deskSection") })
	memql.RegisterOpenByPlace("desk.deskSection", "its handler asks for the permission of the section")
	engine, err := memql.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	for allowed, starts := range map[string]bool{"": false, "1": true} {
		t.Setenv(memql.AllowSkipsEnvVar, allowed)
		var fatal string
		var log bytes.Buffer
		a := newApp(slog.New(slog.NewTextHandler(&log, nil)), "test", Overrides{
			FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) { fatal = msg + " " + fmt.Sprint(args...) },
		})
		a.engine = engine
		a.checkOpenByPlace()
		if starts && (fatal != "" || !strings.Contains(log.String(), "level=ERROR") || !strings.Contains(log.String(), problem)) {
			t.Errorf("under the break-glass: fatal %q, log %q", fatal, log.String())
		}
		if !starts && !strings.Contains(fatal, problem) {
			t.Errorf("the node started, fatal: %q", fatal)
		}
	}
}
