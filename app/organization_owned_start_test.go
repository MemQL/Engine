package app

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/memql"
)

func TestNodeRefusesAnUnloadedOrganizationOwnedConcept(t *testing.T) {
	const missing = "v1:board:missing"
	memql.RegisterOrganizationOwned(missing, "app:board")
	t.Cleanup(func() { memql.UnregisterOrganizationOwned(missing) })
	var fatal string
	a := newApp(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", Overrides{
		FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) { fatal = msg + " " + fmt.Sprint(args...) },
	})
	a.registry = guardStartRegistry{}
	a.checkOrganizationOwned()
	if !strings.Contains(fatal, missing) {
		t.Fatalf("missing failed registration in startup diagnosis: %s", fatal)
	}
}
