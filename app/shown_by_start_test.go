package app

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/memql"
)

// The start itself stops at a kind that says who reads it and is not loaded.
func TestNodeRefusesAKindThatSaysWhoReadsItAndIsNotLoaded(t *testing.T) {
	keepProcessState(t)
	const missing = "v1:board:missing"
	memql.RegisterShownBy(missing, "board/see")
	t.Cleanup(func() { memql.UnregisterShown(missing) })
	var fatal strings.Builder
	a := newApp(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", Overrides{
		FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) { fatal.WriteString(msg + " " + fmt.Sprintln(args...)) },
	})
	a.mux = http.NewServeMux()
	a.databaseAndConcepts()
	for _, says := range []string{missing + " is not loaded", "board/see"} {
		if !strings.Contains(fatal.String(), says) {
			t.Fatalf("the start does not say %q: %s", says, fatal.String())
		}
	}
}
