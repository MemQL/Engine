package app

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/memql"
)

func TestNodeRefusesAKindThatSaysWhoReadsItAndIsNotLoaded(t *testing.T) {
	const missing = "v1:board:missing"
	memql.RegisterShownBy(missing, "board/see")
	t.Cleanup(func() { memql.UnregisterShown(missing) })
	var fatal string
	a := newApp(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", Overrides{
		FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) { fatal = msg + " " + fmt.Sprint(args...) },
	})
	a.registry = guardStartRegistry{}
	a.checkShownBy()
	for _, says := range []string{missing + " is not loaded", "board/see"} {
		if !strings.Contains(fatal, says) {
			t.Fatalf("the start does not say %q: %s", says, fatal)
		}
	}
}
