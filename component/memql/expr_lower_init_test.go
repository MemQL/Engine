package memql

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/component"
)

// expr_lower_init_test.go -- the one lowering at boot: Lower runs in
// MemQLEngine.Init for every P-position expression, and a node that does not
// lower is a load refusal. Each test mounts a small edition-2026 domain
// over the embedded tree and runs the engine's real Init, so what is asserted
// is what a product bundle mounted at MEMQL_DSL_PATH would get at boot.

const lowerInitConcepts = `@version("1.0.0")
@description("A ticket the lowering boot tests read.")
concept ticket {
  status    string!   @description("Workflow state.")
  title     string    @description("Title.")
  priority  int       @description("Priority.")
  tags      []string  @description("Tags.")
  overage   float     @description("Accrued overage.")
  reported  float     @description("Overage already reported.")
}
`

// bootLowerTree mounts files as the `lowerinit` domain over the embedded tree
// and runs Init. Cleanup restores the embedded-only tree and registry.
func bootLowerTree(t *testing.T, files map[string]string) (*MemQLEngine, error) {
	t.Helper()
	return bootLowerDomains(t, map[string]map[string]string{"lowerinit": files})
}

// bootLowerDomains is bootLowerTree over several mounted domains, each named
// by its directory.
func bootLowerDomains(t *testing.T, domains map[string]map[string]string) (*MemQLEngine, error) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	// Each domain declares its language line, as every mounted domain must:
	// without one its concepts are never built and Init
	// refuses the tree before any construct reaches Lower.
	root := fstest.MapFS{}
	for domain, files := range domains {
		root[domain+"/memql.toml"] = languageLineFile()
		for name, body := range files {
			root[domain+"/"+name] = &fstest.MapFile{Data: []byte(body)}
		}
	}
	unmount := mountOverlayDomains(root)
	t.Cleanup(func() {
		unmount()
		concept.ReplaceAll(nil)
		_, _ = LoadUnifiedConcepts(logger)
	})
	_, err := LoadUnifiedConcepts(logger)
	require.NoError(t, err)
	eng, err := New(nil, (&component.Component{}).WithLoggerWriter(io.Discard))
	require.NoError(t, err)
	eng.Logger = logger
	return eng, eng.Init(concept.DefaultRegistry())
}

// lowerInitSkips is the load report's entries for the fixture domain.
func lowerInitSkips(eng *MemQLEngine) []string {
	var out []string
	if eng.loadReport == nil {
		return nil
	}
	for _, s := range eng.loadReport.Skipped {
		if strings.Contains(s.File, "lowerinit") {
			out = append(out, s.Keyword+" "+s.Name+" ("+s.Phase+"): "+s.Err)
		}
	}
	return out
}

func TestInit_RefusesAnInProcessFunctionOverTheRowNamingTheFix(t *testing.T) {
	eng, err := bootLowerTree(t, map[string]string{
		"concepts.memql": lowerInitConcepts,
		"queries.memql": `use lowerinit.concepts.{ ticket }

/// Refused at boot: lower() runs in process and reads the row.
query ticket byLoweredTitle {
  args {
    q  string!
  }
  filter   row => lower(row.title) == args.q
  paginate 20
}
`,
	})
	require.Error(t, err, "strict boot refuses a filter that does not lower")
	require.Contains(t, err.Error(), "strict DSL boot refused")
	skips := strings.Join(lowerInitSkips(eng), "\n")
	require.Contains(t, skips, "byLoweredTitle")
	require.Contains(t, skips, "`lower(row.title)` does not lower in a query filter: `lower` runs in process and reads the row")
	require.Contains(t, skips, "Compare against a computed value instead: `row.title == lower(args.q)`")
}

func TestInit_RefusesASpecBodyThatDoesNotLower(t *testing.T) {
	eng, err := bootLowerTree(t, map[string]string{
		"concepts.memql": lowerInitConcepts,
		"specs.memql": `use lowerinit.concepts.{ ticket }

/// Refused at Init: title is a string, and a spec body is a condition.
spec ticket titleAsCondition = row => row.title

/// Refused at Init: a field the concept does not declare.
spec ticket readsAStranger = row => row.statuss == "open"
`,
	})
	require.Error(t, err)
	skips := strings.Join(lowerInitSkips(eng), "\n")
	require.Contains(t, skips, "titleAsCondition")
	require.Contains(t, skips, "`row.title` does not lower in a spec or trait body: `row.title` is a string, and a condition must be boolean")
	require.Contains(t, skips, "readsAStranger")
	require.Contains(t, skips, "Did you mean `row.status`?")
}
