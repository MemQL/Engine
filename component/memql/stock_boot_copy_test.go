package memql

import (
	"embed"
	"io"
	"log/slog"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// A PRIVATE ENGINE PER TEST.
//
// readMergeTestEngine exists because a test may change its engine: stub a
// builtin, add a probe construct, take the response cache away. Those engines
// have to stay private.
//
// Borrowing sharedReadMergeEngine is not a substitute. The replica tests need
// two engines precisely so that nothing crosses between them except the
// database, and a stubbed handler on a shared engine reaches every later test.
//
// A test ABOUT booting calls Init itself: strict boot, the contract gates, the
// language lines, the catalog and the rest run the real path.

// canCopyStockLoad reports whether a boot right now would read the embedded tree
// and nothing else. memqldsl.Tree answers with the embed.FS itself when no
// overlay is registered, and with a layered view otherwise.
func canCopyStockLoad() bool {
	_, stock := memqldsl.Tree().(embed.FS)
	return stock
}

// bootPrivateEngine boots an engine for a test that is not about booting.
func bootPrivateEngine(e *MemQLEngine, concepts concept.Registry) error {
	return e.Init(concepts)
}

// TestCanCopyStockLoadRefusesAnOverlay: a fixture domain is only visible to an
// engine that boots after it is mounted, so with one mounted the fixture must
// boot for real.
func TestCanCopyStockLoadRefusesAnOverlay(t *testing.T) {
	const domain = "stockbootcopyoverlay"
	require.True(t, canCopyStockLoad())
	memqldsl.RegisterTree(domain, fstest.MapFS{"concepts.memql": {Data: []byte("")}})
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })
	require.False(t, canCopyStockLoad(), "an engine copied from the stock load would not see the mounted domain")
}

// newQuietEngineOn is newQuietEngine over a database.
func newQuietEngineOn(t *testing.T, db *bun.DB) *MemQLEngine {
	t.Helper()
	e, err := New(db)
	require.NoError(t, err)
	t.Cleanup(e.cache.close)
	e.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	return e
}
