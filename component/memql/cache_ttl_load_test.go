package memql

import (
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

// cache_ttl_load_test.go proves the struct-form `@cache(N)` annotation
// survives the full per-construct load path (struct rewriter -> langparser
// -> AST converter -> applyQueryCacheTTL) and ends up as a cache hint the
// engine consumes: a TTL parsed onto fn.CacheTTL but never stamped onto the
// executable expression would leave caching off for every struct query.

func cacheLoadRegistry(t *testing.T) memoryNodes.Registry {
	return newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:catalog:item": fixtureConcept(t, "v1:catalog:item", "concept item {\n  active  bool\n}\n"),
	})
}

// loadCachedQueryHints loads a struct query carrying the given cache
// annotation and returns the per-concept cache hints the engine would see.
func loadCachedQueryHints(t *testing.T, cacheAnnotation string) map[string]int64 {
	t.Helper()
	src := "use catalog.concepts.{ item }\n\n" +
		"" +
		cacheAnnotation + "\n" +
		"query item queryItemsCached {\n" +
		"  filter  row => row.active == true\n" +
		"  shape   item\n" +
		"}"
	fn, err := tryParseNewFunctionSyntax("queryItemsCached", "query", src, "catalog.queries.memql", cacheLoadRegistry(t))
	require.NoError(t, err)
	require.NotNil(t, fn)
	require.Equal(t, cacheAnnotationTTL(cacheAnnotation), fn.CacheTTL)

	hints := map[string]int64{}
	collectCacheHints(fn.Expr, hints)
	return hints
}

// cacheAnnotationTTL maps the annotation a fixture writes to the TTL it should
// stamp. The keyword form `@cache(ttl="300")` is refused, so it stamps none.
func cacheAnnotationTTL(annotation string) string {
	switch annotation {
	case `@cache(300)`:
		return "300"
	case `@cache(0)`:
		return "0"
	default:
		return ""
	}
}

func TestLoad_CacheTTLStampsHint(t *testing.T) {
	hints := loadCachedQueryHints(t, `@cache(300)`)
	got, ok := hints["v1:catalog:item"]
	require.Truef(t, ok, "expected a cache hint keyed by the bound concept, got %v", hints)
	require.Equal(t, int64(300), got)
}

func TestLoad_CacheTTLZeroIsNeverCache(t *testing.T) {
	hints := loadCachedQueryHints(t, `@cache(0)`)
	// A 0 hint must be present (explicit never-cache), not absent.
	var found bool
	for _, v := range hints {
		found = true
		require.Equal(t, int64(0), v)
	}
	require.Truef(t, found, "@cache(0) must record an explicit 0 hint, got %v", hints)
}

func TestLoad_NoCacheAnnotationNoHint(t *testing.T) {
	hints := loadCachedQueryHints(t, `@description("no cache")`)
	require.Empty(t, hints, "a query without @cache must produce no cache hint (cache stays off)")
}
