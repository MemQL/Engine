package memql

import (
	"testing"

	"github.com/MemQL/Engine/core/id"
)

func TestCacheKey_Deterministic(t *testing.T) {
	engine := id.New()

	// Verify contentid produces deterministic output
	key1 := engine.MustFromMap(map[string]any{"query": "test", "limit": 10})
	key2 := engine.MustFromMap(map[string]any{"query": "test", "limit": 10})

	if key1 != key2 {
		t.Error("id.MustFromMap should be deterministic")
	}
}

func TestCacheKey_DifferentInputs(t *testing.T) {
	engine := id.New()

	key1 := engine.MustFromMap(map[string]any{"query": "test1", "limit": 10})
	key2 := engine.MustFromMap(map[string]any{"query": "test2", "limit": 10})

	if key1 == key2 {
		t.Error("different inputs should produce different keys")
	}
}

func TestShapeTemplateSignature_Deterministic(t *testing.T) {
	// Use a nil template which returns the default "graph-bundle" signature
	sig1 := shapeTemplateSignature(nil)
	sig2 := shapeTemplateSignature(nil)

	if sig1 != sig2 {
		t.Error("shape template signature should be deterministic")
	}

	if sig1 != "graph-bundle" {
		t.Errorf("nil template should return 'graph-bundle', got %q", sig1)
	}
}

func BenchmarkCacheKey(b *testing.B) {
	engine := id.New()
	for i := 0; i < b.N; i++ {
		_ = engine.MustFromMap(map[string]any{
			"query":     "concept==v1:user&&payload.active==true",
			"timestamp": "latest",
			"limit":     100,
			"offset":    0,
			"depth":     3,
			"sort":      "createdAt:desc",
			"select":    "none",
			"shape":     "graph-bundle",
		})
	}
}
