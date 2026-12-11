package memql

import (
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/memql/baseloader"
)

// TestLoadReport_FoldSink proves the baseloader-backed loaders correctly
// merge their skip sink + registered count into the report.
func TestLoadReport_FoldSink(t *testing.T) {
	r := newLoadReport()
	sink := newBaseloaderSink()
	sink.Add(baseloader.Skip{Component: "memql.unifiedShapeLoader", Keyword: "shape", Name: "bad", File: "x/shapes.memql", Phase: "parse", Err: "boom"})
	r.FoldSink("shapes", 7, sink)

	if got := r.Registered["shapes"]; got != 7 {
		t.Fatalf("registered[shapes] = %d, want 7", got)
	}
	if len(r.Skipped) != 1 || r.Skipped[0].Name != "bad" {
		t.Fatalf("expected 1 folded skip named 'bad', got %+v", r.Skipped)
	}
	if !strings.Contains(r.Detail(), "bad") {
		t.Fatalf("Detail() should name the skipped construct, got:\n%s", r.Detail())
	}
}

// TestDSLAllowSkips exercises the break-glass env parse. Truthy variants
// enable boot-despite-problems; unset/malformed keeps strict.
func TestDSLAllowSkips(t *testing.T) {
	cases := map[string]bool{
		"":      false,
		"0":     false,
		"false": false,
		"nope":  false,
		"1":     true,
		"true":  true,
		"TRUE":  true,
		"yes":   true,
		"on":    true,
	}
	for v, want := range cases {
		t.Run("val="+v, func(t *testing.T) {
			t.Setenv(AllowSkipsEnvVar, v)
			if got := DSLAllowSkips(); got != want {
				t.Fatalf("DSLAllowSkips() with %q = %v, want %v", v, got, want)
			}
		})
	}
}
