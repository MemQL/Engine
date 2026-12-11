package memql

import (
	"io"
	"log/slog"
	"testing"
	"testing/fstest"

	memqldsl "github.com/MemQL/Engine/dsl"
)

// @disabled must actually disable a seed. Tolerating the annotation as a
// documented no-op would be the worst state: authors write it and get
// nothing. A @disabled decl is skipped at load, an enabled peer registers,
// and the skipped decl does not count toward the registered total.

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func TestLoadUnifiedSeeds_DisabledSkipped(t *testing.T) {
	overlay := fstest.MapFS{"seeds.memql": {Data: []byte(`@disabled
seed role retiredProbeRole {
  slug: "retired-probe-role"
  name: "Retired Probe Role"
}

seed role liveProbeRole {
  slug: "live-probe-role"
  name: "Live Probe Role"
}
`)}}
	const domain = "lifecycledisabledseeds"
	memqldsl.RegisterTree(domain, withLanguageLine(overlay))
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })

	registry := NewSeedRegistry()
	rep := newLoadReport()
	if _, err := LoadUnifiedSeeds(discardLogger(), registry, rep); err != nil {
		t.Fatalf("LoadUnifiedSeeds: %v", err)
	}
	if rep.HasProblems() {
		t.Errorf("@disabled seed must not produce a LoadReport skip (strict boot); skips=%+v", rep.Skipped)
	}
	if _, ok := registry.Get("retiredProbeRole"); ok {
		t.Error("@disabled seed registered; @disabled must skip seed registration")
	}
	if _, ok := registry.Get("liveProbeRole"); !ok {
		t.Error("enabled peer seed did not register")
	}
}
