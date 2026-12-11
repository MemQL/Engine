package memql

import (
	"io"
	"log/slog"
	"testing"
	"testing/fstest"

	memqldsl "github.com/MemQL/Engine/dsl"
)

// @disabled must actually disable specs, traits, and capabilities, never be
// silently swallowed: a disabled declaration is skipped at load, and
// deliberately NOT a LoadReport skip (strict boot must not trip on an
// intentional disable).

func lifecycleDiscardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func TestLoadUnifiedSpecs_DisabledSpecSkipped(t *testing.T) {
	overlay := fstest.MapFS{"specs.memql": {Data: []byte(`@disabled
spec actorEnvelope retiredProbeSpec = actor => actor.role == "admin"

spec actorEnvelope liveProbeSpec = actor => actor.role == "admin"
`)}}
	const domain = "lifecycledisabledspecs"
	memqldsl.RegisterTree(domain, withLanguageLine(overlay))
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })

	registry := newSpecRegistry()
	rep := newLoadReport()
	if _, err := LoadUnifiedSpecs(lifecycleDiscardLogger(), registry, rep); err != nil {
		t.Fatalf("LoadUnifiedSpecs: %v", err)
	}
	if rep.HasProblems() {
		t.Errorf("@disabled spec must not produce a LoadReport skip (strict boot); skips=%+v", rep.Skipped)
	}
	if registry.Has("retiredProbeSpec") {
		t.Error("@disabled spec registered; @disabled must skip spec registration")
	}
	if !registry.Has("liveProbeSpec") {
		t.Error("enabled peer spec did not register")
	}
	// The disabled name stays reserved: promotion guards refuse it and
	// diagnostics can distinguish disabled from never-declared.
	if !registry.IsDisabled("retiredProbeSpec") {
		t.Error("@disabled spec name not reserved; an authored spec could be promoted over the retired core name")
	}
	if registry.IsDisabled("liveProbeSpec") {
		t.Error("enabled spec wrongly marked disabled")
	}
}

func TestLoadUnifiedSpecs_DisabledTraitSkipped(t *testing.T) {
	overlay := fstest.MapFS{"traits.memql": {Data: []byte(`@disabled
trait retiredProbeTrait = row => row.effect == "allow"

trait liveProbeTrait = row => row.effect == "allow"
`)}}
	const domain = "lifecycledisabledtraits"
	memqldsl.RegisterTree(domain, withLanguageLine(overlay))
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })

	registry := newSpecRegistry()
	rep := newLoadReport()
	if _, err := LoadUnifiedSpecs(lifecycleDiscardLogger(), registry, rep); err != nil {
		t.Fatalf("LoadUnifiedSpecs: %v", err)
	}
	if rep.HasProblems() {
		t.Errorf("@disabled trait must not produce a LoadReport skip (strict boot); skips=%+v", rep.Skipped)
	}
	if registry.Has("retiredProbeTrait") {
		t.Error("@disabled trait registered; @disabled must skip trait registration (the _reference sheets promise exactly this)")
	}
	if !registry.Has("liveProbeTrait") {
		t.Error("enabled peer trait did not register")
	}
}

// A query referencing a @disabled spec must say so, not report "function
// not found" -- the reservation makes the distinction possible; this pins
// that the validator consumes it.
func TestExpandFunctionCall_DisabledSpecSaysDisabled(t *testing.T) {
	specs := newSpecRegistry()
	specs.MarkDisabled("retiredGate")

	plan := &QueryPlan{
		Root: &FunctionCallExpression{Name: "retiredGate", Args: map[string]any{}},
	}
	err := resolvePlanFunctions(plan, newFunctionRegistry(), specs)
	if err == nil {
		t.Fatal("referencing a disabled spec must error")
	}
	if got := err.Error(); got != `spec "retiredGate" is disabled` {
		t.Errorf("want the disabled-spec diagnostic, got %q", got)
	}
}
