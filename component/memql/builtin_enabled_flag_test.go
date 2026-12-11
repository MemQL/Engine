package memql

import (
	"io"
	"log/slog"
	"testing"
	"testing/fstest"

	memqldsl "github.com/MemQL/Engine/dsl"
)

// builtinDeclToFunction sets the builtin Enabled flag by the lifecycle rule:
// absent = enabled, @disabled = disabled for real. A flag left false hides a
// builtin from functions() discovery and makes help() report disabled for a
// function that runs fine.
func builtinFlagDiscardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func TestLoadUnifiedBuiltins_LifecycleHonest(t *testing.T) {
	overlay := fstest.MapFS{"builtins.memql": {Data: []byte(`@executor("integration.probe.absent")
@args(profile="object")
@description("lifecycle probe, no annotation")
builtin probeAbsentLifecycle {
  name string @required
}

@executor("integration.probe.enabled")
@args(profile="object")
@description("lifecycle probe, explicit enabled")
builtin probeExplicitEnabled {
  name string @required
}

@disabled
@executor("integration.probe.disabled")
@args(profile="object")
@description("lifecycle probe, explicit disabled")
builtin probeExplicitDisabled {
  name string @required
}
`)}}
	const domain = "builtinlifecyclehonest"
	memqldsl.RegisterTree(domain, withLanguageLine(overlay))
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })

	registry := newFunctionRegistry()
	if _, err := LoadUnifiedBuiltins(builtinFlagDiscardLogger(), registry); err != nil {
		t.Fatalf("LoadUnifiedBuiltins: %v", err)
	}

	for name, want := range map[string]bool{
		"probeAbsentLifecycle":  true,
		"probeExplicitEnabled":  true,
		"probeExplicitDisabled": false,
	} {
		fn, err := registry.Get(name)
		if err != nil {
			t.Fatalf("builtin %q did not register: %v", name, err)
		}
		if fn.Enabled != want {
			t.Errorf("builtin %q: Enabled = %v, want %v", name, fn.Enabled, want)
		}
	}
}

// The embedded tree's builtins carry no @disabled, so every one must register
// enabled.
func TestLoadUnifiedBuiltins_EmbeddedTreeAllEnabled(t *testing.T) {
	registry := newFunctionRegistry()
	if _, err := LoadUnifiedBuiltins(builtinFlagDiscardLogger(), registry); err != nil {
		t.Fatalf("LoadUnifiedBuiltins: %v", err)
	}
	total := 0
	for name, fn := range registry.Snapshot() {
		if fn == nil || fn.Type != FunctionTypeBuiltin {
			continue
		}
		total++
		if !fn.Enabled {
			t.Errorf("embedded builtin %q registered disabled; the tree carries no functional @disabled", name)
		}
		if fn.FunctionKind != FunctionTypeBuiltin {
			t.Errorf("embedded builtin %q: FunctionKind = %q, want %q (functions() rows must carry a truthful kind)", name, fn.FunctionKind, FunctionTypeBuiltin)
		}
	}
	if total < 55 {
		t.Fatalf("expected the embedded tree to register its builtins, got %d -- the loader is not reading the tree", total)
	}
}

// A bare top-level call is the primary way to invoke a builtin, so the
// meta-command short-circuit must not skip the Enabled gate: a @disabled
// builtin would execute as `help()` while rejecting when nested. A disabled
// builtin must not match as a meta-command; the bare call then flows through
// normal parsing into the same expansion gate.
func TestLookupBuiltinFunction_DisabledDoesNotMatch(t *testing.T) {
	e := &MemQLEngine{functions: newFunctionRegistry()}
	if err := e.functions.add(&Function{
		Name:        "retiredHelper",
		Type:        FunctionTypeBuiltin,
		Description: "retired probe",
		Executor:    "integration.probe.retired",
		Enabled:     false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.functions.add(&Function{
		Name:        "liveHelper",
		Type:        FunctionTypeBuiltin,
		Description: "live probe",
		Executor:    "integration.probe.live",
		Enabled:     true,
	}); err != nil {
		t.Fatal(err)
	}

	if _, ok := e.lookupBuiltinFunction("retiredHelper"); ok {
		t.Error("a @disabled builtin matched as a meta-command; the bare-call form bypasses the Enabled gate")
	}
	if _, ok := e.lookupBuiltinFunction("liveHelper"); !ok {
		t.Error("an enabled builtin failed to match as a meta-command")
	}
}

// The most likely reason to @disabled a builtin is that its Go executor is
// gone, so executor validation that ignored Enabled would make the
// retirement path brick boot. A disabled builtin skips executor validation;
// an enabled one with an unknown executor still fails.
func TestInitBuiltinExecutorHandlers_DisabledSkipsValidation(t *testing.T) {
	e := &MemQLEngine{functions: newFunctionRegistry()}
	if err := e.functions.add(&Function{
		Name:        "retiredLegacyBuiltin",
		Type:        FunctionTypeBuiltin,
		Description: "legacy probe",
		Executor:    "removedLegacyExecutor",
		Enabled:     false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.initBuiltinExecutorHandlers(); err != nil {
		t.Errorf("a @disabled builtin with a retired executor must not fail boot validation: %v", err)
	}

	if err := e.functions.add(&Function{
		Name:        "liveLegacyBuiltin",
		Type:        FunctionTypeBuiltin,
		Description: "live probe",
		Executor:    "removedLegacyExecutor",
		Enabled:     true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.initBuiltinExecutorHandlers(); err == nil {
		t.Error("an ENABLED builtin with an unknown executor must still fail boot validation")
	}
}
