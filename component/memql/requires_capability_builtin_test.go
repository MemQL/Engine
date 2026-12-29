package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// @requiresCapability ON A BUILTIN.
//
// An app's parts may live mostly on builtins, and a builtin's execution never
// passes the mutation or logic entry points where the gate also sits: a
// top-level builtin call returns from executeWith's own branch before the
// plan-level refusal runs. These pin the seam that closes that: the builtin
// executor asks the same question, refuses the same way, and passes internal
// origin the same way.

const gatedProbeBuiltin = "gatedRunProbe"

// installBuiltinGateProbe registers one gated builtin on a bare engine with a
// fake executor that records whether it was reached.
func installBuiltinGateProbe(t *testing.T) (*MemQLEngine, *int) {
	t.Helper()
	reached := 0
	e := &MemQLEngine{functions: newFunctionRegistry()}
	_ = e.functions.Upsert(&Function{
		Name:               gatedProbeBuiltin,
		Type:               FunctionTypeBuiltin,
		FunctionKind:       FunctionTypeBuiltin,
		Executor:           "integration.probe.run",
		Enabled:            true,
		RequiresCapability: CapabilityRequirement{Verb: auth.VerbExecute, Resource: "app:probe/run"},
	})
	e.builtinExecutorHandlers = map[string]builtinExecutorHandler{
		"integration.probe.run": func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
			reached++
			return nil, nil
		},
	}
	return e, &reached
}

func installRunPartFake(t *testing.T) {
	t.Helper()
	run := auth.VerbResource{Verb: auth.VerbExecute, Resource: "app:probe/run"}
	auth.SetCapabilityCatalog(&capabilityFake{
		ranks: map[string]int{"owner": 400, "developer": 300, "admin": 200, "user": 100, "writer": 100, "viewer": 50},
		grants: map[string]map[auth.VerbResource]bool{
			"owner":     {run: true},
			"developer": {run: true},
			"admin":     {},
			"user":      {},
			"writer":    {},
			"viewer":    {},
		},
	})
	t.Cleanup(func() { auth.SetCapabilityCatalog(nil) })
}

func TestABuiltinDeclaringAPartRefusesARoleWithoutItAndAdmitsOneWithIt(t *testing.T) {
	authtest.RolesDecide(t)
	installRunPartFake(t)
	e, reached := installBuiltinGateProbe(t)
	call := &BuiltinFunctionExpression{Name: gatedProbeBuiltin, Executor: "integration.probe.run"}

	_, err := e.evaluateBuiltinFunctionExpression(asCaller("writer"), call, 0)
	if err == nil {
		t.Fatal("a writer was admitted to a builtin requiring execute on app:probe/run")
	}
	if !strings.Contains(err.Error(), "app:probe/run") || !strings.Contains(err.Error(), gatedProbeBuiltin) {
		t.Errorf("the refusal must name the builtin and the requirement: %v", err)
	}
	if *reached != 0 {
		t.Fatal("the executor ran for a refused caller; the gate sits after the handler")
	}

	if _, err := e.evaluateBuiltinFunctionExpression(asCaller("developer"), call, 0); err != nil {
		t.Fatalf("a developer holding the part was refused: %v", err)
	}
	if *reached != 1 {
		t.Fatalf("the executor did not run for an admitted caller (reached=%d)", *reached)
	}
}

func TestInternalOriginPassesTheBuiltinGate(t *testing.T) {
	installRunPartFake(t)
	e, reached := installBuiltinGateProbe(t)
	call := &BuiltinFunctionExpression{Name: gatedProbeBuiltin, Executor: "integration.probe.run"}

	// An automation driving the builtin on a person's behalf: trusted Go, not
	// a principal, exactly as the mutation and logic gates treat it.
	ctx := auth.ContextWithInternalOrigin(asCaller("writer"))
	if _, err := e.evaluateBuiltinFunctionExpression(ctx, call, 0); err != nil {
		t.Fatalf("internal origin was refused the gated builtin: %v", err)
	}
	if *reached != 1 {
		t.Fatal("the executor did not run under internal origin")
	}
}

func TestABuiltinWithNoIdentityIsRefusedThePart(t *testing.T) {
	installRunPartFake(t)
	e, reached := installBuiltinGateProbe(t)
	call := &BuiltinFunctionExpression{Name: gatedProbeBuiltin, Executor: "integration.probe.run"}
	if _, err := e.evaluateBuiltinFunctionExpression(context.Background(), call, 0); err == nil {
		t.Fatal("a call with no caller identity was admitted to a gated builtin")
	}
	if *reached != 0 {
		t.Fatal("the executor ran for an anonymous caller")
	}
}

// TestABuiltinWithNoRequirementIsNotGated. `concepts`, `functions` and `help`
// are registered builtins that declare no requirement, and keep answering any
// caller: the gate refuses only what the resolved construct requires.
func TestABuiltinWithNoRequirementIsNotGated(t *testing.T) {
	installRunPartFake(t)
	e, _ := installBuiltinGateProbe(t)
	reached := 0
	_ = e.functions.Upsert(&Function{Name: "introspectProbe", Type: FunctionTypeBuiltin, FunctionKind: FunctionTypeBuiltin, Executor: "meta.probe", Enabled: true})
	e.builtinExecutorHandlers["meta.probe"] = func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
		reached++
		return nil, nil
	}
	call := &BuiltinFunctionExpression{Name: "introspectProbe", Executor: "meta.probe"}
	if _, err := e.evaluateBuiltinFunctionExpression(asCaller("viewer"), call, 0); err != nil {
		t.Fatalf("a builtin declaring no requirement was refused: %v", err)
	}
	if reached != 1 {
		t.Fatal("the executor did not run")
	}
}

// TestABuiltinNameNoConstructHoldsIsRefused. Requirements belong to a
// construct. A name the gate cannot resolve to one has no requirements the
// gate can read, so the call is refused and its executor does not run.
func TestABuiltinNameNoConstructHoldsIsRefused(t *testing.T) {
	installRunPartFake(t)
	e, _ := installBuiltinGateProbe(t)
	reached := 0
	e.builtinExecutorHandlers["meta.probe"] = func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
		reached++
		return nil, nil
	}
	call := &BuiltinFunctionExpression{Name: "notInAnyRegistry", Executor: "meta.probe"}
	if _, err := e.evaluateBuiltinFunctionExpression(asCaller("owner"), call, 0); err == nil {
		t.Fatal("a builtin name no construct holds was admitted")
	}
	if reached != 0 {
		t.Fatal("the executor ran for a name no construct holds")
	}
}
