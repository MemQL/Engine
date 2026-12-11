package automations

// logic_statements.go -- a logic with a statement body runs on the sequence
// runner an automation's statements run on (epic memql#5370, task
// memql#5372).
//
// ONE EXECUTION MODEL. The body was compiled at load (the function loader
// keeps it on Function.LogicBody); a call parses the step list once per
// loaded function, binds the caller's args, and runs it through runSequence,
// one statement or many. There is no local short-circuit: an expression
// statement is EvalV1, a construct call is a step, a return is a return.

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sync"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
)

// statementLogicCache holds each logic's parsed step list, keyed by name and
// checked against the body it was parsed from (a reload replaces the body).
type statementLogicCache struct {
	mu      sync.Mutex
	entries map[string]statementLogicEntry
}

type statementLogicEntry struct {
	body       uintptr
	automation *Automation
}

var statementLogics = &statementLogicCache{entries: map[string]statementLogicEntry{}}

// statementLogic returns the executable form of a logic's compiled body.
func (r *LogicRunner) statementLogic(fnName string, body []map[string]any) (*Automation, error) {
	key := reflect.ValueOf(body).Pointer()
	statementLogics.mu.Lock()
	if e, ok := statementLogics.entries[fnName]; ok && e.body == key {
		statementLogics.mu.Unlock()
		return e.automation, nil
	}
	statementLogics.mu.Unlock()
	a, err := r.parseLogicBody(fnName, body)
	if err != nil {
		return nil, err
	}
	statementLogics.mu.Lock()
	statementLogics.entries[fnName] = statementLogicEntry{body: key, automation: a}
	statementLogics.mu.Unlock()
	return a, nil
}

func (r *LogicRunner) parseLogicBody(fnName string, body []map[string]any) (*Automation, error) {
	data, err := json.Marshal(map[string]any{
		"name":  "logic:" + fnName,
		"steps": body,
	})
	if err != nil {
		return nil, fmt.Errorf("logic %q: encode its body: %w", fnName, err)
	}
	a, err := r.loader.parseJSON(data, "logic:"+fnName)
	if err != nil {
		return nil, fmt.Errorf("logic %q: %w", fnName, err)
	}
	return a, nil
}

// RunLogicBody implements memql.LogicRunner (see the file comment).
func (r *LogicRunner) RunLogicBody(ctx context.Context, fnName string, body []map[string]any, args map[string]any) (any, error) {
	a, err := r.statementLogic(fnName, body)
	if err != nil {
		return nil, err
	}
	return r.RunPreparedLogicBody(ctx, a, args)
}

// RunPreparedLogicBody executes the exact statements already admitted by a
// scoped host. The host owns the prepared definition and never mutates it.
func (r *LogicRunner) RunPreparedLogicBody(ctx context.Context, a *Automation, args map[string]any) (any, error) {
	if r.stepRegistry == nil {
		return nil, fmt.Errorf("logic runner has no step registry wired")
	}
	if a == nil {
		return nil, fmt.Errorf("logic runner has no prepared body")
	}
	evaluator := r.newEvaluatorForLogic(ctx, args)
	evaluator.enterStatements()

	var bus *events.Bus
	if r.engine != nil {
		bus = r.engine.EventBus()
	}
	ex := &Executor{stepRegistry: r.stepRegistry, logger: r.logger}
	exec := NewExecution(a.Name, "call")
	// The statements run at the CALLER's origin. executeStep stamps each one
	// from SourceTrusted (the #2800 rule), and a logic has no source trust of
	// its own to lend: a trusted automation's call reaches it at internal
	// origin, so its @serverOnly reads stay reachable, and a client's call
	// stays at client origin, so calling a logic launders nothing.
	exec.SourceTrusted = auth.OriginFromContext(ctx).IsInternal()
	stepCtx := &StepContext{Logger: r.logger, Engine: r.engine, Evaluator: evaluator, EventBus: bus, Execution: exec}
	run := &sequenceRun{stepCtx: stepCtx}
	out, err := ex.runSequence(ctx, a.Steps, run)
	if err != nil {
		return nil, err
	}
	if memql.IsAbsent(out.Value) {
		return nil, nil
	}
	return out.Value, nil
}
