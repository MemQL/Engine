package automations

// sequence.go -- a statement body, run in order (epic memql#5370, task
// memql#5372).
//
// runSequence is the loop a statement body runs through: the body's own list,
// every iteration of a `for`, every branch of a `parallel` and every logic
// called as a statement. The compiler emitted the steps in source order and
// checked every name, so the loop does what the source says in the order it
// says it:
//
//   - a step whose condition is false is skipped and binds nothing, so a
//     later read of its name is absent;
//   - a step that succeeds binds its value (statementValue) under its `binds`
//     name in the current frame;
//   - `retry(n)` retries a failed call up to n more times, whatever its
//     `on error`; `on error continue` then records the failure, leaves the name
//     absent and goes on; without it the failure ends the sequence;
//   - a return step, or a call step marked `returns`, ends the sequence with its
//     value -- inside a `for` it ends the body the loop is in, not only the
//     iteration.
//
// The top-level list of an automation also records its steps on the run and
// advances the chain head. Nested lists never advance the owning run.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
)

// seqOutcome is how a sequence ended: Returned, with Value, when a return
// ended it; neither when it ran off its end.
type seqOutcome struct {
	Returned bool
	Value    any
}

// sequenceRun is what running one list of steps needs beyond the list.
type sequenceRun struct {
	stepCtx *StepContext
	// top marks an automation's own list: it records its steps on the run.
	top bool
}

// bodyRunnerKey carries the executor's sequence runner to the step executors
// that hold lists of their own (a `for`, a parallel branch), which live in the
// steps package and so reach it through the context.
type bodyRunnerKey struct{}

type bodyRunner func(ctx context.Context, steps []*Step, ev *Evaluator) (seqOutcome, error)

// RunStatementBody runs a nested statement list -- a loop iteration's body, a
// parallel branch -- through the sequence runner of the automation it belongs
// to, over ev (a child frame the caller opened). It returns whether a return
// ended the list and with what value.
func RunStatementBody(ctx context.Context, steps []*Step, stepCtx *StepContext, ev *Evaluator) (bool, any, error) {
	run, ok := ctx.Value(bodyRunnerKey{}).(bodyRunner)
	if !ok || run == nil {
		return false, nil, fmt.Errorf("a statement body's nested steps ran outside a statement run")
	}
	out, err := run(ctx, steps, ev)
	return out.Returned, out.Value, err
}

// InStatementBody reports whether the Evaluator runs a statement body.
func (e *Evaluator) InStatementBody() bool { return e.statementMode() }

// ChildFrame is childFrame for the steps package: a clone whose names live in
// a new frame inside this one's.
func (e *Evaluator) ChildFrame() *Evaluator { return e.childFrame() }

// Bind binds a name in this Evaluator's current frame -- a loop variable.
func (e *Evaluator) Bind(name string, v any) {
	if e.names != nil {
		e.names.bind(name, viewRows(v))
	}
}

// withBodyRunner puts the runner for nested lists into ctx.
func (e *Executor) withBodyRunner(ctx context.Context, parent *sequenceRun) context.Context {
	var run bodyRunner
	run = func(ctx context.Context, steps []*Step, ev *Evaluator) (seqOutcome, error) {
		child := *parent.stepCtx
		child.Evaluator = ev
		return e.runSequence(ctx, steps, &sequenceRun{stepCtx: &child})
	}
	return context.WithValue(ctx, bodyRunnerKey{}, run)
}

// runSequence runs one list of statement steps (see the file comment).
func (e *Executor) runSequence(ctx context.Context, steps []*Step, run *sequenceRun) (seqOutcome, error) {
	stepCtx := run.stepCtx
	ev := stepCtx.Evaluator
	for _, s := range steps {
		if s != nil {
			ev.names.declare(s.Binds)
		}
	}
	ctx = e.withBodyRunner(ctx, run)

	for _, step := range steps {
		// Nested lists share cancellation with their owning run. They must
		// not begin another effect after a sibling failed or the owner stopped.
		if err := ctx.Err(); err != nil {
			return seqOutcome{}, err
		}
		if step == nil {
			continue
		}
		if step.Exprs != nil && step.Exprs.Condition != nil {
			shouldRun, err := ev.StepCondition(ctx, step)
			if err != nil {
				// As the legacy loop does: a condition that cannot be decided
				// does not run its step.
				if stepCtx.Logger != nil {
					stepCtx.Logger.Warn("step condition evaluation failed",
						"component", ComponentName, "step", step.ID, "error", err)
				}
				shouldRun = false
			}
			if !shouldRun {
				now := time.Now()
				skipped := &StepResult{StepId: step.ID, Status: "skipped", StartedAt: now, CompletedAt: now}
				e.recordStep(run, skipped)
				continue
			}
		}

		switch step.Type {
		case StepTypeExpression, StepTypeReturn:
			// Evaluated here rather than through the registry.
			started := time.Now()
			var (
				v   any
				err error
			)
			if step.Exprs.Value != nil {
				v, err = ev.EvalV1(ctx, step.Exprs.Value)
			}
			res := &StepResult{StepId: step.ID, StartedAt: started, CompletedAt: time.Now()}
			res.Duration = res.CompletedAt.Sub(started)
			if err != nil {
				res.Status, res.Error = "failed", err.Error()
				e.recordStep(run, res)
				return seqOutcome{}, fmt.Errorf("step %q: %w", step.ID, err)
			}
			res.Status, res.Result = "success", unwrapStatementValue(v)
			if step.Type == StepTypeExpression {
				e.recordStep(run, res)
				ev.names.bind(step.Binds, v)
				continue
			}
			if memql.IsAbsent(res.Result) {
				res.Result = nil
			}
			e.recordStep(run, res)
			return seqOutcome{Returned: true, Value: res.Result}, nil
		}

		result, err := e.runStatementStep(ctx, step, run)
		if err != nil {
			if step.OnError == ErrorStrategyContinue {
				if stepCtx.Logger != nil {
					// Which run it was: the error alone is all that is left of it.
					var of string
					if stepCtx.Execution != nil {
						of = stepCtx.Execution.AutomationName
					}
					stepCtx.Logger.Warn("statement failed, continuing (on error continue)",
						"component", ComponentName, "automation", of, "step", step.ID, "error", err)
				}
				continue
			}
			return seqOutcome{}, err
		}
		// A return inside a loop's or a branch's list ends this list too.
		if result != nil && result.Metadata != nil {
			if returned, _ := result.Metadata[metaReturned].(bool); returned {
				return seqOutcome{Returned: true, Value: result.Result}, nil
			}
		}
		value := statementValue(step, result)
		ev.names.bind(step.Binds, value)
		if step.Returns {
			return seqOutcome{Returned: true, Value: unwrapStatementValue(value)}, nil
		}
	}
	return seqOutcome{}, nil
}

// metaReturned is the StepResult metadata key a list-holding step (a `for`,
// a block) sets when a return ended its list, with the value in Result.
const metaReturned = "returned"

// runStatementStep executes one step that runs through the step registry,
// retrying a failed attempt up to RetryCount more times -- `retry(n)` retries
// whatever `on error` says.
func (e *Executor) runStatementStep(ctx context.Context, step *Step, run *sequenceRun) (*StepResult, error) {
	stepCtx := run.stepCtx
	attempts := 1 + step.RetryCount
	var (
		result *StepResult
		err    error
	)
	for attempt := 1; attempt <= attempts; attempt++ {
		result, err = e.executeStep(ctx, step, stepCtx)
		if result != nil {
			e.recordStep(run, result)
		}
		if err == nil {
			return result, nil
		}
		if attempt < attempts && stepCtx.Logger != nil {
			stepCtx.Logger.Info("retrying statement", "component", ComponentName, "step", step.ID, "attempt", attempt+1)
		}
	}
	return result, err
}

// recordStep puts a top-level step's result on the run. A nested list leaves
// the shared execution alone, so concurrent branches never mutate it.
func (e *Executor) recordStep(run *sequenceRun, result *StepResult) {
	if run.top {
		if exec := run.stepCtx.Execution; exec != nil {
			exec.AddStepResult(result)
		}
	}
}

// statementValue is the value a step binds: a construct call's result shaped
// for reading (functionStatementValue), a sub-automation's returned value, an
// action's capability result; nil for a step that binds nothing.
func statementValue(step *Step, result *StepResult) any {
	if result == nil {
		return nil
	}
	switch step.Type {
	case StepTypeFunction:
		kind := ""
		if step.Function != nil {
			kind = step.Function.Kind
		}
		return functionStatementValue(kind, result.Result)
	case StepTypeAutomation:
		if sub, ok := result.Result.(*AutomationExecution); ok && sub != nil {
			return viewRows(sub.Output)
		}
		return viewRows(result.Result)
	}
	return viewRows(result.Result)
}

// runStatementAutomation runs an automation compiled from a statement body:
// its list through runSequence, then the run's close -- the dedup
// registration and the completed event -- plus the value a `return` ended it
// with, on the execution.
func (e *Executor) runStatementAutomation(ctx context.Context, automation *Automation, exec *AutomationExecution, triggeringEvent *events.Event, stepCtx *StepContext) (*AutomationExecution, error) {
	stepCtx.Evaluator.enterStatements()
	run := &sequenceRun{
		stepCtx: stepCtx,
		top:     true,
	}
	out, err := e.runSequence(ctx, automation.Steps, run)
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			exec.Cancel()
			return exec, err
		}
		exec.Fail(err)
		e.handleAutomationError(ctx, automation, exec, triggeringEvent, err)
		return exec, err
	}

	exec.Returned, exec.Output = out.Returned, out.Value
	exec.Complete()
	if e.chainTrackingEnabled && e.dedup != nil {
		e.dedup.register(automation.Name, exec.InitialChainHead, exec.ID)
	}
	e.publishEvent(ctx, events.TopicAutomationCompleted, events.KindAutomationCompleted, map[string]any{
		"automationName": automation.Name,
		"executionId":    exec.ID,
		"duration":       exec.Duration.Milliseconds(),
		"stepCount":      len(exec.Steps),
	})
	return exec, nil
}
