package retention

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/automations"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// engineAutomation loads the engine's own automation tree, as a node does, and
// answers the automation of that name.
func engineAutomation(t *testing.T, name string) *automations.Automation {
	t.Helper()
	if _, err := memql.LoadUnifiedConcepts(nil); err != nil {
		t.Fatal(err)
	}
	loaded, err := automations.NewLoader(automations.LoaderOptions{Registry: memorynodes.DefaultRegistry()}).LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range loaded {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("the engine's tree has no automation named %s", name)
	return nil
}

// fromAPack is the same automation as a pack's tree would serve it: same name,
// same steps, not the engine's own.
func fromAPack(a *automations.Automation) *automations.Automation {
	copied := *a
	copied.Source = memqldsl.SourcePack
	return &copied
}

type retentionAuthorityRegistry struct {
	t      *testing.T
	actor  *auth.AccessContext
	want   *auth.AccessContext
	calls  int
	result error
}

func (r *retentionAuthorityRegistry) Execute(ctx context.Context, step *automations.Step, _ *automations.StepContext) (*automations.StepResult, error) {
	r.t.Helper()
	if step.Function == nil || step.Function.Kind != "builtin" || step.Function.Name != "conceptRetentionSweep" {
		r.t.Fatalf("declared retention did not reach its production builtin: %+v", step)
	}
	r.calls++
	r.actor, _ = auth.AccessFromContext(ctx)
	if r.want != nil && r.actor != r.want {
		r.t.Fatalf("inherited caller was replaced: got %+v, want %+v", r.actor, r.want)
	}
	// Reach the real owner guard with the executor's context. There is no DB:
	// its unavailable answer is the positive witness that authorization passed,
	// and neither the scheduled nor manual fixture can retire any records.
	_, r.result = (&Integration{}).sweep(ctx, step.Function.Args, 0)
	return &automations.StepResult{StepId: step.ID, Status: "completed"}, nil
}

// TestDeclaredRetentionScheduledAuthority: the hourly automation is the
// engine's; its schedule reaches the handler as the maintenance principal (a
// cluster owner by grant), a person reaches it only as a cluster owner, and a
// schedule that is not the engine's own -- one run under a person's envelope,
// or the same automation served by a pack -- is refused.
func TestDeclaredRetentionScheduledAuthority(t *testing.T) {
	automation := engineAutomation(t, "retireDeclaredConceptVersions")
	if automation.Schedule != "0 40 * * * *" {
		t.Fatalf("expected the engine's hourly declared-retention automation: %+v", automation)
	}

	for _, tc := range []struct {
		name       string
		context    context.Context
		automation *automations.Automation
		trigger    string
		wantOwner  bool
	}{
		{"core schedule", context.Background(), automation, "schedule", true},
		{"manual owner", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "owner", Role: auth.RoleOwner}), automation, "manual", true},
		{"manual reader", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "reader", Role: auth.RoleReader}), automation, "manual", false},
		{"manual writer", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "writer", Role: auth.RoleWriter}), automation, "manual", false},
		{"manual admin", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "admin", Role: auth.RoleAdmin}), automation, "manual", false},
		{"manual developer", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "developer", Role: auth.RoleDeveloper}), automation, "manual", false},
		{"manual anonymous", auth.ContextWithAnonymousActor(context.Background()), automation, "manual", false},
		{"manual connector", auth.ContextWithAccess(context.Background(), auth.ConnectorActor("harbor")), automation, "manual", false},
		{"schedule under a person's envelope", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "author", Role: auth.RoleWriter}), automation, "schedule", false},
		{"schedule of a pack's automation", context.Background(), fromAPack(automation), "schedule", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inherited, _ := auth.AccessFromContext(tc.context)
			registry := &retentionAuthorityRegistry{t: t, want: inherited}
			executor := automations.NewExecutor(automations.ExecutorOptions{StepRegistry: registry})
			t.Cleanup(executor.Close)
			execution, err := executor.Execute(tc.context, tc.automation, tc.trigger)
			if err != nil || execution.Status != "completed" || registry.calls != 1 {
				t.Fatalf("production automation did not reach one guard: execution=%+v calls=%d err=%v", execution, registry.calls, err)
			}
			wantError := "concept retention requires a cluster owner"
			if tc.wantOwner {
				wantError = "concept retention database unavailable"
			}
			if registry.result == nil || registry.result.Error() != wantError {
				t.Fatalf("retention authority: got %v, want %q", registry.result, wantError)
			}
			if tc.wantOwner && inherited == nil && (registry.actor == nil || registry.actor.UserId != "system:maintenance:retireDeclaredConceptVersions" || !registry.actor.IsClusterOwner() || !registry.actor.Synthetic || !registry.actor.Unranked) {
				t.Fatalf("scheduled sweep lacks its named maintenance principal: %+v", registry.actor)
			}
		})
	}
}

func TestDeclaredRetentionDirectCallsKeepOwnerFloor(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		for _, tc := range []struct {
			name    string
			context context.Context
		}{
			{"absent", context.Background()},
			{"unlisted system automation", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "system:automation:retireDeclaredConceptVersions", Role: auth.RoleReader, Unranked: true, Synthetic: true})},
			{"claimed maintenance name", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "system:maintenance:retireDeclaredConceptVersions", Role: auth.RoleReader})},
		} {
			_, err := (&Integration{}).sweep(tc.context, map[string]any{"dryRun": dryRun}, 0)
			if err == nil || err.Error() != "concept retention requires a cluster owner" {
				t.Fatalf("%s dryRun=%v passed the owner floor: %v", tc.name, dryRun, err)
			}
		}
	}
}

// compactionAuthorityRegistry answers the reclaim automation's one step with the
// real compaction handler, as retentionAuthorityRegistry does for the sweep.
type compactionAuthorityRegistry struct {
	t      *testing.T
	actor  *auth.AccessContext
	want   *auth.AccessContext
	args   map[string]any
	calls  int
	result error
}

func (r *compactionAuthorityRegistry) Execute(ctx context.Context, step *automations.Step, _ *automations.StepContext) (*automations.StepResult, error) {
	r.t.Helper()
	if step.Function == nil || step.Function.Kind != "builtin" || step.Function.Name != "closedChunkCompaction" {
		r.t.Fatalf("the reclaim automation did not reach its production builtin: %+v", step)
	}
	r.calls++
	r.args = step.Function.Args
	r.actor, _ = auth.AccessFromContext(ctx)
	if r.want != nil && r.actor != r.want {
		r.t.Fatalf("inherited caller was replaced: got %+v, want %+v", r.actor, r.want)
	}
	// No maintenance session: its unavailable answer is the positive witness that
	// authorization passed, and no fixture can rewrite anything.
	_, r.result = (&Integration{}).compact(ctx, step.Function.Args, 0)
	return &automations.StepResult{StepId: step.ID, Status: "completed"}, nil
}

// TestReclaimClosedChunkSpaceScheduledAuthority: the nightly automation is the
// engine's, at 04:20 UTC; its schedule reaches the handler as the maintenance
// principal (a cluster owner by grant), a person reaches it only as a cluster
// owner, and nobody else at all -- a dry run included, since even measuring
// spends the instance's I/O -- nor a schedule that is not the engine's own.
func TestReclaimClosedChunkSpaceScheduledAuthority(t *testing.T) {
	automation := engineAutomation(t, "reclaimClosedChunkSpace")
	if automation.Schedule != "0 20 4 * * *" {
		t.Fatalf("expected the nightly 04:20 UTC compaction: %+v", automation)
	}
	for _, tc := range []struct {
		name       string
		context    context.Context
		automation *automations.Automation
		trigger    string
		wantOwner  bool
	}{
		{"core schedule", context.Background(), automation, "schedule", true},
		{"manual owner", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "owner", Role: auth.RoleOwner}), automation, "manual", true},
		{"manual admin", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "admin", Role: auth.RoleAdmin}), automation, "manual", false},
		{"manual developer", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "developer", Role: auth.RoleDeveloper}), automation, "manual", false},
		{"manual reader", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "reader", Role: auth.RoleReader}), automation, "manual", false},
		{"manual anonymous", auth.ContextWithAnonymousActor(context.Background()), automation, "manual", false},
		{"schedule under a person's envelope", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "author", Role: auth.RoleWriter}), automation, "schedule", false},
		{"schedule of a pack's automation", context.Background(), fromAPack(automation), "schedule", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inherited, _ := auth.AccessFromContext(tc.context)
			registry := &compactionAuthorityRegistry{t: t, want: inherited}
			executor := automations.NewExecutor(automations.ExecutorOptions{StepRegistry: registry})
			t.Cleanup(executor.Close)
			execution, err := executor.Execute(tc.context, tc.automation, tc.trigger)
			if err != nil || execution.Status != "completed" || registry.calls != 1 {
				t.Fatalf("production automation did not reach one guard: execution=%+v calls=%d err=%v", execution, registry.calls, err)
			}
			wantError := "chunk compaction requires a cluster owner"
			if tc.wantOwner {
				wantError = "chunk compaction database unavailable"
			}
			if registry.result == nil || registry.result.Error() != wantError {
				t.Fatalf("compaction authority: got %v, want %q", registry.result, wantError)
			}
			if tc.wantOwner && inherited == nil && (registry.actor == nil || registry.actor.UserId != "system:maintenance:reclaimClosedChunkSpace" || !registry.actor.IsClusterOwner() || !registry.actor.Synthetic) {
				t.Fatalf("scheduled compaction lacks its named maintenance principal: %+v", registry.actor)
			}
			// The policy is the automation's to state, in the open: a real pass with
			// the thresholds its declaration names.
			opts := compactOptionsFrom(registry.args)
			if opts.DryRun || opts.MinReclaimBytes != 256<<20 || opts.MinReclaimPercent != 30 || opts.MeasureChunks != 4 {
				t.Fatalf("the nightly pass's policy moved: %+v from %v", opts, registry.args)
			}
		})
	}
}

// TestCompactionDirectCallsKeepOwnerFloor: a caller that only claims the
// principal's name, or an automation the list does not name, is refused before
// anything opens, dry run or not.
func TestCompactionDirectCallsKeepOwnerFloor(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		for _, tc := range []struct {
			name    string
			context context.Context
		}{
			{"absent", context.Background()},
			{"unlisted system automation", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "system:automation:reclaimClosedChunkSpace", Role: auth.RoleReader, Unranked: true, Synthetic: true})},
			{"claimed maintenance name", auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "system:maintenance:reclaimClosedChunkSpace", Role: auth.RoleReader})},
		} {
			opened := false
			i := &Integration{context: memql.PluginContext{OpenMaintenanceSession: func(context.Context) (*sql.Conn, func(), error) {
				opened = true
				return nil, nil, errors.New("must not be reached")
			}}}
			_, err := i.compact(tc.context, map[string]any{"dryRun": dryRun}, 0)
			if err == nil || err.Error() != "chunk compaction requires a cluster owner" || opened {
				t.Fatalf("%s dryRun=%v passed the owner floor (opened=%v): %v", tc.name, dryRun, opened, err)
			}
		}
	}
}
