package steps

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/automations"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
)

// deletionSweep is the sweep over a real engine, its logic runner and a
// database, run the way its cron runs it.
type deletionSweep struct {
	eng   *memql.MemQLEngine
	db    *bun.DB
	bus   *events.Bus
	steps *Registry
	sched *automations.Scheduler
	ctx   context.Context
	log   *sweepLog // what the engine and the scheduler warned of
}

// sweepLog collects log lines from more than one goroutine.
type sweepLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *sweepLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *sweepLog) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Split(strings.TrimSpace(l.buf.String()), "\n")
}

// startDeletionSweep starts it. What a test does to the engine before the scheduler runs
// is in first.
func startDeletionSweep(t *testing.T, first ...func(*memql.MemQLEngine, *events.Bus)) *deletionSweep {
	t.Helper()
	dsn := dbtest.DSN()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
	if err := db.PingContext(context.Background()); err != nil {
		dbtest.Unreachable(t, "accountDeletionSweep acceptance test", dsn, err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// Build a real engine wired to the DB + the full DSL, exactly like the
	// other *_db_test.go harnesses.
	if _, err := memql.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	eng, err := memql.New(db)
	if err != nil {
		t.Fatalf("memql.New: %v", err)
	}
	log := &sweepLog{}
	eng.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if err := eng.Init(concept.DefaultRegistry()); err != nil {
		t.Fatalf("engine Init: %v", err)
	}
	// Wire the LogicRunner against a live step registry, mirroring app bootstrap
	// (app/engine.go) so the decide/window logics dispatch through the real
	// executors.
	stepReg := NewRegistry()
	eng.SetLogicRunner(automations.NewLogicRunner(eng, stepReg, eng.Logger))

	// Build + start a scheduler over the real DSL tree, so the sweep runs as the
	// automation it is: its logic is pure, and the write is the automation's.
	bus := events.NewBus()
	for _, do := range first {
		do(eng, bus)
	}
	sched, err := automations.NewScheduler(automations.SchedulerOptions{
		Logger:       eng.Logger,
		Loader:       automations.NewLoader(automations.LoaderOptions{Logger: eng.Logger}),
		Engine:       eng,
		EventBus:     bus,
		StepRegistry: stepReg,
	})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	schedCtx, cancelSched := context.WithCancel(context.Background())
	t.Cleanup(cancelSched)
	go sched.Start(schedCtx)
	select {
	case <-sched.Ready():
	case <-time.After(10 * time.Second):
		t.Fatal("scheduler did not become ready within 10s")
	}
	return &deletionSweep{eng: eng, db: db, bus: bus, steps: stepReg, sched: sched, log: log,
		ctx: auth.ContextWithToken(context.Background(), &auth.TokenInfo{Subject: "system:account-deletion-sweep-acceptance"})}
}

// call runs a mutation as the server: no client writes a person's row this way.
// The sweep itself runs on the bare context, so what it may write it may by
// itself.
func (s *deletionSweep) call(t *testing.T, name string, args map[string]any) *memql.ExecuteResult {
	t.Helper()
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(args))
	for _, k := range keys {
		vb, err := json.Marshal(args[k])
		if err != nil {
			t.Fatalf("marshal arg %s for %s: %v", k, name, err)
		}
		parts = append(parts, k+": "+string(vb))
	}
	// Kind-prefixed, named-args call form (#2335).
	statement := "mutation " + name + "(" + strings.Join(parts, ", ") + ")"
	res, err := s.eng.Execute(auth.ContextWithInternalOrigin(s.ctx), statement)
	if err != nil {
		t.Fatalf("execute %q: %v", statement, err)
	}
	return res
}

// adds stores somebody without a role, as whoever is there from before places decided.
func (s *deletionSweep) adds(t *testing.T, args map[string]any) *memql.ExecuteResult {
	t.Helper()
	defer auth.SetPlacesDecide(false)()
	return s.call(t, "createUser", args)
}

// due stores an active person who asked for the deletion of their account 60
// days ago, well past the default cooldown of 30 days (the sweep's fallback).
func (s *deletionSweep) due(t *testing.T, name string) (uid, canonicalID string) {
	t.Helper()
	return s.asked(t, name, 60*24*time.Hour)
}

// asked stores an active person who asked for it this long ago.
func (s *deletionSweep) asked(t *testing.T, name string, ago time.Duration) (uid, canonicalID string) {
	t.Helper()
	uid = fmt.Sprintf("accttest-%s-%d", name, os.Getpid())
	created := s.adds(t, map[string]any{
		"userId":       uid,
		"displayName":  "Acceptance User",
		"primaryEmail": uid + "@example.test",
	})
	if created.Bundle == nil || len(created.Bundle.Nodes) == 0 {
		t.Fatalf("createUser wrote no node")
	}
	canonicalID = created.Bundle.Nodes[0].Id
	s.call(t, "updateUser", map[string]any{"userId": uid, "payload": map[string]any{
		"deletionScheduledAt": time.Now().Add(-ago).UTC().Format(time.RFC3339),
	}})
	// The tests share a database: whoever is left is due in none but this one.
	t.Cleanup(func() {
		if userActive(t, s.ctx, s.db, canonicalID) {
			s.call(t, "cancelScheduledDeletion", map[string]any{"userId": uid})
		}
	})
	// Sanity: the user is active before the sweep.
	if got := userActive(t, s.ctx, s.db, canonicalID); got != true {
		t.Fatalf("precondition: seeded user active=%v, want true", got)
	}
	return uid, canonicalID
}

// run triggers a scheduled automation and waits for its end. The event's payload
// is unused by a sweep and mirrors a manual trigger; the time in it makes two runs two.
func (s *deletionSweep) run(t *testing.T, automation string) {
	t.Helper()
	done, err := s.sched.TriggerAutomationWithEvent(s.ctx, automation, &events.Event{
		Topic:   "manual.acceptance." + automation,
		Payload: map[string]any{"at": time.Now().Format(time.RFC3339Nano)},
	})
	if err != nil {
		t.Fatalf("TriggerAutomationWithEvent(%s): %v", automation, err)
	}
	if done.Status != "completed" {
		t.Fatalf("%s ended %q: %s", automation, done.Status, done.Error)
	}
}

// stays holds a person's row to being as it was before the sweep.
func (s *deletionSweep) stays(t *testing.T, id, why string) {
	t.Helper()
	row := userPayload(t, s.ctx, s.db, id)
	if row["active"] != true || row["displayName"] != "Acceptance User" {
		t.Errorf("%s, and the sweep changed them: %v", why, row)
	}
}

// TestAccountDeletionSweep_HardDeletesExpiredUser_DBAcceptance drives the REAL
// accountDeletionSweep cron path through a REAL engine + LogicRunner against a
// Postgres-backed DB: a person who asked 60 days ago, well past the default
// 30-day cooldown, is hard-deleted (deleteUserHard flips active=false), and one
// whose request was called off is not.
//
// (The for + per-row-gate mechanics are also covered without a DB by
// foreach_sweep_argvalue_test.go and the condition evaluator's
// condition_datewindow_test.go.)
func TestAccountDeletionSweep_HardDeletesExpiredUser_DBAcceptance(t *testing.T) {
	s := startDeletionSweep(t)
	_, stands := s.due(t, "stands")
	_, calledOff := s.due(t, "calledoff")
	forThem, calledOffForThem := s.due(t, "calledoffforthem")
	// The person's own call, as a client sends it, and the server's.
	own := auth.ContextWithAccess(auth.ContextWithUserActor(context.Background(), calledOff), &auth.AccessContext{UserId: calledOff, Role: auth.RoleWriter})
	if _, err := s.eng.Execute(own, `mutation cancelMyScheduledDeletion()`); err != nil {
		t.Fatalf("cancelMyScheduledDeletion: %v", err)
	}
	s.call(t, "cancelScheduledDeletion", map[string]any{"userId": forThem})

	s.run(t, "accountDeletionSweep")

	if got := userActive(t, s.ctx, s.db, stands); got != false {
		t.Fatalf("accountDeletionSweep did NOT hard-delete a user 60 days past the 30-day cooldown: active=%v, want false", got)
	}
	s.stays(t, calledOff, "the person called their request off")
	s.stays(t, calledOffForThem, "an administrator called the request off")
}

// Where places decide the owner of a client's account is deleted when it is time, like
// anybody else.
func TestAccountDeletionSweepDeletesTheOwnerOfAClientsAccountWherePlacesDecide(t *testing.T) {
	s := startDeletionSweep(t)
	uid, id := s.due(t, "owns-a-clients-account")
	undo := auth.SetPlacesDecide(false)
	t.Cleanup(undo)
	s.call(t, "updateUser", map[string]any{"userId": uid, "payload": map[string]any{"role": "admin"}})
	as := auth.ContextWithAccess(auth.ContextWithUserActor(context.Background(), id), &auth.AccessContext{UserId: id, Role: auth.RoleAdmin})
	if _, err := s.eng.Execute(as, `mutation createClientAccount(accountId: "of-`+uid+`", name: "Client")`); err != nil {
		t.Fatal(err)
	}
	s.run(t, "accountDeletionSweep")
	s.stays(t, id, "roles decide, and they own a client's account")
	undo()
	s.run(t, "accountDeletionSweep")
	if userActive(t, s.ctx, s.db, id) {
		t.Error("they were due and are still active")
	}
}

// A waiting time under a day counts for nobody: the sweep takes the default of 30 days.
func TestAccountDeletionSweepKeepsTheDefaultForAWaitingTimeUnderADay(t *testing.T) {
	s := startDeletionSweep(t)
	const name = "MEMQL_IDENTITY_DELETION_COOLDOWN_DAYS"
	days := func(value string, active bool) {
		s.call(t, "setGlobalVariable", map[string]any{"id": "deletion-waits", "name": name, "value": value, "active": active})
	}
	t.Cleanup(func() { days("30", false) })
	_, twoDays := s.asked(t, "asked-two-days-ago", 48*time.Hour)
	for i, value := range []string{"0", "-3", "soon", "", "200000"} {
		_, long := s.due(t, fmt.Sprintf("under-a-day-%d", i))
		days(value, true)
		s.run(t, "accountDeletionSweep")
		s.stays(t, twoDays, fmt.Sprintf("they asked two days ago, and the waiting time is %q", value))
		if userActive(t, s.ctx, s.db, long) {
			t.Errorf("a waiting time of %q: whoever asked 60 days ago is there still", value)
		}
	}
	days("1", true)
	s.run(t, "accountDeletionSweep")
	if userActive(t, s.ctx, s.db, twoDays) {
		t.Error("a waiting time of a day is one")
	}
}

// One person the sweep cannot delete keeps nobody else waiting: the others who
// are due are deleted in the same run. The log names the one it left, why, and
// the automation, whatever the reason is.
func TestAccountDeletionSweepGoesOnAfterAPersonItCannotDelete(t *testing.T) {
	for _, tc := range []struct {
		name string
		// stuck gives the sweep its reason. The person has asked before it.
		stuck func(t *testing.T, s *deletionSweep, uid, id string)
		says  string // the reason, as the log has it
	}{
		{"owns the cluster", func(t *testing.T, s *deletionSweep, uid, _ string) {
			s.call(t, "updateUser", map[string]any{"userId": uid, "payload": map[string]any{"role": "owner"}})
		}, "only active owner"},
		{"owns a client account", func(t *testing.T, s *deletionSweep, uid, id string) {
			// An administrator who added a client in the meantime, where roles decide.
			authtest.RolesDecide(t)
			s.call(t, "updateUser", map[string]any{"userId": uid, "payload": map[string]any{"role": "admin"}})
			as := auth.ContextWithAccess(auth.ContextWithUserActor(context.Background(), id), &auth.AccessContext{UserId: id, Role: auth.RoleAdmin})
			run := func(statement string) {
				if _, err := s.eng.Execute(as, statement); err != nil {
					t.Errorf("%s: %v", statement, err)
				}
			}
			run(`mutation createClientAccount(accountId: "of-` + uid + `", name: "Client")`)
			t.Cleanup(func() { run(`mutation archiveClientAccount(accountId: "of-` + uid + `")`) })
		}, "account_owner_required: transfer the person's active accounts"},
		{"has a row the database does not write", func(t *testing.T, s *deletionSweep, _, id string) {
			for _, statement := range []string{
				`CREATE FUNCTION sweep_test_full() RETURNS trigger LANGUAGE plpgsql AS $$
					BEGIN RAISE EXCEPTION 'could not extend file: No space left on device'; END $$`,
				`CREATE TRIGGER sweep_test_full BEFORE INSERT ON "MemoryNodes" FOR EACH ROW
					WHEN (NEW.id = '` + id + `') EXECUTE FUNCTION sweep_test_full()`,
			} {
				if _, err := s.db.ExecContext(context.Background(), statement); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				if _, err := s.db.ExecContext(context.Background(), `DROP FUNCTION sweep_test_full() CASCADE`); err != nil {
					t.Error(err)
				}
			})
		}, "No space left on device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startDeletionSweep(t)
			// The one it leaves stands between the two, whichever way the list is read.
			var ids []string
			for i := range 3 {
				uid, id := s.due(t, fmt.Sprintf("%s-%d", strings.ReplaceAll(tc.name, " ", ""), i))
				if ids = append(ids, id); i == 1 {
					tc.stuck(t, s, uid, id)
				}
			}

			s.run(t, "accountDeletionSweep")

			for _, id := range []string{ids[0], ids[2]} {
				if userActive(t, s.ctx, s.db, id) {
					t.Errorf("%s was due and is still active", id)
				}
			}
			s.stays(t, ids[1], "the person "+tc.name)
			var said []string
			for _, line := range s.log.lines() {
				if strings.Contains(line, ids[1]) {
					said = append(said, line)
				}
			}
			if len(said) != 1 || !strings.Contains(said[0], tc.says) || !strings.Contains(said[0], "automation=accountDeletionSweep") {
				t.Errorf("the log says of the one it left: %q", said)
			}
		})
	}
}

// A request that is called off while the sweep is at work is called off: the
// sweep reads the person again before it deletes them.
func TestAccountDeletionSweepLeavesSomebodyWhoCallsItOffMeanwhile(t *testing.T) {
	s := startDeletionSweep(t)
	people := map[string]string{}
	for _, name := range []string{"one", "two", "three"} {
		uid, id := s.due(t, name)
		people[uid] = id
	}
	// Once the first of them is deleted the two others call theirs off.
	run, _ := s.steps.Get(automations.StepTypeFunction)
	deleted := 0
	s.steps.Register(automations.StepTypeFunction, stepRunner(func(ctx context.Context, step *automations.Step, stepCtx *Context) (*automations.StepResult, error) {
		result, err := run.Execute(ctx, step, stepCtx)
		if err == nil && step.Function != nil && strings.Contains(step.Function.Name, "deleteUserHard") {
			deleted++
			for uid, id := range people {
				if userActive(t, s.ctx, s.db, id) {
					s.call(t, "cancelScheduledDeletion", map[string]any{"userId": uid})
				}
			}
		}
		return result, err
	}))

	s.run(t, "accountDeletionSweep")

	active := 0
	for _, id := range people {
		if userActive(t, s.ctx, s.db, id) {
			active++
			s.stays(t, id, "the person called their request off")
		}
	}
	if deleted != 1 || active != 2 {
		t.Errorf("the sweep deleted %d and %d are still active, want the first deleted and the two others active", deleted, active)
	}
}

// Whoever asked is reminded twice before the sweep: a week into the cooldown and
// five days before its end, each by an event of its own.
func TestAccountDeletionRemindersNameWhoeverIsDueOne(t *testing.T) {
	s := startDeletionSweep(t)
	const day = 24 * time.Hour
	people := map[string]string{}
	for name, ago := range map[string]time.Duration{
		"yesterday": day, "aweek": 7*day + 6*time.Hour, "nearlyover": 25*day + 6*time.Hour, "tomorrow": 29 * day,
	} {
		uid, id := s.asked(t, name, ago)
		people[id] = uid + "@example.test"
	}
	for _, tc := range []struct {
		automation, name string
		milestone        any
	}{
		{"accountDeletionReminder7Days", "aweek", int64(7)},
		{"accountDeletionReminder25Days", "nearlyover", int64(25)},
	} {
		t.Run(tc.automation, func(t *testing.T) {
			sent := make(chan events.Event, len(people))
			stop := s.bus.Subscribe("identity.deletion.reminder", func(ev events.Event) { sent <- ev })
			defer stop()

			s.run(t, tc.automation)

			select {
			case ev := <-sent:
				id, _ := ev.Payload["userId"].(string)
				if !strings.Contains(id, tc.name) || ev.Payload["email"] != people[id] || fmt.Sprint(ev.Payload["milestoneDays"]) != fmt.Sprint(tc.milestone) {
					t.Errorf("the reminder is %v, want the one of %s", ev.Payload, tc.name)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("nobody was reminded")
			}
			select {
			case ev := <-sent:
				t.Errorf("somebody else was reminded: %v", ev.Payload)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

// stepRunner is an Executor made of a function.
type stepRunner func(context.Context, *automations.Step, *Context) (*automations.StepResult, error)

func (run stepRunner) Execute(ctx context.Context, step *automations.Step, stepCtx *Context) (*automations.StepResult, error) {
	return run(ctx, step, stepCtx)
}

// userActive is payload.active of the latest version of a v1:identity:user row.
func userActive(t *testing.T, ctx context.Context, db *bun.DB, id string) bool {
	t.Helper()
	active, _ := userPayload(t, ctx, db, id)["active"].(bool)
	return active
}

// userPayload reads the latest version of a v1:identity:user row off the
// append-only MemoryNodes table.
func userPayload(t *testing.T, ctx context.Context, db *bun.DB, id string) map[string]any {
	t.Helper()
	var node concept.MemoryNode
	if err := db.NewSelect().Model(&node).
		Where("concept = ?", "v1:identity:user").
		Where("id = ?", id).
		Order("createdAt DESC").
		Limit(1).
		Scan(ctx); err != nil {
		t.Fatalf("read-back of user %q failed: %v", id, err)
	}
	var p map[string]any
	if err := json.Unmarshal(node.Payload, &p); err != nil {
		t.Fatalf("unmarshal user payload: %v", err)
	}
	return p
}
