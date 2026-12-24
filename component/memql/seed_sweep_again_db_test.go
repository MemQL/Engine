package memql

// WHAT A SWEEP OF THE SEEDS COULD NOT DO.
//
// The sweep at a node's start meets a row that cannot be written, or cannot be
// looked at, and goes on without it. Each test here breaks some of the rows, asks
// what the node does about them, and mends them again.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
)

// sweepParts lets parts of one engine's sweep fail for as long as broken is set,
// and counts how often each of them was tried: a role and a right the program
// ships, a seed that every user gets, and what the groups integration does for
// each account and each user, in the place of which it stands. As that does, it
// ends no groups of an account that is active again: "returned" is one.
type sweepParts struct {
	broken atomic.Bool
	mu     sync.Mutex
	tried  map[string]int
	first  string // what the sweep tried first, and so each round after it
	next   func()
}

func breaksTheSweep(t *testing.T, e *MemQLEngine) *sweepParts {
	t.Helper()
	p := &sweepParts{tried: map[string]int{}}
	p.broken.Store(true)
	text := func(s string) seedValue { return seedValue{kind: seedString, str: s} }
	require.NoError(t, e.seeds.Upsert(&SeedDefinition{Name: "starter", UseConcept: "capability", Scope: "perUser", Body: seedBlock{
		fields: map[string]seedValue{"roleSlug": text("starter"), "verb": text("read"), "resourceType": text("data")}}}))
	hook := []BeforeWriteHook{{Name: "broken", On: "write", Apply: func(ctx context.Context, _ map[string]any) error {
		if id := BareShortId(BeforeWriteRowID(ctx)); id == "viewer" || id == "cap-admin-create-group" || strings.HasPrefix(id, "starter-") {
			return p.try(id)
		}
		return nil
	}}}
	e.SetBeforeWriteHookSource("broken", map[string][]BeforeWriteHook{conceptRbacRole: hook, conceptRbacCapability: hook})
	require.NoError(t, e.RegisterIntegration(p))
	return p
}

func (p *sweepParts) try(what string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.first == "" {
		p.first = what
	}
	if what == p.first && p.next != nil {
		p.next()
		p.next = nil
	}
	p.tried[what]++
	switch {
	case what == "groupArchiveForAccount returned":
		return errors.New("group_account_active: it is active")
	case p.broken.Load():
		return errors.New("not now")
	}
	return nil
}

// atTheNextRound does something when the next round of tries begins, so that all of
// it meets the change. One that came in the middle of a round would leave a part of
// what is left done, and the log would name the rest.
func (p *sweepParts) atTheNextRound(do func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next = do
}

// after waits until each of these has been tried n times.
func (p *sweepParts) after(t *testing.T, n int, parts ...string) {
	t.Helper()
	for _, what := range parts {
		require.Eventually(t, func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.tried[what] >= n
		}, 10*time.Second, time.Millisecond, "%s is not tried again", what)
	}
}

func (p *sweepParts) IntegrationName() string { return "groups" }

func (p *sweepParts) Capabilities() []IntegrationCapability {
	one := func(name, arg string) IntegrationCapability {
		return IntegrationCapability{Name: name, Handler: func(_ context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return nil, p.try(name + " " + BareShortId(stringFromAny(args[arg])))
		}}
	}
	return []IntegrationCapability{one("groupEnsureForAccount", "accountId"), one("groupArchiveForAccount", "accountId"), one("groupEnsureOperatorMembership", "userId")}
}

// sweeps runs the start-up sweep of an engine that tries again within
// milliseconds.
func sweeps(t *testing.T, e *MemQLEngine) {
	t.Helper()
	m := e.SeedMaterializer()
	m.retryFirst, m.retryMost = time.Millisecond, 20*time.Millisecond
	require.NoError(t, m.Start(context.Background()))
}

// isThrough waits until nothing of an engine's sweep is tried again any more.
func isThrough(t *testing.T, e *MemQLEngine) {
	t.Helper()
	through := make(chan struct{})
	go func() { e.seedMaterializer.trying.Wait(); close(through) }()
	select {
	case <-through:
	case <-time.After(10 * time.Second):
		require.Fail(t, "what a sweep has left is still tried again")
	}
}

// saidOfTheSweep is what the log says of what a sweep has left.
func saidOfTheSweep(log *catalogLog) (left, done []string) {
	return log.with("seed materializer: not everything could be done"), log.with("seed materializer: what was left is done")
}

func versionsOf(t *testing.T, e *MemQLEngine, where string, args ...any) (n int) {
	t.Helper()
	require.NoError(t, e.database().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE `+where, args...).Scan(context.Background(), &n))
	return n
}

// TestWhatASweepCouldNotDoIsTriedAgain: until it is done, whichever part of the
// sweep it is, and nothing that is done is done twice. The log names what is left
// when that begins, however often it is tried, and says when nothing is. The node
// then answers from every role and right, although nobody told it of them. An
// account that is active again when its turn to end comes has nothing left to do.
func TestWhatASweepCouldNotDoIsTriedAgain(t *testing.T) {
	_, e, _ := twoNodes(t)
	e.rbacRereadInterval = time.Hour
	parts := breaksTheSweep(t, e)
	seedPrincipal(t, e, "somebody", auth.RoleWriter)
	for id, status := range map[string]string{"client": "active", "former": "archived", "returned": "archived"} {
		seedAuthorityFixture(t, e, conceptAccount, id, map[string]any{"name": id, "status": status})
	}
	log := listensTo(e)
	startsCatalog(t, e)
	sweeps(t, e)

	globals := len(e.seeds.All()) - 1
	require.Equal(t, globals-2, versionsOf(t, e, `provenance->>'kind' = 'seed'`), "the sweep goes on without the rows that fail")
	parts.after(t, 5, "viewer", "cap-admin-create-group", "starter-somebody", "groupEnsureForAccount client", "groupArchiveForAccount former",
		"groupEnsureOperatorMembership somebody")
	parts.after(t, 1, "groupArchiveForAccount returned")
	left, done := saidOfTheSweep(log)
	require.Len(t, left, 1, "one line, however often it is tried")
	require.Empty(t, done)
	for _, said := range []string{"level=WARN", "count=6", "seed viewer: ", "seed cap-admin-create-group: ", "seed starter of v1:identity:user:somebody: ",
		"group of v1:accounts:account:client: ", "groups of v1:accounts:account:former: ", "operator v1:identity:user:somebody: ", "not now"} {
		require.Contains(t, left[0], said)
	}
	// The read that the sweep asks for is over, and has found what the sweep wrote.
	require.Eventually(t, func() bool { cat := e.rbacCatalog.Load(); return cat != nil && cat.swept }, 10*time.Second, time.Millisecond)
	require.Equal(t, []string{conceptRbacRole + ":viewer"}, e.rbacCatalog.Load().unwrittenRoles)

	parts.atTheNextRound(func() { parts.broken.Store(false) })
	isThrough(t, e)
	left, done = saidOfTheSweep(log)
	require.Len(t, left, 1)
	require.Len(t, done, 1)
	require.Contains(t, done[0], "level=INFO")
	require.Equal(t, globals+1, versionsOf(t, e, `provenance->>'kind' = 'seed'`), "every row once")
	answersFromAllRows(t, e)
	require.Empty(t, append(e.rbacCatalog.Load().unwrittenRoles, e.rbacCatalog.Load().unwrittenCapabilities...))
}

// TestAListThatCannotBeReadIsReadAgain: who the users are, and which accounts there
// are. Once they can be read, what cannot be done for one of them is what is left,
// and the log names that.
func TestAListThatCannotBeReadIsReadAgain(t *testing.T) {
	_, e, _ := twoNodes(t)
	parts := breaksTheSweep(t, e)
	seedPrincipal(t, e, "somebody", auth.RoleWriter)
	seedAuthorityFixture(t, e, conceptAccount, "client", map[string]any{"name": "Client", "status": "active"})
	blind := &blindTo{names: []string{"'" + conceptIdentityUser + "'", "'" + conceptAccount + "'"}}
	blind.while.Store(true)
	e.database().AddQueryHook(blind)
	log := listensTo(e)
	sweeps(t, e)
	said := func(n int, all ...string) {
		t.Helper()
		var left []string
		require.Eventually(t, func() bool { left, _ = saidOfTheSweep(log); return len(left) == n }, 10*time.Second, time.Millisecond)
		for _, part := range all {
			require.Contains(t, left[n-1], part)
		}
	}
	said(1, "count=4", "seed viewer: ", "seed cap-admin-create-group: ", "the per-user seeds: ", "the accounts' groups: ")

	parts.atTheNextRound(func() { blind.while.Store(false) })
	said(2, "count=5", "seed viewer: ", "seed cap-admin-create-group: ", "seed starter of v1:identity:user:somebody: ",
		"group of v1:accounts:account:client: ", "operator v1:identity:user:somebody: ")
	parts.atTheNextRound(func() { parts.broken.Store(false) })
	isThrough(t, e)
	left, done := saidOfTheSweep(log)
	require.Len(t, left, 2)
	require.Len(t, done, 1)
}

// TestTheSeedsOfANewUserAreTriedAgain: a user who comes when the sweep is over
// gets theirs in the same way.
func TestTheSeedsOfANewUserAreTriedAgain(t *testing.T) {
	_, e, _ := twoNodes(t)
	bus := events.NewBus()
	t.Cleanup(bus.Close)
	e.SetEventBus(bus)
	parts := breaksTheSweep(t, e)
	parts.broken.Store(false)
	log := listensTo(e)
	sweeps(t, e)
	isThrough(t, e)
	left, _ := saidOfTheSweep(log)
	require.Empty(t, left)

	parts.broken.Store(true)
	bus.Publish(events.Event{Topic: "graph.node.created.v1:identity:user", Payload: map[string]any{"id": "v1:identity:user:newcomer"}})
	parts.after(t, 3, "starter-newcomer")
	parts.broken.Store(false)
	require.Eventually(t, func() bool { _, done := saidOfTheSweep(log); return len(done) == 1 }, 10*time.Second, time.Millisecond)
	require.Equal(t, 1, versionsOf(t, e, `id = ?`, conceptRbacCapability+":starter-newcomer"))
}

// TestARowThatCannotBeLookedAtIsNotWrittenOver: a right that was switched off
// stays off, and somebody whose seed stands under an id of its own gets no second
// one. Both are named in the log, and tried again like whatever else is left.
func TestARowThatCannotBeLookedAtIsNotWrittenOver(t *testing.T) {
	first, second, _ := twoNodes(t)
	breaksTheSweep(t, second).broken.Store(false)
	writesSeeds(t, first, nil)
	seedPrincipal(t, first, "somebody", auth.RoleWriter)
	runServerMutation(t, systemActorContext(context.Background()), first, "createCapability", map[string]any{
		"capabilityId": "cap-admin-delete-principal", "roleSlug": "admin", "verb": "delete", "resourceType": "principal", "predefined": true, "active": false,
	})
	seedAuthorityFixture(t, first, conceptRbacCapability, "somebodys-own", map[string]any{
		"roleSlug": "starter", "verb": "read", "resourceType": "data", "active": true, "ownerUserId": "v1:identity:user:somebody"})
	_, err := first.database().ExecContext(context.Background(), `UPDATE "MemoryNodes" SET provenance = '{"kind":"seed","name":"starter"}' WHERE id = ?`,
		conceptRbacCapability+":somebodys-own")
	require.NoError(t, err)
	theRight, starters := `id = '`+conceptRbacCapability+`:cap-admin-delete-principal'`, `payload->>'roleSlug' = 'starter'`
	require.Equal(t, 2, versionsOf(t, first, theRight))

	blind := &blindTo{names: []string{"cap-admin-delete-principal", "'starter'"}}
	blind.while.Store(true)
	second.database().AddQueryHook(blind)
	log := listensTo(second)
	startsCatalog(t, second)
	sweeps(t, second)
	seen := blind.hit.Load()
	require.Eventually(t, func() bool { return blind.hit.Load() >= seen+8 }, 10*time.Second, time.Millisecond, "a look that failed is not tried again")
	left, done := saidOfTheSweep(log)
	require.Len(t, left, 1)
	require.Empty(t, done)
	for _, said := range []string{"count=2", "seed cap-admin-delete-principal: look at the row: ", "seed starter of v1:identity:user:somebody: "} {
		require.Contains(t, left[0], said)
	}

	blind.while.Store(false)
	require.Eventually(t, func() bool { _, done := saidOfTheSweep(log); return len(done) == 1 }, 10*time.Second, time.Millisecond)
	require.Equal(t, 2, versionsOf(t, first, theRight), "the row was written over")
	require.Equal(t, 1, versionsOf(t, first, starters), "a second row beside their own")
	answersFromAllRows(t, second)
	require.False(t, holds(auth.RoleAdmin, "delete", "principal"))
}

// TestAStoreWithoutARowIsLookedAtAllTheSame: that there is no row is an answer,
// and so an empty store leaves nothing to be tried again. What was written is then
// found as it is, each seed's one row.
func TestAStoreWithoutARowIsLookedAtAllTheSame(t *testing.T) {
	_, e, _ := twoNodes(t)
	log := listensTo(e)
	sweeps(t, e)
	isThrough(t, e)
	left, done := saidOfTheSweep(log)
	require.Empty(t, append(left, done...))
	seeds := e.seeds.All()
	require.Equal(t, len(seeds), versionsOf(t, e, `provenance->>'kind' = 'seed'`))
	for _, def := range seeds {
		id := def.Body.fields["id"].str
		current, err := e.seedMaterializer.seedRowIsCurrent(context.Background(), def, id, buildArgsFromBody(def.Body, def.UseConcept, id, ""))
		require.NoError(t, err, def.Name)
		require.True(t, current, def.Name)
	}
}

// TestTheStepsBetweenTwoTries: 5 s, and then twice as long each time, up to a
// minute and no longer.
func TestTheStepsBetweenTwoTries(t *testing.T) {
	m := NewSeedMaterializer(newQuietEngine(t), NewSeedRegistry())
	require.Equal(t, 5*time.Second, m.retryFirst)
	require.Equal(t, time.Minute, m.retryMost)

	m.retryFirst, m.retryMost = 10*time.Millisecond, 40*time.Millisecond
	var at []time.Time
	var again func(context.Context) []undone
	again = func(context.Context) []undone {
		if at = append(at, time.Now()); len(at) == 14 {
			return nil
		}
		return []undone{{"one", errors.New("not now"), again}}
	}
	began := time.Now()
	m.tryAgain(context.Background(), []undone{{"one", errors.New("not now"), again}})
	for i, step := range []time.Duration{10, 20, 40, 40, 40} {
		require.GreaterOrEqual(t, at[i].Sub(began), step*time.Millisecond, "try %d", i+1)
		began = at[i]
	}
	require.Less(t, at[13].Sub(at[4]), 20*time.Second, "the steps go on growing")
}

// TestNothingIsTriedAgainOnAnEngineThatHasStopped: the sweep has the engine's
// life, not that of whoever waited for it, and the materializer can be stopped by
// itself.
func TestNothingIsTriedAgainOnAnEngineThatHasStopped(t *testing.T) {
	for name, stops := range map[string]func(*MemQLEngine) error{
		"the engine":       func(e *MemQLEngine) error { e.Stop(context.Background()); return nil },
		"its materializer": func(e *MemQLEngine) error { return e.SeedMaterializer().Stop(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			_, e, _ := twoNodes(t)
			parts := breaksTheSweep(t, e)
			seedPrincipal(t, e, "somebody", auth.RoleWriter)
			log := listensTo(e)
			e.Start(context.Background())
			select {
			case <-e.Ready():
			case <-time.After(30 * time.Second):
				require.Fail(t, "the engine does not start")
			}
			m := e.SeedMaterializer()
			m.retryFirst, m.retryMost = time.Millisecond, 20*time.Millisecond
			waits, waited := context.WithCancel(context.Background())
			require.NoError(t, m.Start(waits))
			waited()
			parts.after(t, 5, "viewer", "starter-somebody")

			require.NoError(t, stops(e))
			isThrough(t, e)
			left, done := saidOfTheSweep(log)
			require.Len(t, left, 1)
			require.Empty(t, done)
		})
	}
}

// TestAStoppedMaterializerTriesNothingAnyMore: when Stop returns, a try that was
// under way is over.
func TestAStoppedMaterializerTriesNothingAnyMore(t *testing.T) {
	_, e, _ := twoNodes(t)
	parts := breaksTheSweep(t, e)
	var holds atomic.Bool
	tries, goesOn := make(chan struct{}), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(goesOn) })
	defer letGo()
	// Hooks run in the order of their names: this one is asked before "broken".
	e.SetBeforeWriteHookSource("gate", map[string][]BeforeWriteHook{conceptRbacRole: {{Name: "a gate", On: "write", Apply: func(context.Context, map[string]any) error {
		if holds.CompareAndSwap(true, false) {
			close(tries)
			<-goesOn
		}
		return nil
	}}}})
	sweeps(t, e)
	parts.after(t, 2, "viewer")
	holds.Store(true)
	select {
	case <-tries:
	case <-time.After(10 * time.Second):
		require.Fail(t, "viewer is not tried again")
	}

	stopped := make(chan error, 1)
	go func() { stopped <- e.SeedMaterializer().Stop(context.Background()) }()
	select {
	case <-stopped:
		require.Fail(t, "it has stopped, and a row is still being written")
	case <-time.After(100 * time.Millisecond):
	}
	letGo()
	require.NoError(t, <-stopped)
}
