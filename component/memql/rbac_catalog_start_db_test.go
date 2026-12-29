package memql

// THE ROLES A NODE ANSWERS BY: WHILE IT STARTS, AND AFTER THAT.
//
// A node reads the role catalog while the rows of a new installation are still
// being written, by itself or by another node, and it hears of a later change
// only from a node it is connected to. Each test here puts an engine into one
// of those moments with a gate, never by waiting for it, and asks what it
// answers.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/events"
)

// catalogReads watches the reads of the role catalog on one database handle: it
// counts them, says how many ran at once, and lets them fail.
type catalogReads struct {
	mu     sync.Mutex
	begun  int
	failed int
	active int
	most   int
	// fails says whether the read that begins now fails.
	fails func() bool
}

type catalogReadKey struct{}

// readsRoles and readsCapabilities are the two statements of one read, the
// roles first. A lookup of one role's row names it as well, and is neither.
func readsRoles(q *bun.QueryEvent) bool {
	return strings.Contains(q.Query, "WHERE (concept = '"+conceptRbacRole+"') ORDER BY")
}

func readsCapabilities(q *bun.QueryEvent) bool {
	return strings.Contains(q.Query, "WHERE (concept = '"+conceptRbacCapability+"') ORDER BY")
}

func (r *catalogReads) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if !readsRoles(q) {
		return ctx
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.begun++
	r.active++
	r.most = max(r.most, r.active)
	if r.fails == nil || !r.fails() {
		return ctx
	}
	r.failed++
	gone, cancel := context.WithCancel(ctx)
	cancel()
	return context.WithValue(gone, catalogReadKey{}, true)
}

func (r *catalogReads) AfterQuery(ctx context.Context, q *bun.QueryEvent) {
	if ctx.Value(catalogReadKey{}) != nil || readsCapabilities(q) {
		r.mu.Lock()
		r.active--
		r.mu.Unlock()
	}
}

func (r *catalogReads) counts() (begun, failed, most int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.begun, r.failed, r.most
}

func (r *catalogReads) failWhile(fails func() bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fails = fails
}

// after waits until n more reads have begun than had when it was called.
func (r *catalogReads) after(t *testing.T, n int) {
	t.Helper()
	from, _, _ := r.counts()
	require.Eventually(t, func() bool { begun, _, _ := r.counts(); return begun >= from+n }, 30*time.Second, 5*time.Millisecond,
		"the node does not read its roles again by itself")
}

// catalogLog is a node's log, of which a test reads the lines on the roles, or
// those with something else in them.
type catalogLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *catalogLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *catalogLog) lines() []string { return l.with("rbac catalog") }

func (l *catalogLog) with(said string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(line, said) {
			out = append(out, line)
		}
	}
	return out
}

func listensTo(e *MemQLEngine) *catalogLog {
	log := &catalogLog{}
	e.Logger = slog.New(slog.NewTextHandler(log, nil))
	return log
}

// twoNodes is two replicas over one empty store, in a process no catalog stands
// in yet, and the reads of the roles on the second one. What a start installs is
// the whole process's, so what was there before is put back, and what a sweep has
// left is not tried again when the test is over.
func twoNodes(t *testing.T) (first, second *MemQLEngine, reads *catalogReads) {
	t.Helper()
	catalog, grants, members := auth.InstalledCapabilityCatalog(), auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	auth.SetCapabilityCatalog(nil)
	t.Cleanup(func() {
		auth.SetCapabilityCatalog(catalog)
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(members)
	})
	first, second, _, db, _ := twoReplicaEngines(t)
	t.Cleanup(func() {
		for _, node := range []*MemQLEngine{first, second} {
			assert.NoError(t, node.SeedMaterializer().Stop(context.Background()))
		}
	})
	reads = &catalogReads{}
	db.AddQueryHook(reads)
	return first, second, reads
}

// startsCatalog is the part of an engine's start that is about the roles, and
// its end with the test.
func startsCatalog(t *testing.T, e *MemQLEngine) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		if reloads := e.rbacReloads.Load(); reloads != nil {
			waitIdle(t, reloads)
		}
	})
	e.StartCapabilityCatalog(ctx)
}

// holds asks for a role alone, and for nothing granted to a person.
func holds(role auth.Role, verb, resource string) bool {
	return auth.CapableFor(context.Background(), auth.Subject{Role: role, Unranked: true}, verb, resource)
}

func shipsRbac(def *SeedDefinition) bool {
	return def.UseConcept == "role" || def.UseConcept == "capability"
}

// writesSeeds writes the roles and the rights the program ships, but for those
// left out.
func writesSeeds(t *testing.T, e *MemQLEngine, leftOut func(*SeedDefinition) bool) {
	t.Helper()
	for _, def := range e.seeds.All() {
		if shipsRbac(def) && (leftOut == nil || !leftOut(def)) {
			require.NoError(t, e.seedMaterializer.materializeGlobal(context.Background(), def))
		}
	}
}

func named(names ...string) func(*SeedDefinition) bool {
	return func(def *SeedDefinition) bool {
		for _, name := range names {
			if def.Name == name {
				return true
			}
		}
		return false
	}
}

// ownRole writes a role that the instance made itself, with one right.
func ownRole(t *testing.T, e *MemQLEngine, slug string, rank int, aliases ...string) {
	t.Helper()
	if aliases == nil {
		aliases = []string{}
	}
	theInstance := systemActorContext(context.Background())
	runServerMutation(t, theInstance, e, "createRole", map[string]any{"slug": slug, "name": slug, "rank": rank, "aliases": aliases})
	runServerMutation(t, theInstance, e, "createCapability", map[string]any{
		"capabilityId": slug + "-read-data", "roleSlug": slug, "verb": "read", "resourceType": "data",
	})
}

// midSweep is two nodes over one empty store at the moment the first is in the
// middle of its sweep of the seeds: all is written but what is left out, and
// the first one waits to write the next. What it returns lets it go on, and
// comes back when its sweep is through.
func midSweep(t *testing.T, leftOut func(*SeedDefinition) bool) (first, second *MemQLEngine, reads *catalogReads, goOn func()) {
	t.Helper()
	first, second, reads = twoNodes(t)
	writesSeeds(t, first, leftOut)

	waits, gate, through := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var arrived, opened sync.Once
	hold := []BeforeWriteHook{{Name: "gate", On: "write", Apply: func(context.Context, map[string]any) error {
		arrived.Do(func() { close(waits) })
		<-gate
		return nil
	}}}
	first.SetBeforeWriteHookSource("gate", map[string][]BeforeWriteHook{conceptRbacRole: hold, conceptRbacCapability: hold})
	go func() { through <- first.SeedMaterializer().Start(context.Background()) }()
	select {
	case <-waits:
	case err := <-through:
		t.Fatalf("the first node's sweep went through with nothing left to write: %v", err)
	case <-time.After(60 * time.Second):
		t.Fatal("the first node's sweep never came to a role or a right that is still to be written")
	}
	goOn = func() {
		opened.Do(func() {
			close(gate)
			require.NoError(t, <-through)
		})
	}
	t.Cleanup(goOn)
	return first, second, reads, goOn
}

// theOwners picks the seeds of the owner's rights.
func theOwners(def *SeedDefinition) bool {
	return def.UseConcept == "capability" && def.Body.fields["roleSlug"].str == "owner"
}

// theOwnersRights is every right the program ships for the owner, and whether the
// built-in table has it as well, which answers until a catalog stands.
func theOwnersRights(t *testing.T, seeds *SeedRegistry) map[auth.VerbResource]bool {
	t.Helper()
	require.Nil(t, auth.InstalledCapabilityCatalog(), "the built-in table answers")
	rights, builtIn := map[auth.VerbResource]bool{}, 0
	for _, def := range seeds.All() {
		if theOwners(def) {
			right := auth.VerbResource{Verb: def.Body.fields["verb"].str, Resource: def.Body.fields["resourceType"].str}
			if rights[right] = holds(auth.RoleOwner, right.Verb, right.Resource); rights[right] {
				builtIn++
			}
		}
	}
	require.Greater(t, builtIn, 15)
	require.Greater(t, len(rights), builtIn, "the program ships rights that the built-in table is without")
	return rights
}

// atEveryMoment asks again and again, until the test stops it, what no moment of
// a start may answer wrong: the owner has their rank and every right the program
// ships for them, of which the built-in table has a part until a catalog stands,
// and an administrator may not change the role of a developer.
func atEveryMoment(t *testing.T, seeds *SeedRegistry) (stop func()) {
	t.Helper()
	rights := theOwnersRights(t, seeds)
	wrong := func() string {
		stands := auth.InstalledCapabilityCatalog() != nil // asked first: it stays
		for right, builtIn := range rights {
			if (stands || builtIn) && !holds(auth.RoleOwner, right.Verb, right.Resource) {
				return "the owner is refused " + right.Verb + " on " + right.Resource
			}
		}
		if auth.RoleRank(auth.RoleOwner) != 400 {
			return "the owner has no rank"
		}
		admin := auth.UserContext{ID: "an-admin", Role: auth.RoleAdmin}
		if auth.MayAssignRole(admin, auth.AssignOnReRole, "a-developer", string(auth.RoleDeveloper), string(auth.RoleReader), nil) == auth.AssignAllowed {
			return "an administrator may change the role of a developer"
		}
		return ""
	}
	var first atomic.Pointer[string]
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if said := wrong(); said != "" {
				first.CompareAndSwap(nil, &said)
			}
			time.Sleep(50 * time.Microsecond)
		}
	}()
	var once sync.Once
	stop = func() {
		t.Helper()
		once.Do(func() {
			cancel()
			<-done
			if said := first.Load(); said != nil {
				t.Errorf("at some moment of the start %s", *said)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// answersFromAllRows waits until a node answers from every role and every right
// that stands in the database.
func answersFromAllRows(t *testing.T, e *MemQLEngine) {
	t.Helper()
	stands, err := e.loadRbacCatalog(context.Background())
	require.NoError(t, err)
	answers := func() bool { return reflect.DeepEqual(e.rbacCatalog.Load(), stands) }
	assert.Eventually(t, answers, 10*time.Second, 5*time.Millisecond)
	require.True(t, answers(), "the node answers by %v, and the database holds %d roles and %d rights", held(e), stands.roleCount, stands.capabilityCount)
}

func held(e *MemQLEngine) map[string]int {
	cat := e.rbacCatalog.Load()
	if cat == nil {
		return nil
	}
	return map[string]int{"roles": cat.roleCount, "rights": cat.capabilityCount}
}

// TestANodeThatReadsHalfwayThroughAnothersSeeds: whatever part of the seeds a
// starting node finds, it refuses the owner nothing and lets nobody act on a
// developer; and once its own sweep is through, which finds every row written
// and so tells it nothing, it answers from all of them.
func TestANodeThatReadsHalfwayThroughAnothersSeeds(t *testing.T) {
	for _, tt := range []struct {
		name    string
		leftOut func(*SeedDefinition) bool
	}{
		{"the owner's role is still to be written", named("owner")},
		{"the developer's role is still to be written", named("developer")},
		{"three roles and the owner's rights are still to be written", func(def *SeedDefinition) bool {
			return named("owner", "developer", "viewer")(def) || theOwners(def)
		}},
		{"every role is written, and none of the owner's rights", theOwners},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first, second, _, goOn := midSweep(t, tt.leftOut)
			// Nothing but the sweep may bring the rest: neither node hears of
			// the other's writes, and none looks again by itself.
			first.rbacRereadInterval, second.rbacRereadInterval = time.Hour, time.Hour
			stop := atEveryMoment(t, second.seeds)

			startsCatalog(t, second)
			require.NotNil(t, auth.InstalledCapabilityCatalog(), "half of the rows answer, with what the program ships")
			goOn()
			written := allRowVersions(t, second)
			require.NoError(t, second.SeedMaterializer().Start(context.Background()))
			require.Equal(t, written, allRowVersions(t, second), "the second node found every seed written")
			answersFromAllRows(t, second)

			startsCatalog(t, first)
			answersFromAllRows(t, first)
			stop()
		})
	}
}

// TestTheLineAtTheStartSaysWhichRolesAnswer: a node that finds no role at all, or
// no right, answers by the built-in table, and says so, and why. One that finds a
// part of them answers by a catalog, and says how much is still to be written.
func TestTheLineAtTheStartSaysWhichRolesAnswer(t *testing.T) {
	all := func(*SeedDefinition) bool { return true }
	ofKind := func(kind string) func(*SeedDefinition) bool {
		return func(def *SeedDefinition) bool { return def.UseConcept == kind }
	}
	for name, tt := range map[string]struct {
		leftOut func(*SeedDefinition) bool
		stands  bool
		says    []string
	}{
		"no row":              {all, false, []string{"level=WARN", "mode=mirror", "reason=empty"}},
		"no role":             {ofKind("role"), false, []string{"level=WARN", "mode=mirror", "reason=empty"}},
		"no right":            {ofKind("capability"), false, []string{"level=WARN", "mode=mirror", "reason=empty"}},
		"a role and a right":  {named("developer", "cap-admin-create-group"), true, []string{"level=INFO", "mode=rows", "roles=4", "stillToBeWritten=2"}},
		"nothing is left out": {nil, true, []string{"level=INFO", "mode=rows", "roles=5", "stillToBeWritten=0"}},
	} {
		t.Run(name, func(t *testing.T) {
			first, second, _ := twoNodes(t)
			second.rbacRereadInterval = time.Hour
			writesSeeds(t, first, tt.leftOut)
			log := listensTo(second)
			startsCatalog(t, second)

			require.Equal(t, tt.stands, auth.InstalledCapabilityCatalog() != nil)
			require.Len(t, log.lines(), 1)
			for _, said := range tt.says {
				require.Contains(t, log.lines()[0], said)
			}
		})
	}
}

// TestAReadThatBeganDuringTheSweep: what it did not find was still to be
// written, although the sweep is through when the read is. The log names a seed
// that the sweep could not write only once a read says so that began after it.
func TestAReadThatBeganDuringTheSweep(t *testing.T) {
	first, second, reads := twoNodes(t)
	writesSeeds(t, first, named("developer"))
	log := listensTo(second)
	reads.failWhile(func() bool { // asked when the read has begun
		second.rbacSeedsSwept.Store(true)
		return false
	})
	for i, says := range []string{"level=INFO", "level=WARN"} {
		require.NoError(t, second.ReloadCapabilityCatalog(context.Background()))
		require.Len(t, log.lines(), i+1)
		require.Contains(t, log.lines()[i], says)
	}
	require.Contains(t, log.lines()[1], conceptRbacRole+":developer")
}

// TestAChangeDuringTheFirstRead: a node is told of changes from before its first
// read on, so that one which came too late for that read has one of its own.
func TestAChangeDuringTheFirstRead(t *testing.T) {
	first, second, reads := twoNodes(t)
	second.rbacRereadInterval = time.Hour
	second.SetEventBus(events.NewBus())
	writesSeeds(t, first, nil)
	var told sync.Once
	reads.failWhile(func() bool {
		told.Do(func() {
			second.EventBus().Publish(events.NewEvent(events.BuildTopicWithConcept(events.TopicGraphNodeCreated, conceptRbacRole), events.KindGraphUpdate, nil))
		})
		return false
	})
	startsCatalog(t, second)
	require.Eventually(t, func() bool { begun, _, _ := reads.counts(); return begun == 2 }, 10*time.Second, 5*time.Millisecond,
		"the change was told while the node read its roles, and they are not read again")
}

// TestEachRoleTheProgramShipsStandsWhereItPutsIt: with its row and without it,
// while the node's own sweep runs and after it. None of the role's names goes to a
// role of the instance's own that asks for them all, and that one stands beside it.
// A row that says the role is retired is what counts.
func TestEachRoleTheProgramShipsStandsWhereItPutsIt(t *testing.T) {
	authtest.RolesDecide(t)
	first, second, _ := twoNodes(t)
	ctx := context.Background()
	writesSeeds(t, first, nil)
	stands := func(t *testing.T, names []string, rank int) {
		t.Helper()
		for _, name := range names {
			require.Equal(t, rank, auth.RoleRank(auth.Role(name)), name)
			require.Equal(t, rank, second.rankLadder(ctx).rankOf(name), "%s, on the ladder the rules of the records use", name)
		}
	}
	for _, def := range first.seeds.All() {
		if def.UseConcept != "role" {
			continue
		}
		t.Run(def.Name, func(t *testing.T) {
			names := append([]string{def.Name}, def.Body.fields["aliases"].stringsV...)
			rank := int(def.Body.fields["rank"].intV)
			ownRole(t, first, "lead", 299, names...)
			answers := func(written bool) {
				t.Helper()
				for _, swept := range []bool{false, true} {
					second.rbacSeedsSwept.Store(swept)
					second.rbacCatalog.Store(nil)
					auth.SetCapabilityCatalog(nil)
					stands(t, names, rank)
					require.NoError(t, second.ReloadCapabilityCatalog(ctx))
					require.NotNil(t, auth.InstalledCapabilityCatalog())
					require.Equal(t, written, len(second.rbacCatalog.Load().unwrittenRoles) == 0)
					stands(t, names, rank)
					stands(t, []string{"lead"}, 299)
				}
			}
			answers(true)
			_, err := first.database().ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE id = ?`, conceptRbacRole+":"+def.Name)
			require.NoError(t, err)
			answers(false)

			runServerMutation(t, systemActorContext(ctx), first, "createRole", map[string]any{
				"slug": def.Name, "name": def.Name, "rank": rank, "aliases": names[1:], "predefined": true, "active": false})
			for _, swept := range []bool{false, true} {
				second.rbacSeedsSwept.Store(swept)
				require.NoError(t, second.ReloadCapabilityCatalog(ctx))
				stands(t, names, 0)
			}
			require.NoError(t, first.seedMaterializer.materializeGlobal(ctx, def))
		})
	}
}

// TestTheReadAfterTheSweepIsTriedAgain: the first reads after the node's own
// sweep fail, and the node still comes to every role and every right.
func TestTheReadAfterTheSweepIsTriedAgain(t *testing.T) {
	_, second, reads, goOn := midSweep(t, named("admin", "cap-admin-create-group"))
	second.rbacRereadInterval = 20 * time.Millisecond
	left := 3
	reads.failWhile(func() bool {
		if !second.rbacSeedsSwept.Load() || left == 0 {
			return false
		}
		left--
		return true
	})
	startsCatalog(t, second)
	goOn()
	require.NoError(t, second.SeedMaterializer().Start(context.Background()))
	require.Eventually(t, func() bool { _, failed, _ := reads.counts(); return failed == 3 }, 10*time.Second, 5*time.Millisecond,
		"a read that failed is not tried again")
	answersFromAllRows(t, second)
}

// TestAChangeANodeDoesNotHearOf: what one node changes is in force at another
// that no event reaches, within the time a node lets pass between two reads:
// a right taken away, a role's rank, and a role that is new. What it keeps of
// earlier reads of the two kinds goes with it.
func TestAChangeANodeDoesNotHearOf(t *testing.T) {
	authtest.RolesDecide(t)
	first, second, _ := twoNodes(t)
	second.rbacRereadInterval = 50 * time.Millisecond
	writesSeeds(t, first, nil)
	ownRole(t, first, "lead", 150)
	startsCatalog(t, second)

	mayMakeGroups := func() bool { return holds(auth.RoleAdmin, "create", "group") }
	shown := func() int {
		res, err := second.Execute(clusterOwnerCtx("replica-owner"), `query capabilitiesForRole(roleSlug: "admin")`)
		require.NoError(t, err)
		return len(MaterializeRows(res))
	}
	rolesShown := func() string {
		res, err := second.Execute(clusterOwnerCtx("replica-owner"), `query activeRoles()`)
		require.NoError(t, err)
		var of []string
		for _, row := range MaterializeRows(res) {
			if slug := stringFromAny(row["slug"]); strings.Contains(slug, "lead") {
				of = append(of, fmt.Sprint(slug, " ", row["rank"]))
			}
		}
		slices.Sort(of)
		return strings.Join(of, ", ")
	}
	require.True(t, mayMakeGroups())
	require.Equal(t, 150, auth.RoleRank("lead"))
	require.Equal(t, "lead 150", rolesShown())
	before := shown()
	require.Positive(t, before)

	theInstance := systemActorContext(context.Background())
	runServerMutation(t, theInstance, first, "createCapability", map[string]any{
		"capabilityId": "cap-admin-create-group", "roleSlug": "admin", "verb": "create", "resourceType": "group", "predefined": true, "active": false,
	})
	runServerMutation(t, theInstance, first, "createRole", map[string]any{"slug": "lead", "name": "lead", "rank": 90})
	ownRole(t, first, "helper-lead", 120)

	require.Eventually(t, func() bool { return !mayMakeGroups() }, 10*time.Second, 5*time.Millisecond,
		"a right that was taken away is still in force at a node that did not hear of it")
	require.Eventually(t, func() bool { return auth.RoleRank("lead") == 90 && auth.RoleRank("helper-lead") == 120 }, 10*time.Second, 5*time.Millisecond,
		"the node still ranks the roles as they were")
	require.Eventually(t, func() bool { return shown() == before-1 }, 10*time.Second, 5*time.Millisecond,
		"the node still shows the right that was taken away")
	require.Eventually(t, func() bool { return rolesShown() == "helper-lead 120, lead 90" }, 10*time.Second, 5*time.Millisecond,
		"the node still shows the roles as they were")
}

// readLimits notes how long each statement of a read of the roles may take.
type readLimits struct {
	mu   sync.Mutex
	left []time.Duration
}

func (l *readLimits) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if readsRoles(q) || readsCapabilities(q) {
		left := time.Duration(math.MaxInt64)
		if ends, limited := ctx.Deadline(); limited {
			left = time.Until(ends)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.left = append(l.left, left)
	}
	return ctx
}

func (*readLimits) AfterQuery(context.Context, *bun.QueryEvent) {}

// TestHowSoonAChangeNobodyToldOfIsInForce: within a minute, also when the read
// that would have found it gets no answer, because every read ends.
func TestHowSoonAChangeNobodyToldOfIsInForce(t *testing.T) {
	require.Less(t, 2*rbacCatalogRereadInterval+rbacCatalogReloadSettle+rbacCatalogReadLimit, time.Minute)

	first, second, reads := twoNodes(t)
	writesSeeds(t, first, nil)
	limits := &readLimits{}
	second.database().AddQueryHook(limits)
	second.rbacRereadInterval = 10 * time.Millisecond
	startsCatalog(t, second)
	reads.after(t, 2)
	limits.mu.Lock()
	defer limits.mu.Unlock()
	require.GreaterOrEqual(t, len(limits.left), 4)
	require.LessOrEqual(t, slices.Max(limits.left), 10*time.Second)
}

// TestTheLogSaysOnceThatTheRolesCannotBeRead: a node that reads its roles again
// and again says something when it can no longer read them, and when it can
// again, and nothing in between or while nothing has changed.
func TestTheLogSaysOnceThatTheRolesCannotBeRead(t *testing.T) {
	authtest.RolesDecide(t)
	first, second, reads := twoNodes(t)
	second.rbacRereadInterval = 10 * time.Millisecond
	writesSeeds(t, first, nil)
	log := listensTo(second)

	startsCatalog(t, second)
	require.NoError(t, second.SeedMaterializer().Start(context.Background()))
	reads.after(t, 4)
	require.Len(t, log.lines(), 1, "the line at the start, and none while nothing has changed")
	require.Contains(t, log.lines()[0], "mode=rows")

	var away atomic.Bool
	away.Store(true)
	reads.failWhile(away.Load)
	reads.after(t, 5)
	require.Len(t, log.lines(), 2, "one line for a database that is away, however long")
	for _, said := range []string{"level=WARN", "reason=unreadable", "last good"} {
		require.Contains(t, log.lines()[1], said)
	}
	require.Equal(t, 200, auth.RoleRank(auth.RoleAdmin), "the last good catalog goes on answering")
	require.Equal(t, 400, auth.RoleRank(auth.RoleOwner))

	away.Store(false)
	reads.after(t, 4)
	require.Len(t, log.lines(), 3, "one line when it is back")
	require.Contains(t, log.lines()[2], "level=INFO")

	stopping, stop := context.WithCancel(context.Background())
	stop()
	require.Error(t, second.ReloadCapabilityCatalog(stopping))
	require.Len(t, log.lines(), 3, "a node that is stopping says nothing about the roles")
}

// TestASeedThatCannotBeWritten: it keeps nothing from being used. A role among
// them stands where the program puts it, under every name it has, a right among
// them is held as the program ships it, and the log says once which ones they are.
func TestASeedThatCannotBeWritten(t *testing.T) {
	authtest.RolesDecide(t)
	first, second, reads := twoNodes(t)
	second.rbacRereadInterval = 20 * time.Millisecond
	ownRole(t, first, "lead", 299, "reader")
	fails := func(id string) []BeforeWriteHook {
		return []BeforeWriteHook{{Name: "broken", On: "write", Apply: func(ctx context.Context, _ map[string]any) error {
			if BareShortId(BeforeWriteRowID(ctx)) == id {
				return errors.New("this row cannot be written")
			}
			return nil
		}}}
	}
	second.SetBeforeWriteHookSource("broken", map[string][]BeforeWriteHook{
		conceptRbacRole: fails("viewer"), conceptRbacCapability: fails("cap-admin-create-group"),
	})
	log := listensTo(second)
	startsCatalog(t, second)
	require.NoError(t, second.SeedMaterializer().Start(context.Background()))
	require.Eventually(t, func() bool { return auth.InstalledCapabilityCatalog() != nil }, 10*time.Second, 5*time.Millisecond,
		"one role that cannot be written keeps every other from being used")

	answers := func() {
		t.Helper()
		require.Equal(t, 299, auth.RoleRank("lead"))
		require.Equal(t, 50, auth.RoleRank("viewer"))
		require.Equal(t, 50, auth.RoleRank(auth.RoleReader), "a role of the instance's own took the other name of a role the program ships")
		require.True(t, holds("lead", "read", "data"))
		require.True(t, holds(auth.RoleReader, "read", "data"), "the rights of the role have their rows")
		require.True(t, holds(auth.RoleAdmin, "update", "group"))
		require.True(t, holds(auth.RoleAdmin, "create", "group"), "a right with no row counts as the program ships it")
	}
	answers()

	reads.after(t, 4)
	require.True(t, second.rbacCatalog.Load().swept, "the rows were read after the sweep")
	answers()
	require.Len(t, log.lines(), 2, "the line at the start, and one that says which seeds have no row")
	for _, said := range []string{"level=WARN", "mode=rows", conceptRbacRole + ":viewer", conceptRbacCapability + ":cap-admin-create-group"} {
		require.Contains(t, log.lines()[1], said)
	}

	// Another node writes them, and this one does not hear of it.
	writesSeeds(t, first, nil)
	answersFromAllRows(t, second)
	reads.after(t, 2)
	said := log.lines()
	require.Contains(t, said[len(said)-1], "level=INFO", "the log says when each of them has its row")
	reads.after(t, 4)
	require.Equal(t, said, log.lines())
}

// TestAProgramThatShipsMore: a node of a new program finds the rows of the one
// before it, which shipped a right less, or a role with all its rights. The
// instance's own roles, a role that was retired and a right that was taken away are
// answered from the first moment as the rows have them, and what is new as the
// program ships it, before the node's own sweep has written it and after.
func TestAProgramThatShipsMore(t *testing.T) {
	authtest.RolesDecide(t)
	aRole := func(slug string) func(*SeedDefinition) bool {
		return func(def *SeedDefinition) bool {
			return def.UseConcept == "role" && def.Name == slug || def.UseConcept == "capability" && def.Body.fields["roleSlug"].str == slug
		}
	}
	for name, isNew := range map[string]func(*SeedDefinition) bool{"a right": named("cap-admin-create-group"), "a role": aRole("viewer")} {
		t.Run(name, func(t *testing.T) {
			first, second, _ := twoNodes(t)
			second.rbacRereadInterval = time.Hour
			rights := theOwnersRights(t, second.seeds)
			writesSeeds(t, first, isNew)
			theInstance := systemActorContext(context.Background())
			ownRole(t, first, "lead", 150)
			ownRole(t, first, "was-lead", 160)
			runServerMutation(t, theInstance, first, "createRole", map[string]any{"slug": "was-lead", "name": "was-lead", "rank": 160, "active": false})
			runServerMutation(t, theInstance, first, "createCapability", map[string]any{
				"capabilityId": "cap-admin-delete-principal", "roleSlug": "admin", "verb": "delete", "resourceType": "principal", "predefined": true, "active": false,
			})
			startsCatalog(t, second)
			answers := func() {
				t.Helper()
				require.True(t, holds("lead", "read", "data"), "a role of the instance's own")
				require.Equal(t, 150, auth.RoleRank("lead"))
				require.False(t, holds("was-lead", "read", "data"), "a role that was retired")
				require.Zero(t, auth.RoleRank("was-lead"))
				require.False(t, holds(auth.RoleAdmin, "delete", "principal"), "a right that was taken away")
				require.True(t, holds("user", "create", "data"), "a name that the built-in table has no rights for")
				for right := range rights {
					require.True(t, holds(auth.RoleOwner, right.Verb, right.Resource), "the owner, %s on %s", right.Verb, right.Resource)
				}
				require.True(t, holds(auth.RoleAdmin, "create", "group"))
				require.True(t, holds("viewer", "read", "data"))
				require.Equal(t, 50, auth.RoleRank("viewer"))
				require.Equal(t, 50, auth.RoleRank(auth.RoleReader))
			}
			answers()
			require.NoError(t, second.SeedMaterializer().Start(context.Background()))
			answersFromAllRows(t, second)
			answers()
		})
	}
}

// TestTheLadderBeforeACatalogStands: until a node has a catalog it ranks people
// by the rows it finds, and a role of the instance's own does not stand in for
// one the program ships that is still to be written.
func TestTheLadderBeforeACatalogStands(t *testing.T) {
	first, second, _ := twoNodes(t)
	writesSeeds(t, first, named("user", "viewer"))
	ownRole(t, first, "lead", 299, "writer", "reader", "user", "viewer")

	ladder := second.rankLadder(context.Background())
	for slug, rank := range map[string]int{"owner": 400, "developer": 300, "admin": 200, "user": 100, "writer": 100, "viewer": 50, "reader": 50, "lead": 299} {
		require.Equal(t, rank, ladder.rankOf(slug), slug)
	}
}

// TestNoTwoReadsOfTheRolesRunAtOnce: the start, an event, a node's own second
// look and whoever asks for one by hand read one after the other, so that no
// older reading is put over a newer one.
func TestNoTwoReadsOfTheRolesRunAtOnce(t *testing.T) {
	first, second, reads := twoNodes(t)
	second.rbacRereadInterval = 5 * time.Millisecond
	writesSeeds(t, first, nil)
	startsCatalog(t, second)

	var asked sync.WaitGroup
	for range 8 {
		asked.Add(1)
		go func() {
			defer asked.Done()
			for range 20 {
				_ = second.ReloadCapabilityCatalog(context.Background())
			}
		}()
	}
	asked.Wait()
	reads.after(t, 3)
	begun, _, most := reads.counts()
	require.Greater(t, begun, 160)
	require.Equal(t, 1, most)
}
