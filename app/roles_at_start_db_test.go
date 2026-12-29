package app

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/memql"
)

// THE ROLES A STARTED NODE ANSWERS BY.
//
// An API node starts on a database in which another node has written half of the
// roles and rights the program ships, and hears of nothing the other one writes,
// then or later. It is asked over the routes a client has, at moments the test
// holds still: while half of them are there, when its own sweep of the seeds has
// found them all, while somebody has a role it cannot read, and after a right
// was taken away.

// roleReads stands between a node and its database.
type roleReads struct {
	// sweep is closed when the node's sweep of the seeds may look for the first
	// role or right, and waiting counts the looks that came before.
	sweep   chan struct{}
	waiting atomic.Int64
	// away is set while the node cannot read its roles, and failed counts the
	// reads that fail for it.
	away   atomic.Bool
	failed atomic.Int64
}

// goAway keeps the node from reading its roles, and comes back when a read has
// failed. One read runs at a time, so none that began before is under way then.
func (r *roleReads) goAway(t *testing.T) {
	t.Helper()
	before := r.failed.Load()
	r.away.Store(true)
	require.Eventually(t, func() bool { return r.failed.Load() > before }, patient, time.Millisecond, "the node does not read its roles again")
}

func (r *roleReads) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if strings.Contains(q.Query, "'"+roleKind+":") || strings.Contains(q.Query, "'"+rightKind+":") {
		select {
		case <-r.sweep:
		default:
			r.waiting.Add(1)
			<-r.sweep
		}
	}
	if r.away.Load() && strings.Contains(q.Query, "WHERE (concept = '"+roleKind+"') ORDER BY") {
		r.failed.Add(1)
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*roleReads) AfterQuery(context.Context, *bun.QueryEvent) {}

// noRole fails, while it is set, whatever is asked about the row of one role or
// right, and so the look and the write of a seed.
type noRole struct{ atomic.Bool }

func (r *noRole) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if r.Load() && (strings.Contains(q.Query, "'"+roleKind+":") || strings.Contains(q.Query, "'"+rightKind+":")) {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*noRole) AfterQuery(context.Context, *bun.QueryEvent) {}

// writesRoles has a node write the roles and the rights the program ships, but
// for those left out, each by the id of its row.
func writesRoles(t *testing.T, node *memql.MemQLEngine, leftOut ...string) {
	t.Helper()
	hooks := map[string][]memql.BeforeWriteHook{}
	for _, kind := range []string{roleKind, rightKind} {
		hooks[kind] = []memql.BeforeWriteHook{{Name: "left out", On: "write", Apply: func(ctx context.Context, _ map[string]any) error {
			row := kind + ":" + memql.BareShortId(memql.BeforeWriteRowID(ctx))
			if slices.ContainsFunc(leftOut, func(part string) bool { return strings.HasPrefix(row, part) }) {
				return errors.New("this one is written later")
			}
			return nil
		}}}
	}
	node.SetBeforeWriteHookSource("left out", hooks)
	seeds := memql.NewSeedMaterializer(node, node.Seeds())
	require.NoError(t, seeds.Start(context.Background()))
	require.NoError(t, seeds.Stop(context.Background()))
}

func TestTheRolesAStartedNodeAnswersBy(t *testing.T) {
	rolesDecide(t)
	keepProcessState(t)
	auth.SetCapabilityCatalog(nil) // as in a process that has just begun
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	cluster := apiNodeEnv(t, "a node that starts while another one writes the roles")

	reads := &roleReads{sweep: make(chan struct{})}
	goesOn := func() {
		select {
		case <-reads.sweep:
		default:
			close(reads.sweep)
		}
	}
	// The other node is an engine on the same rows that has not started. So the
	// roles this process answers by are the API node's alone.
	var other *memql.MemQLEngine
	app, log := runNode(t, ctx, "API", func(logger *slog.Logger, version string, overrides Overrides) *App {
		a := buildAPINode(logger, version, overrides)
		a.engine.Logger = logger
		a.engine.SetCapabilityCatalogRereadInterval(100 * time.Millisecond)
		a.BunDB().AddQueryHook(reads)
		other, _ = testEngineAndDB(t)
		writesRoles(t, other, roleKind+":owner", roleKind+":developer", roleKind+":viewer", rightKind+":cap-owner-")
		return a
	})
	t.Cleanup(goesOn)

	n := &ruleNode{cluster: cluster, log: log, replica: connectedTo(t, app)}
	n.owner, n.developer, n.admin = n.someone(t, "owner"), n.someone(t, "developer"), n.someone(t, "admin")
	n.writer, n.reader = n.someone(t, "writer"), n.someone(t, "reader")

	ownersAndDevelopers := func(t *testing.T) {
		t.Helper()
		rename := rendered("builtin", "setUserDisplayName", map[string]any{"userId": n.developer.user, "displayName": "Renamed"})
		for _, got := range n.owner.everyRoute(t, rename) {
			assert.Empty(t, got.refused, "%s: the owner renames the developer", got.route)
		}
		for _, got := range n.admin.everyRoute(t, rename) {
			assert.Contains(t, got.refused, "not one your role may act on", "%s: an administrator renames the developer", got.route)
		}
	}

	half := map[string]map[string]bool{}
	t.Run("half of them are written", func(t *testing.T) {
		for _, says := range []string{"mode=rows", "roles=2 "} {
			require.Contains(t, log.lastWith("rbac catalog"), says)
		}
		for _, p := range n.everyone() {
			half[p.role] = p.rights(t)
		}
		ownersAndDevelopers(t)
		require.Eventually(t, func() bool { return reads.waiting.Load() > 0 }, patient, time.Millisecond, "the node's own sweep does not come to the roles")
	})

	t.Run("its own sweep finds them all", func(t *testing.T) {
		writesRoles(t, other)
		written := n.versionsOf(t, roleKind) + n.versionsOf(t, rightKind)
		goesOn()
		require.NoError(t, app.engine.SeedMaterializer().Start(ctx)) // returns when the sweep the node began is through
		require.Equal(t, written, n.versionsOf(t, roleKind)+n.versionsOf(t, rightKind), "the node wrote a role or a right itself, and so was told of one")

		rows := n.rightsInTheRows(t)
		require.Len(t, rows, 5)
		for _, p := range n.everyone() {
			slug := map[string]string{"writer": "user", "reader": "viewer"}[p.role]
			if slug == "" {
				slug = p.role
			}
			assert.Eventually(t, func() bool { return assert.ObjectsAreEqual(rows[slug], p.rights(t)) }, patient, 50*time.Millisecond)
			assert.Equal(t, rows[slug], p.rights(t), "what the node lets the %s do, and the rows", p.role)
			assert.Equal(t, rows[slug], half[p.role], "what it let the %s do while half of the rows were there", p.role)
		}
		ownersAndDevelopers(t)
	})

	t.Run("somebody has a role it has not read", func(t *testing.T) {
		// Two people with a place in the primary account, and a team there.
		lead, colleague := n.person(t, "writer"), n.person(t, "writer")
		waitForStartupRow(t, ctx, n.db, "v1:identity:group", "acct-self")
		revision := replyOf(t, n.owner.overHTTP(t, `builtin accountAccess(accountId: "self")`))["revision"]
		require.Empty(t, n.owner.overHTTP(t, rendered("builtin", "accountAccessUpdate", map[string]any{
			"accountId": "self", "revision": revision, "operation": "members", "userIds": []string{lead, colleague}, "role": "member"})).refused)
		team := replyOf(t, n.owner.overHTTP(t, `builtin groupCreate(name: "Team", accountId: "self")`))["groupId"]
		require.NotEmpty(t, team)

		defer reads.away.Store(false)
		reads.goAway(t)
		testMutation(t, other, standingWriter(), "createRole", map[string]any{"slug": "lead", "name": "Lead", "rank": 120, "aliases": []string{}})
		n.change(t, lead, map[string]any{"role": "lead"})
		n.change(t, colleague, map[string]any{"role": "lead"})
		refusals := func(p *rulePerson, person string) (session, group, role string) {
			t.Helper()
			signedIn := n.signIn(t, n.cluster, person)
			session = p.overHTTP(t, rendered("builtin", "revokeUserSession", map[string]any{"sessionId": signedIn.sid})).refused
			group = p.overTheStream(t, rendered("builtin", "groupMemberAdd", map[string]any{"groupId": team, "userId": person})).refused
			did := p.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: &memqlv1.IdentityAdminMsg{
				Request: &memqlv1.IdentityAdminMsg_SetUserRole{SetUserRole: &memqlv1.SetUserRoleRequest{UserId: person, Role: "writer"}}}}}).GetIdentityAdminResult()
			if !did.GetOk() {
				role = n.reason(t, did.GetErrorId(), "a change of the role")
			}
			return session, group, role
		}

		session, group, role := refusals(n.admin, lead)
		assert.Contains(t, session, "not one your role may act on")
		assert.Contains(t, group, "you can manage only roles below your own")
		assert.Contains(t, role, "you do not outrank that person")
		session, group, role = refusals(n.owner, colleague)
		assert.Empty(t, session+group+role, "the owner acts on everybody")

		reads.away.Store(false)
		require.Eventually(t, func() bool {
			return n.admin.overHTTP(t, rendered("builtin", "setUserDisplayName", map[string]any{"userId": lead, "displayName": "Renamed"})).refused == ""
		}, patient, 50*time.Millisecond, "the node does not come to know the role")
		session, group, role = refusals(n.admin, lead)
		assert.Empty(t, session+group+role, "an administrator is above a lead")
	})

	t.Run("a right was taken away", func(t *testing.T) {
		rename := rendered("builtin", "setUserDisplayName", map[string]any{"userId": n.reader.user, "displayName": "Renamed"})
		for _, got := range n.admin.everyRoute(t, rename) {
			require.Empty(t, got.refused, got.route)
		}
		testMutation(t, other, standingWriter(), "createCapability", map[string]any{
			"capabilityId": "cap-admin-update-principal", "roleSlug": "admin", "verb": "update", "resourceType": "principal", "predefined": true, "active": false})
		require.Eventually(t, func() bool { return !n.admin.rights(t)["update principal"] }, patient, 50*time.Millisecond,
			"a right that was taken away is still in force")
		for _, got := range n.admin.everyRoute(t, rename) {
			assert.Contains(t, got.refused, "capability", got.route)
		}
	})
}

// TestANodeWritesWhatItCouldNotAtItsStart: not one role or right can be written while
// it starts. It starts all the same, and answers by the built-in table. Once they can
// be written the node writes them, without another start and without anybody telling
// it, and answers by the rows.
func TestANodeWritesWhatItCouldNotAtItsStart(t *testing.T) {
	rolesDecide(t)
	keepProcessState(t)
	auth.SetCapabilityCatalog(nil) // as in a process that has just begun
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	cluster := apiNodeEnv(t, "a node that cannot write its roles while it starts")
	none := &noRole{}
	none.Store(true)
	app, log := startNodeLogging(t, ctx, "API", func(logger *slog.Logger, version string, overrides Overrides) *App {
		a := buildAPINode(logger, version, overrides)
		a.engine.Logger = logger
		a.BunDB().AddQueryHook(none)
		return a
	})
	n := &ruleNode{cluster: cluster, log: log, replica: connectedTo(t, app)}
	admin := n.someone(t, "admin")
	require.NotEmpty(t, admin.rights(t))
	require.Contains(t, log.lastWith("rbac catalog"), "mode=mirror")
	require.Eventually(t, func() bool {
		return strings.Contains(log.lastWith("not everything could be done"), "seed cap-admin-create-group: ")
	}, patient, 10*time.Millisecond, "the log does not say what the sweep has left")
	require.Zero(t, n.versionsOf(t, roleKind)+n.versionsOf(t, rightKind))

	none.Store(false)
	// The first try comes after 5 s, and the one after it 10 s later.
	require.Eventually(t, func() bool { return log.lastWith("what was left is done") != "" }, 3*patient, 10*time.Millisecond, "the node does not try again")
	written := 0
	for _, seed := range app.engine.Seeds().All() {
		if seed.UseConcept == "role" || seed.UseConcept == "capability" {
			written++
		}
	}
	require.EqualValues(t, written, n.versionsOf(t, roleKind)+n.versionsOf(t, rightKind), "every role and every right, once")
	require.Eventually(t, func() bool { return strings.Contains(log.lastWith("rbac catalog"), "mode=rows") }, patient, 10*time.Millisecond, "the node does not read what it wrote")
	require.Equal(t, n.rightsInTheRows(t)["admin"], admin.rights(t), "what the node lets an administrator do, and the rows")
}

// rightsInTheRows is what the rows let each role do.
func (n *ruleNode) rightsInTheRows(t *testing.T) map[string]map[string]bool {
	t.Helper()
	rows := map[string]map[string]bool{}
	for _, row := range n.stored(t, rightKind) {
		slug := row["roleSlug"].(string)
		if rows[slug] == nil {
			rows[slug] = map[string]bool{}
		}
		rows[slug][row["verb"].(string)+" "+row["resourceType"].(string)] = true
	}
	return rows
}

// rights is what the node says a person may do, by their own list of it.
func (p *rulePerson) rights(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	entries, _ := replyOf(t, p.overHTTP(t, `builtin effectiveCapabilitiesForActor()`))["entries"].([]any)
	for _, entry := range entries {
		if entry, _ := entry.(map[string]any); entry["effect"] == "allow" {
			out[entry["verb"].(string)+" "+entry["resource"].(string)] = true
		}
	}
	return out
}
