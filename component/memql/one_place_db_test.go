package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

const placeStamp = "v1:stamps:stamp"

// stampsApp hands out stored rows as a builtin of an app does.
type stampsApp struct {
	rows func() []memorynodes.MemoryNode
}

func (*stampsApp) IntegrationName() string { return "stamps" }

func (s *stampsApp) Capabilities() []IntegrationCapability {
	return []IntegrationCapability{{Name: "show", Handler: func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
		return s.rows(), nil
	}}}
}

// newPlacesApp is newLettersApp with a kind whose rows point at a letter, a query over the
// letters and a builtin that hands out whatever rows the test says.
func newPlacesApp(t *testing.T) (*lettersApp, *stampsApp) {
	t.Helper()
	sharedReadMergeEngine(t) // starts without the kinds, which other tests do not know
	registerPack(t, "stamps", map[string]string{
		"concepts.memql": `use letters.concepts.{ letter }

/// A stamp, which is on a letter and is whose it is.
@rowAuthz(owner="ownerUserId")
@belongsTo(cluster)
concept stamp {
  ownerUserId string
  letterId    string

  @relationship(type="references", field="letterId", target=letter, direction="outgoing")
}
`,
		"queries.memql": `use letters.concepts.{ letter }

/// Every letter.
@unbounded("the letters of a test")
query letter lettersAll { }
`,
		"builtins.memql": `/// Shows rows.
@executor("integration.stamps.show")
builtin stampsShow { }
`})
	a := newLettersApp(t)
	s := &stampsApp{}
	require.NoError(t, a.RegisterIntegration(s))
	return a, s
}

// waysToRead is what somebody sees of the rows of a kind on each way that leads to one.
func waysToRead(t *testing.T, a *lettersApp, s *stampsApp, signIn context.Context, concept string, ids ...string) map[string][]string {
	t.Helper()
	ctx := func() context.Context { return request(a.MemQLEngine, signIn) }
	rows := map[string]memorynodes.MemoryNode{}
	for _, id := range ids {
		row, found, err := authorityRow(context.Background(), a.database(), concept, id)
		require.NoError(t, err)
		require.True(t, found, id)
		rows[id] = row
	}
	ac, _ := auth.AccessFromContext(signIn)
	stream := a.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), signIn))
	s.rows = func() []memorynodes.MemoryNode { return slices.Collect(maps.Values(rows)) }
	seen := map[string][]string{}
	see := func(way string, there map[string]bool) {
		seen[way] = []string{}
		for _, id := range ids {
			if there[id] {
				seen[way] = append(seen[way], id)
			}
		}
	}
	see("the list", idsVisibleTo(t, a.MemQLEngine, ctx(), rawRead(concept)))
	if concept == actionLetter {
		see("the query", idsVisibleTo(t, a.MemQLEngine, ctx(), `query lettersAll()`))
	}
	byID, shown, live := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for id, row := range rows {
		byID[id] = idsVisibleTo(t, a.MemQLEngine, ctx(), fmt.Sprintf(`concept==%q && id==%q`, concept, concept+":"+id))[id]
		live[id] = AdmitSubscriptionRow(stream, ac, row.Concept, row.ID, row.Payload) == SubscriptionAdmit
	}
	res, err := a.Execute(ctx(), `builtin stampsShow()`)
	require.NoError(t, err)
	for _, row := range MaterializeRows(res) {
		shown[BareShortId(stringFromAny(row["id"]))] = true
	}
	see("by id", byID)
	see("a builtin's answer", shown)
	see("a live update", live)
	return seen
}

func assertSees(t *testing.T, who string, seen map[string][]string, want ...string) {
	t.Helper()
	for way, ids := range seen {
		assert.ElementsMatch(t, want, ids, "%s, %s", who, way)
	}
}

// signInsOf is everybody's sign-in, taken while they were on the team, and then "stranger"
// is suspended.
func signInsOf(t *testing.T, a *lettersApp, people ...string) map[string]context.Context {
	t.Helper()
	all := map[string]context.Context{}
	for _, person := range append(people, "stranger") {
		all[person] = signedInOn(t, a.MemQLEngine, person)
	}
	changePerson(t, a.MemQLEngine, "stranger", `{active: false, suspendedAt: "2026-01-01T00:00:00Z"}`)
	return all
}

func TestARecordOfAnAppIsReadByWhoeverHasTheApp(t *testing.T) {
	a, s := newPlacesApp(t)
	e := a.MemQLEngine
	setTick(t, e, "bare", "parcels/see", true)
	for id, account := range map[string]string{"here": "self", "elsewhere": "client"} {
		seedRowIn(t, e, actionLetter, id, "ownerUserId", userRef("client-owner"), account, map[string]any{"text": "x"})
	}
	want := map[string][]string{
		"primary-owner": {"here", "elsewhere"},
		"manager":       {"here"},
		"member":        {"here"},
		"bare":          {}, // has another app
		"stranger":      {}, // is nobody's place
	}
	signIns := signInsOf(t, a, "primary-owner", "manager", "member", "bare")
	for person, signIn := range signIns {
		assertSees(t, person, waysToRead(t, a, s, signIn, actionLetter, "here", "elsewhere"), want[person]...)
		// Along a relationship, from a row that is their own.
		for _, letter := range []string{"here", "elsewhere"} {
			stamp := person + "-" + letter
			seedAuthorityFixture(t, e, placeStamp, stamp, map[string]any{"ownerUserId": userRef(person), "letterId": actionLetter + ":" + letter})
			along := idsVisibleTo(t, e, request(e, signIn), fmt.Sprintf(`withDepth(concept==%q && id==%q, 1)`, placeStamp, placeStamp+":"+stamp))
			assert.Equal(t, slices.Contains(want[person], letter), along[letter], "%s, along a relationship: %s", person, letter)
		}
	}
	badge, err := signInOn(t, e, "primary-owner", map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "manager"})
	require.NoError(t, err)
	assertSees(t, "the Owner's badge", waysToRead(t, a, s, badge, actionLetter, "here", "elsewhere"))

	// The Manager is asked for the right of the app as a member is.
	subject := auth.Subject{Role: auth.RoleManager, UserId: "manager"}
	ctx := request(e, signIns["manager"])
	require.True(t, auth.CapableFor(ctx, subject, auth.VerbRead, "app:letters"))
	auth.UnregisterPermissions("letters")
	auth.RegisterPermissions("letters", auth.Own, auth.Permission{ID: "see", Says: "see", For: auth.ForOwner, Money: auth.NotMoney,
		Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:letters"}}})
	assertSees(t, "a Manager without the app", waysToRead(t, a, s, signIns["manager"], actionLetter, "here", "elsewhere"))
	assertSees(t, "the Owner", waysToRead(t, a, s, signIns["primary-owner"], actionLetter, "here", "elsewhere"), "here", "elsewhere")
}

// underPermissions is what the older ways of saying who may do what answer.
const underPermissions = "under the person's permissions"

func TestAManagerDoesWhatTheFloorAdminOpens(t *testing.T) {
	a, _ := newPlacesApp(t)
	e := a.MemQLEngine
	seedAuthorityFixture(t, e, "v1:identity:accessRequest", "asks", map[string]any{"email": "asks@example.test", "status": "pending"})
	seedAuthorityFixture(t, e, conceptRbacGrant, "old", map[string]any{"subjectKind": "user", "subjectId": "member", "verb": "read", "resourceType": "app:letters", "effect": "allow", "active": true})
	seedAuthorityFixture(t, e, "v1:cluster:node", "machine", map[string]any{"deploymentId": "one", "health": "healthy", "nodeType": "worker"})
	for _, call := range []string{
		`query accessRequestById(requestId: "v1:identity:accessRequest:asks")`,
		`query pendingAccessRequests()`,
		`query groupsForUser(userId: "v1:identity:user:member")`,
		`query grantsForSubject(subjectKind: "user", subjectId: "member")`,
		`query grantsForResource(resourceType: "app:letters")`,
		`query grantById(grantId: "v1:rbac:grant:old")`,
		`query clusterNodes()`,
		`query nodesForDeployment(deploymentId: "one")`,
		`query nodesNotInDeployment(deploymentId: "two")`,
		`query staleClusterNodes()`,
	} {
		assert.NotEmpty(t, idsVisibleTo(t, e, a.as(t, "manager"), call), "%s", call)
	}
	for _, call := range []string{`query userCount()`, `query clusterNodeTypes()`, `query clusterSpawnEvents()`, `query existingCluster()`} {
		assert.NoError(t, a.runs(a.as(t, "manager"), "%s", call), "%s", call)
		assert.Error(t, a.runs(a.as(t, "ticked"), "%s", call), "%s", call)
	}
	changes := []string{
		`mutation updateClientAccount(accountId: "%s", name: "Changed")`,
		`mutation configureAccountDomains(accountId: "%s", domains: ["example.test"], defaultDomain: "example.test")`,
		`mutation archiveClientAccount(accountId: "%s")`,
	}
	before := placementWrites(t, e)
	for _, account := range []string{"client", "self"} {
		for i, change := range changes {
			if i == 0 && account == "self" {
				continue // TestAManagerNamesTheOrganization
			}
			err := a.runs(a.as(t, "manager"), change, account)
			assert.ErrorContains(t, err, "no longer done here", change)
		}
	}
	for person, answer := range map[string]string{"manager": "no longer done here", "primary-owner": "no longer done here"} {
		assert.ErrorContains(t, a.runs(a.as(t, person), `mutation createClientAccount(accountId: "made", name: "Made")`), answer, person)
	}
	// Nor is a row of them written in any other way.
	for concept, payload := range map[string]string{
		conceptIdentityGroup:           `{"name":"G","kind":"custom","status":"active","ownerUserId":""}`,
		conceptIdentityGroupMembership: `{"groupId":"acct-self","userId":"bare","origin":"added","status":"active","ownerUserId":""}`,
		conceptAccount:                 `{"name":"A","status":"active","domainStatus":"unverified"}`,
		"v1:rbac:role":                 `{"slug":"s","name":"S","rank":5,"predefined":false,"active":true}`,
	} {
		for _, id := range []string{"new", "self", "acct-self", "acct-self-member"} {
			assert.ErrorIs(t, a.runs(a.as(t, "manager"), `insert(%q, id=%q, payload=%s)`, concept, id, payload), ErrUnderPermissions, "%s %s", concept, id)
			borrowed := request(e, auth.ContextWithUserActor(context.Background(), "manager"))
			assert.ErrorIs(t, a.runs(auth.ContextWithInternalOrigin(borrowed), `insert(%q, id=%q, payload=%s)`, concept, id, payload), ErrUnderPermissions, "%s %s", concept, id)
		}
	}
	assert.Equal(t, before, placementWrites(t, e), "nothing was written")

	// What is there stays the Owner's to change.
	require.NoError(t, a.runs(a.as(t, "primary-owner"), changes[0], "client"))
	assert.Equal(t, "Changed", a.stored(t, conceptAccount, "client")["name"])
	// One that was archived comes back by a write over its row, which no mutation names.
	require.NoError(t, a.runs(a.as(t, "primary-owner"), changes[2], "client"))
	require.Equal(t, "archived", a.stored(t, conceptAccount, "client")["status"])
	restore := `insert("` + conceptAccount + `", id="%s", payload={"status":"active"})`
	assert.ErrorIs(t, a.runs(a.as(t, "manager"), restore, "client"), ErrUnderPermissions)
	require.NoError(t, a.runs(a.as(t, "primary-owner"), restore, "client"))
	assert.Equal(t, "active", a.stored(t, conceptAccount, "client")["status"])
	assert.ErrorIs(t, a.runs(a.as(t, "primary-owner"), `insert(%q, id="never-was", payload={"name":"A","status":"active","domainStatus":"unverified"})`, conceptAccount), ErrUnderPermissions)
	assert.Nil(t, a.stored(t, conceptAccount, "never-was"))
}

// A MANAGER CHANGES THE ORGANIZATION'S NAME, and nothing else that its record says, in their own
// session. Every other account is the Owner's.
func TestAManagerNamesTheOrganization(t *testing.T) {
	a, _ := newPlacesApp(t)
	e := a.MemQLEngine
	const renames = `mutation updateClientAccount(accountId: %q, name: %q)`
	for i, id := range []string{"self", conceptAccount + ":self"} {
		before, name := a.stored(t, conceptAccount, "self"), fmt.Sprintf("Name %d", i)
		require.NoError(t, a.runs(a.as(t, "manager"), renames, id, name), id)
		after := a.stored(t, conceptAccount, "self")
		assert.Equal(t, name, after["name"], id)
		for _, row := range []map[string]any{before, after} {
			delete(row, "name")
			delete(row, "configuredAt")
			row["ownerUserId"] = BareShortId(stringFromAny(row["ownerUserId"])) // it is stored by its whole name
		}
		assert.Equal(t, before, after, "the rest of the record stays")
	}

	for person, role := range map[string]auth.Role{"primary-owner": auth.RoleOwner, "manager": auth.RoleManager, "bare": auth.RoleMember} {
		_, offered := a.DiscoverableFunction(request(e, discoveryPerson(person, role, "self")), "updateClientAccount")
		assert.Equal(t, person != "bare", offered, "%s is offered it", person)
	}

	before := placementWrites(t, e)
	refused := func(what string, ctx context.Context, statement string, args ...any) {
		t.Helper()
		assert.Error(t, a.runs(ctx, statement, args...), what)
	}
	for _, more := range []string{`domain: "a.example"`, `domain: ""`, `primaryContactName: "A"`, `primaryContactEmail: "a@example.test"`,
		`notes: "A"`, `joinOnDomain: true`, `memqlDomain: "memql.a.example"`} {
		refused(more, a.as(t, "manager"), `mutation updateClientAccount(accountId: "self", name: "Another", %s)`, more)
		refused(more, a.as(t, "manager"), `mutation updateClientAccount(accountId: "self", %s)`, more)
	}
	refused("no name", a.as(t, "manager"), `mutation updateClientAccount(accountId: "self")`)
	for _, field := range []string{`"name":"Another"`, `"name":"Another","status":"archived"`, `"ownerUserId":"v1:identity:user:manager"`, `"allowedApps":["letters"]`, `"separateOwnership":true`} {
		refused("a bare write of "+field, a.as(t, "manager"), `insert(%q, id="self", payload={%s})`, conceptAccount, field)
	}
	refused("the server's own mutation", a.as(t, "manager"), `mutation configureClusterAccount(name: "Another", ownerUserId: "manager")`)
	refused("another account", a.as(t, "manager"), renames, "client", "Another")
	refused("no account", a.as(t, "manager"), renames, "never-was", "Another")

	manager := func(limits map[string]any) context.Context {
		signIn, err := signInOn(t, e, "manager", limits)
		require.NoError(t, err)
		return request(e, signIn)
	}
	assistant := auth.ContextWithAssistantSession(manager(map[string]any{"class": "assistant"}), auth.AssistantCaller{UserID: userRef("manager"), SessionID: "connection", Label: "helper", Account: "self"})
	inTheirName := request(e, auth.ContextWithUserActor(context.Background(), "manager"))
	for who, ctx := range map[string]context.Context{
		"a member": a.as(t, "bare"), "a member with every tick": a.as(t, "ticked"),
		"a Manager's badge": request(e, badgeSignIn(t, e, "manager")), "the Owner's badge": request(e, badgeSignIn(t, e, "primary-owner")),
		"an agent provider": assistant, "a program": manager(map[string]any{"class": auth.ForwardedClassAppSession}),
		"a token of theirs":        manager(map[string]any{"pat_id": "one"}),
		"the server in their name": inTheirName, "and with its own authority": auth.ContextWithInternalOrigin(inTheirName),
	} {
		refused(who, ctx, renames, "self", "Another")
	}
	assert.ErrorContains(t, a.runs(assistant, renames, "self", "Another"), auth.PersonSessionRequired, "a Manager is told to come themselves")
	assert.Equal(t, before, placementWrites(t, e), "nothing was written")

	require.NoError(t, a.runs(a.as(t, "primary-owner"), `mutation updateClientAccount(accountId: "self", name: "The Owner's", notes: "Kept")`))
	assert.Equal(t, "Kept", a.stored(t, conceptAccount, "self")["notes"])

	// What the Owner changes while a Manager's name is on its way stays.
	e.beforeWriteHooks = map[string][]BeforeWriteHook{conceptAccount: {{Name: "meanwhile", On: "update", Apply: func(context.Context, map[string]any) error {
		e.beforeWriteHooks = nil
		return a.runs(a.as(t, "primary-owner"), `mutation updateClientAccount(accountId: "self", notes: "Newer")`)
	}}}}
	t.Cleanup(func() { e.beforeWriteHooks = nil })
	require.NoError(t, a.runs(a.as(t, "manager"), renames, "self", "Late"))
	assert.Equal(t, "Newer", a.stored(t, conceptAccount, "self")["notes"])
	assert.Equal(t, "Late", a.stored(t, conceptAccount, "self")["name"])
}

func TestAManagerIsNoSecondOwner(t *testing.T) {
	a, s := newPlacesApp(t)
	e := a.MemQLEngine
	seedAuthorityFixture(t, e, actionNote, "personal", map[string]any{"ownerUserId": userRef("member"), "text": "x"})
	seedRowIn(t, e, actionBoard, "board", "ownerUserId", userRef("member"), "self", map[string]any{"text": "x"})
	seedRowIn(t, e, actionBoard, "their-board", "ownerUserId", userRef("manager"), "self", map[string]any{"text": "x"})
	seedRowIn(t, e, actionLetter, "theirs-elsewhere", "ownerUserId", userRef("manager"), "client", map[string]any{"text": "x"})
	signIn := signedInOn(t, e, "manager")
	assertSees(t, "a personal record", waysToRead(t, a, s, signIn, actionNote, "personal"))
	assertSees(t, "a record of no app", waysToRead(t, a, s, signIn, actionBoard, "board", "their-board"), "their-board")
	assertSees(t, "a record of another account", waysToRead(t, a, s, signIn, actionLetter, "theirs-elsewhere"))
	assertSees(t, "another account", waysToRead(t, a, s, signIn, conceptAccount, "client"))
	assertSees(t, "the group of another account", waysToRead(t, a, s, signIn, conceptIdentityGroup, "acct-client"))
	assertSees(t, "the people of another account", waysToRead(t, a, s, signIn, conceptIdentityGroupMembership, "acct-client-member"))

	owner := signedInOn(t, e, "primary-owner")
	assertSees(t, "the Owner", waysToRead(t, a, s, owner, conceptAccount, "client"), "client")
	assertSees(t, "the Owner", waysToRead(t, a, s, owner, conceptIdentityGroup, "acct-client"), "acct-client")
	assertSees(t, "the Owner", waysToRead(t, a, s, owner, conceptIdentityGroupMembership, "acct-client-member"), "acct-client-member")

	// Rank shows nobody the rows of whoever stands below them, but the Owner.
	seedRowIn(t, e, conceptAccount, "looked-after", "ownerUserId", userRef("member"), "", map[string]any{"name": "x", "status": "active"})
	assertSees(t, "an account of a member", waysToRead(t, a, s, signIn, conceptAccount, "looked-after"))
	assert.False(t, e.rankScopeFor(request(e, signIn)).admitsRead("member"))
	assert.True(t, e.rankScopeFor(request(e, signIn)).admitsRead("manager"))
	assert.True(t, e.rankScopeFor(request(e, owner)).admitsRead("member"))

	// Personal fields of other people are the Owner's to read without a query that opens them.
	ctx := contextWithRowAuthzBinding(request(e, signIn), "")
	assert.False(t, rowAuthzIsOwnerOrAdmin(ctx))
	assert.False(t, rowAuthzIsOwnerOrAdmin(auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: "manager", Role: auth.RoleAdmin})))
	assert.True(t, rowAuthzIsOwnerOrAdmin(request(e, owner)))
	assert.False(t, e.MayManageClientAccount(request(e, signIn), "client"))
	assert.False(t, e.MayAccessAccountContent(request(e, signIn), "client"))
	_, err := hierarchyCallOn(t, e, request(e, signIn), "accountAccess", map[string]any{"accountId": "client"})
	assert.Error(t, err, "who is in another account")
}

// hierarchyCallOn calls one of the builtins of account access on a request.
func hierarchyCallOn(t *testing.T, e *MemQLEngine, ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	t.Helper()
	text := ""
	for _, key := range slices.Sorted(maps.Keys(args)) {
		raw, err := json.Marshal(args[key])
		require.NoError(t, err)
		if text != "" {
			text += ", "
		}
		text += key + ": " + string(raw)
	}
	res, err := e.Execute(ctx, fmt.Sprintf("builtin %s(%s)", name, text))
	if err != nil {
		return nil, err
	}
	rows := MaterializeRows(res)
	require.Len(t, rows, 1)
	return rows[0], nil
}

func TestTakingSomebodyOutEndsTheirPlace(t *testing.T) {
	a, _ := newPlacesApp(t)
	e := a.MemQLEngine
	seedAuthorityFixture(t, e, conceptAccount, "self", map[string]any{"name": "Primary", "status": "active", "domainStatus": "unverified", "ownerUserId": userRef("primary-owner"), "accessRevision": "one"})
	before := placementWrites(t, e)
	for _, account := range []string{"self", "client"} {
		revision := accountRevisionOf(t, e, account)
		for _, change := range []map[string]any{
			{"operation": "members", "userIds": []string{"manager"}, "remove": true},
			{"operation": "members", "userIds": []string{"bare"}, "role": "admin"},
			{"operation": "createGroup", "name": "G"},
			{"operation": "transfer", "userId": "member"},
			{"operation": "apps", "apps": []string{"app:letters"}},
			{"operation": "leave", "groupId": "acct-" + account},
		} {
			change["accountId"], change["revision"] = account, revision
			for _, person := range []string{"primary-owner", "manager", "client-owner"} {
				_, err := hierarchyCallOn(t, e, a.as(t, person), "accountAccessUpdate", change)
				assert.ErrorContains(t, err, underPermissions, "%s: %v", person, change)
			}
		}
	}
	assert.Equal(t, before, placementWrites(t, e), "nothing was written")

	installsTheStoredCatalog(t, e)
	// Nor does any other builtin of the older ways reach its handler.
	for executor := range olderWays {
		assert.True(t, authorityOperations[executor], "%s changes who may do what", executor)
		_, err := e.evaluateBuiltinFunctionExpression(a.as(t, "primary-owner"), &BuiltinFunctionExpression{Executor: executor}, 1)
		assert.ErrorIs(t, err, ErrUnderPermissions, executor)
	}

	// Where places do not decide, whoever is taken out does not come back as a Manager.
	undo := auth.SetPlacesDecide(false)
	defer undo()
	_, err := accessChange(t, e, "primary-owner", auth.RoleOwner, "self", map[string]any{"operation": "members", "userIds": []string{"manager"}, "remove": true})
	undo()
	require.NoError(t, err)
	assert.NotContains(t, a.stored(t, conceptIdentityUser, "manager"), "place")
	standing, err := e.StandingOf(context.Background(), "manager")
	require.NoError(t, err)
	assert.Equal(t, auth.PlaceNone, standing.Place)
}

// So it is where the two owner roles are separate, and a change in the organization leaves the
// role on the instance alone.
func TestTakingSomebodyOutEndsTheirPlaceWithSeparateOwners(t *testing.T) {
	a, _ := newPlacesApp(t)
	e := a.MemQLEngine
	seedAuthorityFixture(t, e, conceptAccount, "self", map[string]any{"name": "Primary", "status": "active", "domainStatus": "unverified", "ownerUserId": userRef("primary-owner"), "separateOwnership": true, "accessRevision": "one"})
	defer auth.SetPlacesDecide(false)()
	installsTheStoredCatalog(t, e)
	require.Contains(t, a.stored(t, conceptIdentityUser, "manager"), "place")
	_, err := accessChange(t, e, "primary-owner", auth.RoleOwner, "self", map[string]any{"operation": "members", "userIds": []string{"manager"}, "remove": true})
	require.NoError(t, err)
	assert.NotContains(t, a.stored(t, conceptIdentityUser, "manager"), "place")
	assert.Equal(t, "viewer", a.stored(t, conceptIdentityUser, "manager")["role"])
}

// installsTheStoredCatalog is the roles as they are stored, in force until the test ends.
func installsTheStoredCatalog(t *testing.T, e *MemQLEngine) {
	t.Helper()
	kept, installed := e.rbacCatalog.Load(), auth.InstalledCapabilityCatalog()
	t.Cleanup(func() { e.rbacCatalog.Store(kept); auth.SetCapabilityCatalog(installed) })
	loaded, err := e.loadRbacCatalog(context.Background())
	require.NoError(t, err)
	e.rbacCatalog.Store(loaded)
	auth.SetCapabilityCatalog(loaded)
}

func TestOldRecordsGiveAndTakeNothing(t *testing.T) {
	a, s := newPlacesApp(t)
	e := a.MemQLEngine
	for _, person := range []string{"second-owner", "client-member", "allowed", "titled"} {
		seedPrincipal(t, e, person, auth.Role("viewer"))
	}
	member := func(group, person, account, role string) {
		seedAuthorityFixture(t, e, conceptIdentityGroupMembership, group+"-"+person, map[string]any{"groupId": conceptIdentityGroup + ":" + group, "userId": userRef(person), "accountId": conceptAccount + ":" + account,
			"ownerUserId": "", "origin": "added", "status": "active", "organizationRole": role, "addedBy": "primary-owner", "clientApprovedBy": "primary-owner"})
	}
	group := func(id, account string) {
		seedAuthorityFixture(t, e, conceptIdentityGroup, id, map[string]any{"name": id, "kind": "custom", "status": "active", "ownerUserId": "", "accountId": conceptAccount + ":" + account})
	}
	grant := func(id, kind, subject, effect, verb, resource string) {
		seedAuthorityFixture(t, e, conceptRbacGrant, id, map[string]any{"subjectKind": kind, "subjectId": subject, "verb": verb, "resourceType": resource, "effect": effect, "active": true})
	}
	seedAuthorityFixture(t, e, conceptAccount, "self", map[string]any{"name": "Primary", "status": "active", "domainStatus": "unverified",
		"ownerUserId": userRef("second-owner"), "separateOwnership": true, "allowedApps": []string{"app:letters", "app:parcels"}, "accessRevision": "one"})
	member("acct-self", "second-owner", "self", "developer")
	member("acct-client", "client-member", "client", "admin")
	group("givers", "self")
	group("takers", "self")
	member("givers", "allowed", "self", "")
	for _, person := range []string{"member", "primary-owner"} {
		member("takers", person, "self", "")
		grant("by-name-"+person, "user", person, "deny", "read", "app:letters")
		grant("by-name-data-"+person, "user", person, "deny", "read", auth.ResourceData)
	}
	grant("gives", "group", "givers", "allow", "read", "app:letters")
	grant("takes", "group", "takers", "deny", "execute", "app:letters/write")
	seedAuthorityFixture(t, e, "v1:rbac:role", "everything", map[string]any{"slug": "everything", "name": "Everything", "rank": 900, "predefined": false, "active": true})
	for i, right := range []auth.VerbResource{{Verb: "read", Resource: "app:letters"}, {Verb: "execute", Resource: "app:letters/write"}, {Verb: "create", Resource: "data"}, {Verb: "update", Resource: "principal"}} {
		seedAuthorityFixture(t, e, "v1:rbac:capability", fmt.Sprintf("everything-%d", i), map[string]any{"roleSlug": "everything", "verb": right.Verb, "resourceType": right.Resource, "effect": "allow", "predefined": false, "active": true})
	}
	seedPrincipal(t, e, "titled", auth.Role("everything"))
	installsTheStoredCatalog(t, e)

	for id, account := range map[string]string{"here": "self", "elsewhere": "client"} {
		seedRowIn(t, e, actionLetter, id, "ownerUserId", userRef("ticked"), account, map[string]any{"text": "x"})
	}
	asked := []auth.VerbResource{{Verb: "read", Resource: "app:letters"}, {Verb: "execute", Resource: "app:letters/write"}, {Verb: "read", Resource: "data"},
		{Verb: "create", Resource: "data"}, {Verb: "update", Resource: "principal"}, {Verb: "read", Resource: "app:accounts"}, {Verb: "read", Resource: "app:users"}, {Verb: "read", Resource: "group"}}
	gets := func(person string) string {
		ctx := a.as(t, person)
		answer := map[string]any{"default": e.CallAccount(ctx), "manages": e.MayManageClientAccount(ctx, "client"), "works here": e.worksHere(ctx)}
		for _, account := range []string{"", "self", "client"} {
			for _, right := range asked {
				answer[account+" "+right.Verb+" "+right.Resource] = e.OrganizationCapable(ctx, account, right.Verb, right.Resource)
			}
		}
		grant := e.ResolveAccessGrant(ctx)
		answer["accounts"], answer["every"], answer["staff"], answer["groups"] = grant.AccountIDs, grant.EveryAccount, grant.PrimaryStaff, len(grant.Groups)
		accounts, err := e.PersonAccounts(ctx, person)
		require.NoError(t, err)
		answer["in"] = len(accounts)
		answer["sees"] = waysToRead(t, a, s, signedInOn(t, e, person), actionLetter, "here", "elsewhere")
		said, err := json.Marshal(answer)
		require.NoError(t, err)
		return string(said)
	}
	nothing := gets("bare")
	assert.Contains(t, nothing, `"self read data":true`)
	assert.Contains(t, nothing, `"self read app:letters":false`)
	for _, person := range []string{"second-owner", "allowed", "titled"} {
		assert.JSONEq(t, nothing, gets(person), person)
	}
	for _, person := range []string{"client-owner", "client-member"} { // of another account alone
		outside := gets(person)
		assert.NotContains(t, outside, `":true`, person)
		assert.Contains(t, outside, `"in":0`, person)
	}
	for _, account := range []string{"self", "client"} {
		for _, right := range asked {
			assert.True(t, e.OrganizationCapable(a.as(t, "primary-owner"), account, right.Verb, right.Resource), "the Owner in %s: %v", account, right)
		}
	}
	assertSees(t, "the Owner", waysToRead(t, a, s, signedInOn(t, e, "primary-owner"), actionLetter, "here", "elsewhere"), "here", "elsewhere")
	assertSees(t, "a member whom old records deny", waysToRead(t, a, s, signedInOn(t, e, "member"), actionLetter, "here", "elsewhere"), "here")
	require.NoError(t, a.runs(a.as(t, "member"), `mutation writeLetter(id: "still", text: "x")`))
	require.NoError(t, a.makes(a.as(t, "primary-owner"), "jotLetter", "the-owners"))
	state, err := loadAccountAccess(context.Background(), e.database(), "self")
	require.NoError(t, err)
	assert.False(t, state.split())
	assert.False(t, state.mayInvite("client-owner", auth.AccountViewer))
	assert.True(t, state.mayInvite("manager", auth.AccountViewer))
	elsewhere, err := loadAccountAccess(context.Background(), e.database(), "client")
	require.NoError(t, err)
	assert.False(t, elsewhere.mayInvite("client-owner", auth.AccountViewer), "nobody is invited to another account")
	assert.False(t, issuerMayPlace(elsewhere, "primary-owner"))
	assert.Equal(t, "primary-owner", state.owner())
}

func TestWorkInAPersonsNameWritesInTheOrganization(t *testing.T) {
	a := newLettersApp(t)
	work := func(person string) context.Context {
		return request(a.MemQLEngine, auth.ContextWithUserActor(context.Background(), person))
	}
	assert.True(t, a.OrganizationCapable(work("member"), "self", auth.VerbCreate, auth.ResourceData))
	assert.False(t, a.OrganizationCapable(work("member"), "client", auth.VerbCreate, auth.ResourceData))
	require.NoError(t, a.makes(work("member"), "jotLetter", "made"))
	assert.Equal(t, "self", BareShortId(stringFromAny(a.stored(t, actionLetter, "made")["accountId"])))
	require.ErrorContains(t, a.makes(work("bare"), "jotLetter", "not-made"), notYours)

	// One request may do the work of several people, each with what is theirs.
	seedRowIn(t, a.MemQLEngine, actionLetter, "elsewhere", "ownerUserId", userRef("ticked"), "client", map[string]any{"text": "x"})
	ctx := contextWithRankScopeMemo(contextWithAccountScopeMemo(work("primary-owner"), a.MemQLEngine), a.MemQLEngine)
	assert.True(t, idsVisibleTo(t, a.MemQLEngine, ctx, rawRead(actionLetter))["elsewhere"], "the Owner's")
	assert.True(t, accountScopeFromContext(ctx).everyAccount)
	assert.True(t, rankScopeFromContext(ctx).admitsRead("ticked"))
	for person, sees := range map[string]bool{"member": true, "bare": false} {
		seen := idsVisibleTo(t, a.MemQLEngine, auth.ContextWithUserActor(ctx, person), rawRead(actionLetter))
		assert.False(t, seen["elsewhere"], person)
		assert.Equal(t, sees, seen["made"], person)
		assert.False(t, accountScopeFromContext(auth.ContextWithUserActor(ctx, person)).everyAccount, person)
		assert.False(t, rankScopeFromContext(auth.ContextWithUserActor(ctx, person)).admitsRead("ticked"), person)
	}
}

// What a row of another account began is that account's, and the person whose name it runs in
// reaches the account's rows only where the server marked its work for one.
func TestWorkForARowOfAnotherAccountIsFiledThere(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	stated := auth.ContextWithCallAccount(context.Background(), "client")
	filed := func(ctx context.Context, id string) string {
		t.Helper()
		require.NoError(t, a.runs(ctx, `mutation writeSlip(id: %q, text: "x")`, id))
		return BareShortId(stringFromAny(a.stored(t, actionSlip, id)["accountId"]))
	}
	work := func(ctx context.Context, person string) context.Context {
		return request(e, auth.ContextWithUserActor(ctx, person))
	}
	assert.Equal(t, "client", filed(work(stated, "member"), "of-client"))
	assert.Equal(t, "self", filed(work(context.Background(), "member"), "of-nobody"))
	assert.Error(t, a.runs(work(stated, "bare"), `mutation writeSlip(id: "without-the-tick", text: "x")`))
	assert.Nil(t, a.stored(t, actionSlip, "without-the-tick"))
	assert.False(t, e.OrganizationCapable(work(stated, "member"), "third", auth.VerbCreate, auth.ResourceData), "that account alone")

	// Not a person's own request, and not what a badge began.
	assert.Equal(t, "self", filed(auth.ContextWithCallAccount(a.as(t, "member"), "client"), "their-own"))
	badge, err := signInOn(t, e, "member", map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "member"})
	require.NoError(t, err)
	begun := work(auth.ContextWithCallAccount(badge, "client"), "member")
	assert.Equal(t, "self", e.CallAccount(begun))
	assert.NotEqual(t, placeScopeKeyOf(work(stated, "member")), placeScopeKeyOf(begun), "a scope that is kept for one is not the other's")
	assert.False(t, e.OrganizationCapable(begun, "client", auth.VerbRead, auth.ResourceData))

	reads := func(ctx context.Context) bool { return idsVisibleTo(t, e, ctx, rawRead(actionSlip))["of-client"] }
	one := contextWithAccountScopeMemo(work(stated, "member"), e)
	marked := auth.ContextWithUnattendedAccount(one, "client")
	assert.True(t, reads(marked), "work that is marked for the account")
	assert.False(t, reads(one), "work that only began there")
	assert.False(t, reads(auth.ContextWithUnattendedAccount(a.as(t, "member"), "client")), "their own request")
	assert.False(t, reads(auth.ContextWithUnattendedAccount(begun, "client")), "what a badge began")
	assert.True(t, accountScopeFromContext(marked).admits("client"))
	assert.False(t, accountScopeFromContext(one).admits("client"))
	require.NoError(t, a.runs(marked, `mutation changeslip(id: "of-client", text: "y")`))

	// A row is placed in accounts that are all the writer's to place it in.
	member := a.as(t, "member")
	assert.NoError(t, e.refuseOutsideOrganization(member, []string{"self"}, true))
	assert.Error(t, e.refuseOutsideOrganization(member, []string{"self", "client"}, true))
	assert.NoError(t, e.refuseOutsideOrganization(member, []string{"self", "client"}, false))
	assert.Error(t, e.refuseOutsideOrganization(member, []string{"client"}, false))
}

// An answer that is kept for work with the mark is not the one for work without it, of a kind
// too whose rule names no account.
func TestAKeptAnswerSaysWhichAccountTheWorkIsMarkedFor(t *testing.T) {
	for _, markedFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("marked first: %t", markedFirst), func(t *testing.T) {
			a := newLettersApp(t)
			e := a.MemQLEngine
			require.Empty(t, organizationApp(actionDraft))
			seedRowIn(t, e, actionDraft, "in-client", "ownerUserId", userRef("member"), "client", map[string]any{"text": "x"})
			hits := e.cache.Stats().Hits
			for i, marked := range []bool{markedFirst, !markedFirst, markedFirst, !markedFirst} {
				ctx := request(e, auth.ContextWithUserActor(context.Background(), userRef("member")))
				if marked {
					ctx = auth.ContextWithUnattendedAccount(ctx, "client")
				}
				rows, refused := answered(e, ContextWithRootsOnlyRead(ctx), "query everyDraft()")
				require.False(t, refused, "%v", rows)
				assert.Equal(t, marked, len(rows) == 1, "read %d, marked %t: %v", i, marked, rows)
			}
			assert.Equal(t, 2, int(e.cache.Stats().Hits-hits), "each was kept, and given to its own")
		})
	}
}

// Which account an older row is of, their owner's rows say as they always did. It is written
// for good.
func TestOlderRowsAreFiledAsTheyWere(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	seedPrincipal(t, e, "in-client", auth.Role("viewer"))
	placeStaff(t, e, "client", "in-client", auth.AccountMember)
	changePerson(t, e, "in-client", `{place: "manager"}`)
	installsTheStoredCatalog(t, e)
	people := []string{"primary-owner", "developer-a", "client-owner", "in-client", "member", "stranger", "nobody"}
	said := func() map[string]string {
		all := map[string]string{}
		for _, person := range people {
			account, unplaced, err := e.accountOfUser(context.Background(), person)
			require.NoError(t, err)
			may, resolved, err := e.placeableAccountsOfUser(context.Background(), person, []string{"self", "client"})
			require.NoError(t, err)
			all[person] = fmt.Sprint(account, unplaced, may, resolved)
		}
		return all
	}
	with := said()
	undo := auth.SetPlacesDecide(false)
	without := said()
	undo()
	assert.Equal(t, without, with)
	assert.Contains(t, with["in-client"], "client")
	assert.NotContains(t, with["in-client"], "self")
}

func TestTheAssignmentFilesTheSameWithPlaces(t *testing.T) {
	mountCatalogKinds(t)
	engine, db, _ := readMergeTestEngine(t)
	f := newAssignmentFixture(t, engine, db, t.Name())
	placesDecide(t, engine)
	resetAssignmentProgress(t, db)
	runAssignmentUntilSettled(t, engine, db, forceFullPasses(t, db).Add(-time.Hour))
	f.assertAssigned(t, db)
}

// Where places decide the Owner alone hands on, and there is no organization to hand on apart.
func TestWhoeverIsNamedAsOwnerHandsNothingOn(t *testing.T) {
	e, _ := ownerFixture(t, "")
	ctx := context.Background()
	handOn(t, e, "organization", "operator", "recipient")
	staff := stringFromAny(storedVersionOf(t, e, conceptIdentityUser, "staff")["primaryEmail"])
	_, err := e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "invite", Scope: "organization", Email: staff, Subject: "staff", Digest: "earlier"})
	require.NoError(t, err)
	placesDecide(t, e)
	offered := func(person string) []OwnershipOffer {
		var offers []OwnershipOffer
		_, err := e.ownership(ctx, OwnershipRequest{Actor: person}, false, &offers)
		require.NoError(t, err)
		return offers
	}
	assert.Empty(t, offered("recipient"))
	for _, asks := range []OwnershipRequest{
		{Actor: "staff", Action: "accept", Digest: "earlier"},
		{Actor: "recipient", Action: "read"},
		{Actor: "recipient", Action: "cancel"},
		{Actor: "recipient", Action: "invite", Scope: "organization", Email: staff, Subject: "staff", Digest: "a"},
		{Actor: "recipient", Action: "invite", Scope: "instance", Email: staff, Subject: "staff", Digest: "b"},
		{Actor: "operator", Action: "invite", Scope: "organization", Email: staff, Subject: "staff", Digest: "c"},
	} {
		_, err := e.Ownership(ctx, asks)
		assert.ErrorIs(t, err, errOwnership, "%s: %s %s", asks.Actor, asks.Action, asks.Scope)
	}
	for _, offer := range offered("operator") {
		assert.NotEqual(t, "organization", offer.Scope)
	}
}

// An event of a kind outside the boundary asks who its reader is once for a window, and not at
// all where nothing goes by it.
func TestALiveUpdateReadsNoPlaceForEachEvent(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	seedAuthorityFixture(t, e, actionNote, "theirs", map[string]any{"ownerUserId": userRef("bare"), "text": "x"})
	seedRowIn(t, e, actionBoard, "shared", "ownerUserId", userRef("bare"), "self", map[string]any{"text": "x"})
	for _, person := range []string{"member", "manager", "primary-owner"} {
		signIn := signedInOn(t, e, person)
		reader, _ := auth.AccessFromContext(signIn)
		for concept, id := range map[string]string{actionNote: "theirs", actionBoard: "shared"} {
			require.False(t, HasOrganizationBoundary(concept))
			row, found, err := authorityRow(context.Background(), e.database(), concept, id)
			require.NoError(t, err)
			require.True(t, found)
			reads := &streamReads{}
			e.database().AddQueryHook(reads)
			stream := e.SubscriptionRankContext(auth.CarryOwnSession(context.WithValue(context.Background(), streamReadsKey{}, reads), signIn))
			windowBegan(t, stream, longAgo())
			for range 50 {
				AdmitSubscriptionRow(stream, reader, row.Concept, row.ID, row.Payload)
				windowBegan(t, stream, time.Now())
			}
			assert.LessOrEqual(t, reads.n.Load(), int64(1), "%s: 50 events of %s", person, concept)
		}
	}
}

// An invitation from before to another account, or to a group, is over, and so is one that
// says no role in the account it is for. One that does is good while its inviter may.
func TestAnInvitationToAnotherAccountIsOver(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	reads := teamRole(t, e, "primary-owner", "Reads", "letters/see")
	for id, c := range map[string]struct {
		over map[string]any
		good bool
	}{
		"to-self":           {map[string]any{"accountId": "self", "accountRole": nil, "groupIds": []string{"acct-self"}}, false},
		"to-nothing":        {map[string]any{"accountId": nil, "accountRole": nil, "groupIds": []string{}}, false},
		"to-self-as-role":   {map[string]any{"accountId": "self", "groupIds": []string{"acct-self"}, "inviterId": userRef("primary-owner"), "roleIds": []string{reads}}, true},
		"without-a-role":    {map[string]any{"accountId": "self", "groupIds": []string{"acct-self"}, "inviterId": userRef("primary-owner")}, false},
		"to-client":         {map[string]any{"accountRole": nil}, false},
		"to-clients-group":  {map[string]any{"accountId": nil, "accountRole": nil}, false},
		"to-a-group":        {map[string]any{"accountId": "self", "accountRole": nil, "groupIds": []string{"acct-self", "team"}}, false},
		"to-client-as-role": {nil, false},
	} {
		over := maps.Clone(pendingInvitation)
		maps.Copy(over, c.over)
		seedAcceptedInvitation(t, e, id, "client", auth.AccountViewer, "client-owner", "new", over)
		err := e.AccountInvitationAcceptable(context.Background(), id)
		if c.good {
			assert.NoError(t, err, id)
		} else {
			assert.ErrorIs(t, err, ErrAccountInvitationLapsed, id)
		}
	}
}

func TestAMemberNeedsNoMembership(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	seedPrincipal(t, e, "unfiled", auth.Role("viewer"))
	setTick(t, e, "unfiled", "letters/see", true)
	setTick(t, e, "unfiled", "letters/write", true)
	require.Nil(t, a.stored(t, conceptIdentityGroupMembership, "acct-self-unfiled"))
	ctx := a.as(t, "unfiled")
	require.NoError(t, a.runs(ctx, `mutation writeLetter(id: "one", text: "x")`))
	assert.True(t, idsVisibleTo(t, e, a.as(t, "unfiled"), rawRead(actionLetter))["one"])
	assert.True(t, e.worksHere(a.as(t, "unfiled")))
	assert.Equal(t, "self", e.CallAccount(a.as(t, "unfiled")))
	accounts, err := e.PersonAccounts(a.as(t, "unfiled"), "unfiled")
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	assert.Equal(t, "self", accounts[0].AccountID)
	session, err := e.SessionAccountFor(context.Background(), "a-session", "unfiled", "")
	require.NoError(t, err)
	assert.Equal(t, "self", session.Account)
	waiting, err := e.AccountlessPeopleToPlace(a.as(t, "primary-owner"))
	require.NoError(t, err)
	assert.Empty(t, waiting, "nobody waits for an account")
	roster, err := hierarchyCallOn(t, e, a.as(t, "primary-owner"), "accountAccess", map[string]any{"accountId": "self"})
	require.NoError(t, err)
	said, err := json.Marshal(roster["people"])
	require.NoError(t, err)
	for _, person := range []string{"unfiled", "manager", "primary-owner"} {
		assert.Contains(t, string(said), `"id":"`+person+`"`)
	}
	subject, _ := auth.SubjectFromContext(a.as(t, "member"))
	assert.Empty(t, subject.GroupIds, "a group says nothing of them, and none is read")
}
