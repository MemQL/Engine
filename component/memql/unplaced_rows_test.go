package memql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqldsl "github.com/MemQL/Engine/dsl"
	"github.com/stretchr/testify/require"
)

// The rule for rows with no account (unplaced_rows.go), measured without a
// database: which kinds it covers, whom it binds, the one predicate the SQL
// filter and the row gate are to share, and what the row half answers over
// one row. unplaced_rows_db_test.go holds what needs rows: the state read from
// the job's progress, on one replica and on another, and the primary owner.
// Beside the tree's own kinds, the tests read the catalog kinds
// (mountCatalogKinds) for the shapes the tree does not declare, and the rule's
// test domain below (mountUnplacedKinds) for what the catalog does not declare.

// THE RULE'S TEST DOMAIN: two ruled kinds of shapes no catalog kind has, one
// whose tier names an owner field other than ownerUserId (pass) and one that
// names another row of its kind by a relationship a read expands (shelf), and
// the reads and writes of catalog kinds the rule's tests make, in the shapes
// they need: a read pinned to its caller, a read of every row for a cluster
// owner, a read of a kind that declares no tier, a one-row read for the
// server's own work, and a create.
const (
	unplacedKindsDomain = "unplaced"
	unplacedPass        = "v1:unplaced:pass"
	unplacedShelf       = "v1:unplaced:shelf"
)

const unplacedKindsConcepts = `use identity.concepts.{ user }

/// A person's row whose owner field is userId: the owner arm reads the field the tier names.
@rowAuthz(owner="userId")
@belongsTo(account)
concept pass {
  userId    string!
  accountId string

  @relationship(type="parent", field="userId", target=user, direction="outgoing")
}

/// A person's own row the cluster owner reaches as well, under another shelf (parentShelfId), which a read expands to.
@rowAuthz(owner="ownerUserId", clusterOwner)
@belongsTo(account)
concept shelf {
  ownerUserId    string @serverSet
  name           string!
  parentShelfId  string
  accountId      string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", field="parentShelfId", target=shelf, direction="outgoing")
}
`

const unplacedKindsQueries = `use catalog.concepts.{ bin, sheet, comment, entry, offer }

/// The caller's bins: the owner is pinned to the caller.
@actor
query bin ownBins {
  filter   row => row.ownerUserId == actor.userId
  paginate 50
}

/// The caller's sheets, newest first: the owner is pinned to the caller.
@actor
query sheet ownSheets {
  filter   row => row.ownerUserId == actor.userId
  sort     "row.createdAt", "desc"
  paginate 50
}

/// Comments, newest first, optionally those of one text. The kind declares no tier.
query comment commentsByText {
  args {
    text  string
  }
  filter   row => args.text == nil || row.text == args.text
  sort     "row.createdAt", "desc"
  paginate 50
}

/// Every entry, for a cluster owner, optionally of one status.
@actor
query entry allEntries {
  args {
    status  enum("running", "succeeded", "failed")
  }
  filter   row => actor.isClusterOwner == true && (args.status == nil || row.status == args.status)
  sort     "row.createdAt", "desc"
  paginate 200
}

/// One offer by id, for the server's own work: never sent to a client.
@serverOnly
@actor
query offer offerById {
  args {
    rowId  string!
  }
  filter   row => row.id == args.rowId
  paginate 1
}
`

const unplacedKindsMutations = `use catalog.concepts.{ bin }

/// Create a bin for the caller: ownerUserId is stamped from actor.userId.
@actor
mutation bin createBin {
  args {
    binId  string!
    name   string!
  }
  insert {
    accept { name }
    stamp {
      id: args.binId
      ownerUserId: actor.userId
    }
  }
}
`

// mountUnplacedKinds mounts the catalog kinds and the rule's test domain for
// one test, and takes both away when it ends. What reads a kind's declarations
// off the registry sees them at once; an engine serves the domain's reads and
// writes only when it boots after this.
func mountUnplacedKinds(t *testing.T) {
	t.Helper()
	mountCatalogKinds(t)
	before := memorynodes.All()
	memqldsl.RegisterTree(unplacedKindsDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql":  {Data: []byte(unplacedKindsConcepts)},
		"queries.memql":   {Data: []byte(unplacedKindsQueries)},
		"mutations.memql": {Data: []byte(unplacedKindsMutations)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(unplacedKindsDomain)
		memorynodes.ReplaceAll(before)
	})
	_, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips, "a kind of the rule's test domain failed to load")
}

// unplacedTestEngine is an engine with no database and state as its copy of
// the rule's state (nil leaves it unread, as a node is before its first
// refresh).
func unplacedTestEngine(t *testing.T, state *unplacedRowState) *MemQLEngine {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	e := &MemQLEngine{}
	if state != nil {
		e.unplacedRows.Store(state)
	}
	return e
}

// bareActorCtx puts a bare actor on a fresh context.
func bareActorCtx(ac *auth.AccessContext) context.Context {
	return auth.ContextWithAccess(context.Background(), ac)
}

func TestTheRuleCoversEngineManagedKindsTheClusterDoesNotProvide(t *testing.T) {
	mountCatalogKinds(t)
	for concept, why := range map[string]string{
		catalogSheet:           "a root",
		catalogBin:             "a root",
		catalogItem:            "a root",
		catalogEntry:           "follows an item, a root",
		catalogPart:            "follows an entry, which follows an item",
		catalogDispatch:        "follows a group, a stated kind that is not shared",
		"v1:common:attachment": "a root of the tree, its uploader's own",
		catalogAttachment:      "a root that declares no tier",
		catalogComment:         "follows an item, a root, and declares no tier",
		catalogSupplier:        "a root on the cluster-owner tier",
	} {
		if !unplacedRuleConcept(concept) {
			t.Errorf("%s is a kind whose leftovers the rule decides (%s), and unplacedRuleConcept answers false", concept, why)
		}
	}
	for concept, why := range map[string]string{
		catalogCategory:          "shared: its rows with no account are the cluster's for everybody",
		catalogPreset:            "shared, and on the public tier",
		catalogTag:               "follows a role, which is shared",
		catalogListing:           "follows a category, which is shared",
		catalogBookmark:          "the id decides which concept its parent is, row by row",
		catalogBookmarkGrant:     "follows a bookmark, whose parent the id decides",
		catalogBookmarkNotice:    "follows a bookmark grant, which follows a bookmark",
		conceptIdentityGroup:     "stated: an absent account keeps its own meaning",
		"v1:rbac:role":           "stated and shared: a role with no account is a cluster-wide role",
		"v1:identity:invitation": "stated",
		"v1:cluster:node":        "cluster-wide: it has no account",
		"v1:identity:auditEvent": "cluster-wide",
		"v1:nowhere:nothing":     "not a concept",
		"":                       "no concept",
	} {
		if unplacedRuleConcept(concept) {
			t.Errorf("%q is not a kind the rule decides (%s), and unplacedRuleConcept answers true", concept, why)
		}
	}
}

func TestWhoTheRuleBinds(t *testing.T) {
	authtest.RolesDecide(t)
	e := unplacedTestEngine(t, &unplacedRowState{primaryOwner: "po"})
	background := context.Background()

	for name, ctx := range map[string]context.Context{
		"no actor":         background,
		"the system actor": auth.ContextWithSystemActor(background, "x"),
		"a synthetic actor holding the owner role":  bareActorCtx(&auth.AccessContext{UserId: "x", Role: auth.RoleOwner, Synthetic: true}),
		"a connector actor":                         auth.ContextWithConnectorActor(background, "acme"),
		"a connector's name on another role":        bareActorCtx(&auth.AccessContext{UserId: "x", Role: auth.RoleWriter, ConnectorName: "acme"}),
		"the connector role without a name":         bareActorCtx(&auth.AccessContext{UserId: "x", Role: auth.RoleConnector}),
		"the operator credential":                   bareActorCtx(&auth.AccessContext{UserId: auth.OperatorSubject, Role: auth.RoleOwner}),
		"the server's own owner-role actor":         bareActorCtx(&auth.AccessContext{UserId: "system:edge-publish", Role: auth.RoleOwner}),
		"the local development shim":                bareActorCtx(&auth.AccessContext{UserId: auth.LocalDevSubject, Role: auth.RoleOwner}),
		"an actor with no id":                       bareActorCtx(&auth.AccessContext{Role: auth.RoleOwner}),
		"the primary owner's own session":           ownSessionContext(t, background, "po", auth.RoleOwner),
		"work borrowed in the primary owner's name": auth.ContextWithUserActor(background, "po"),
		"the primary owner by their canonical id":   bareActorCtx(&auth.AccessContext{UserId: conceptIdentityUser + ":po", Role: auth.RoleWriter}),
	} {
		require.True(t, e.unplacedReaderExempt(ctx), "%s is the cluster acting for itself or the primary owner, and the rule binds them", name)
	}

	for name, ctx := range map[string]context.Context{
		"another owner-role person in their own session": ownSessionContext(t, background, "po2", auth.RoleOwner),
		"another owner-role person on a bare context":    bareActorCtx(&auth.AccessContext{UserId: "po2", Role: auth.RoleOwner}),
		"a developer":                        ownSessionContext(t, background, "dev", auth.RoleDeveloper),
		"a viewer":                           bareActorCtx(&auth.AccessContext{UserId: "viewer-person", Role: auth.Role("viewer")}),
		"work borrowed in another's name":    auth.ContextWithUserActor(background, "member"),
		"the primary owner's badge":          badgeOn(t, background, "po", auth.RoleOwner, "developer"),
		"the anonymous actor":                auth.ContextWithAnonymousActor(background),
		"the anonymous role without a flag":  bareActorCtx(&auth.AccessContext{UserId: auth.AnonymousUserId, Role: auth.RoleAnonymous}),
		"the anonymous flag on another role": bareActorCtx(&auth.AccessContext{UserId: auth.AnonymousUserId, Role: auth.RoleReader, IsAnonymous: true}),
	} {
		require.False(t, e.unplacedReaderExempt(ctx), "%s is bound by the rule, and it is answered exempt", name)
	}

	// Being the primary owner is the snapshot's word, so a cluster whose
	// primary account names nobody, and a node that has not read the state
	// yet, exempt nobody by that arm. The cluster acting stays exempt.
	for name, engine := range map[string]*MemQLEngine{
		"a snapshot naming no primary owner": unplacedTestEngine(t, &unplacedRowState{}),
		"no snapshot":                        unplacedTestEngine(t, nil),
	} {
		require.False(t, engine.unplacedReaderExempt(ownSessionContext(t, background, "po", auth.RoleOwner)), "%s: po is exempt although nothing names them the primary owner", name)
		require.True(t, engine.unplacedReaderExempt(auth.ContextWithSystemActor(background, "x")), "%s: the cluster acting is bound", name)
	}
}

func TestTheRowHalfAnswersTheStatedVerdicts(t *testing.T) {
	authtest.RolesDecide(t)
	mountCatalogKinds(t)
	vt := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	e := unplacedTestEngine(t, &unplacedRowState{
		verifiedThrough: map[string]time.Time{catalogSheet: vt, catalogAttachment: vt},
		primaryOwner:    "po",
	})
	reader := contextWithAccountScopeMemo(bareActorCtx(&auth.AccessContext{UserId: "u", Role: auth.Role("viewer")}), e)

	accounts := []struct {
		name string
		set  func(map[string]any)
		tied bool
	}{
		{"accountId acme", func(p map[string]any) { p["accountId"] = "acme" }, true},
		{"no accountId", func(map[string]any) {}, false},
		{"accountId empty", func(p map[string]any) { p["accountId"] = "" }, false},
		{"accountId null", func(p map[string]any) { p["accountId"] = nil }, false},
	}
	ages := []struct {
		name  string
		at    time.Time
		fresh bool
	}{
		{"written before the job's last look", vt.Add(-time.Hour), false},
		{"written just before the slack the job reads again", vt.Add(-assignmentLateCommitSlack - time.Second), false},
		{"written within the slack the job reads again", vt.Add(-assignmentLateCommitSlack / 2), true},
		{"written at the job's last look", vt, true},
		{"written after the job's last look", vt.Add(time.Minute), true},
		{"of unknown age", time.Time{}, false},
	}
	owners := []struct {
		name  string
		owner string
		own   bool
	}{
		{"owned by the reader", "u", true},
		{"owned by the reader, canonical", conceptIdentityUser + ":u", true},
		{"owned by somebody else", "other", false},
	}
	for _, concept := range []string{catalogSheet, catalogAttachment} {
		ownerArm := concept == catalogSheet
		for _, account := range accounts {
			for _, age := range ages {
				for _, owner := range owners {
					payload := map[string]any{"ownerUserId": owner.owner}
					account.set(payload)
					raw, err := json.Marshal(payload)
					require.NoError(t, err)
					node := memorynodes.MemoryNode{ID: concept + ":n", Concept: concept, CreatedAt: age.at, Payload: raw}
					// The verdict, written out: a row that records an account is
					// untouched; one the job has not judged yet reads as with no rule;
					// a leftover is its owner's, where the kind names an owner.
					want := account.tied || age.fresh || (ownerArm && owner.own)
					require.Equal(t, want, unplacedRowAllowed(reader, node), "%s, %s, %s, %s", concept, account.name, age.name, owner.name)
				}
			}
		}
	}

	leftover := memorynodes.MemoryNode{ID: catalogSheet + ":n", Concept: catalogSheet, CreatedAt: vt.Add(-time.Hour), Payload: json.RawMessage(`{"ownerUserId":"other"}`)}
	require.False(t, unplacedRowAllowed(reader, leftover), "the leftover the cases below are measured against")
	require.True(t, unplacedRowAllowed(bareActorCtx(&auth.AccessContext{UserId: "u", Role: auth.Role("viewer")}), leftover),
		"with no request memo there is no engine to ask, which is the rule's no state")
	require.True(t, unplacedRowAllowed(contextWithAccountScopeMemo(ownSessionContext(t, context.Background(), "po", auth.RoleOwner), e), leftover),
		"the primary owner")
	require.True(t, unplacedRowAllowed(contextWithAccountScopeMemo(auth.ContextWithSystemActor(context.Background(), "x"), e), leftover),
		"the cluster acting for itself")
	broken := leftover
	broken.Payload = json.RawMessage(`{not json`)
	require.False(t, unplacedRowAllowed(reader, broken), "a leftover whose payload cannot be read is refused")
	unruled := leftover
	unruled.Concept, unruled.ID = catalogPreset, catalogPreset+":n"
	require.True(t, unplacedRowAllowed(reader, unruled), "a kind the rule does not cover")
}

// The walk's branches that no shipped kind reaches, on concepts registered for
// this test alone: a public kind, and chains that end at a parent which places
// no rows in accounts, at a parent nobody registered, and in a loop. Each is
// left alone, as the kinds whose parent the id decides are: the rule takes
// nothing it cannot trace to an account kind's leftover.
func TestTheRuleLeavesAKindWhoseChainReachesNoAccountKind(t *testing.T) {
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	const ns = "v1:unplacedfixture:"
	account := func(parent string) *langparser.BelongsToDecl {
		decl := &langparser.BelongsToDecl{Scope: langparser.BelongsToAccount}
		if parent != "" {
			decl.Via, decl.Parent = "parentId", ns+parent
		}
		return decl
	}
	fixtures := map[string]*memorynodes.Concept{
		"root":              {BelongsTo: account("")},
		"childOfRoot":       {BelongsTo: account("root")},
		"public":            {BelongsTo: account(""), RowAuthz: &langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic, RequiresIdentity: true}},
		"childOfPublic":     {BelongsTo: account("public")},
		"undeclared":        {},
		"childOfUndeclared": {BelongsTo: account("undeclared")},
		"clusterWide":       {BelongsTo: &langparser.BelongsToDecl{Scope: langparser.BelongsToCluster}},
		"childOfCluster":    {BelongsTo: account("clusterWide")},
		"childOfNobody":     {BelongsTo: account("missing")},
		"loopA":             {BelongsTo: account("loopB")},
		"loopB":             {BelongsTo: account("loopA")},
	}
	registered := map[string]*memorynodes.Concept{}
	for name, c := range fixtures {
		c.Name, c.NodeType = ns+name, "fixture"
		registered[ns+name] = c
	}
	before := memorynodes.All()
	memorynodes.MergeAll(registered)
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })

	// Positive controls: the fixtures are read as the shipped kinds are.
	require.True(t, unplacedRuleConcept(ns+"root"), "an engine-managed root")
	require.True(t, unplacedRuleConcept(ns+"childOfRoot"), "a kind following an engine-managed root")
	// A public parent is an engine-managed parent like any other: the walk
	// asks the kind itself whether its rows are everybody's, not its parent.
	require.True(t, unplacedRuleConcept(ns+"childOfPublic"), "a kind following a public engine-managed root")

	for name, why := range map[string]string{
		"public":            "its rows are everybody's by declaration",
		"childOfUndeclared": "its parent declares nothing, so its rows count as cluster-wide",
		"childOfCluster":    "its parent is cluster-wide",
		"childOfNobody":     "its parent is no registered concept",
		"loopA":             "its chain is a loop, which names no account kind",
		"loopB":             "its chain is a loop",
	} {
		require.False(t, unplacedRuleConcept(ns+name), "%s is ruled although %s", name, why)
	}
}

// primaryOwnerFrom answers only for the primary account's own row: the client
// boundary (loadAccountAccess) loads that row and no other, so another
// account's owner is never the primary owner, whatever role they hold.
func TestOnlyThePrimaryAccountNamesThePrimaryOwner(t *testing.T) {
	row := func(id string, payload map[string]any) memorynodes.MemoryNode {
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		return memorynodes.MemoryNode{ID: id, Payload: raw}
	}
	users := map[string]memorynodes.MemoryNode{"po": row(conceptIdentityUser+":po", map[string]any{"role": "owner", "active": true})}
	named := map[string]any{"ownerUserId": "po", "status": "active"}

	require.Equal(t, "po", primaryOwnerFrom(row(conceptAccount+":self", named), users), "positive control: the primary account")
	require.Equal(t, "po", primaryOwnerFrom(row("self", named), users), "the primary account by its bare id")
	require.Empty(t, primaryOwnerFrom(row(conceptAccount+":client", named), users), "a client account's owner is not the primary owner")
	require.Empty(t, primaryOwnerFrom(memorynodes.MemoryNode{}, users), "no row")
}

// THE READ PATH, without a database: where the node is AND-ed, which
// kind of node it is, the fold, and the cache term.

// unplacedNodeFor is the rule's node for concept in a tree, or nil.
func unplacedNodeFor(expr ExpressionNode, concept string) *AccountScopeExpression {
	switch n := expr.(type) {
	case *AccountScopeExpression:
		if n.UnplacedConcept == concept {
			return n
		}
	case *LogicalExpression:
		if found := unplacedNodeFor(n.Left, concept); found != nil {
			return found
		}
		return unplacedNodeFor(n.Right, concept)
	case *NotExpression:
		return unplacedNodeFor(n.Target, concept)
	}
	return nil
}

func TestTheRuleNodeIsAndedOntoEveryBoundReadOfARuledKind(t *testing.T) {
	mountCatalogKinds(t)
	authored := func() ExpressionNode {
		return &ComparisonExpression{Field: FieldReference{Raw: "payload.name", Parts: []string{"payload", "name"}}, Operator: OpEq, Value: "x"}
	}
	for _, tc := range []struct {
		concept string
		node    bool
		why     string
	}{
		{catalogBin, true, "a ruled kind on the owned tier"},
		{catalogDispatch, true, "a ruled kind on the cluster-owner tier"},
		{catalogAttachment, true, "a ruled kind that declares no tier"},
		{catalogPreset, false, "shared"},
		{conceptIdentityGroup, false, "stated"},
		{"v1:cluster:node", false, "cluster-wide"},
	} {
		plan := &QueryPlan{Root: authored(), BoundConcept: tc.concept}
		require.NoError(t, enforceRowAuthzOnPlan(plan))
		require.Equal(t, tc.node, unplacedNodeFor(plan.Root, tc.concept) != nil, "%s (%s): the rule's node", tc.concept, tc.why)
		require.Equal(t, tc.node, treeHasUnplacedRule(plan.Root), "%s: treeHasUnplacedRule", tc.concept)
		// The node is AND-ed and never OR-ed: from the root down to it every
		// operator is an AND, so it can only take away.
		if tc.node {
			require.True(t, onlyAndsAbove(plan.Root, unplacedNodeFor(plan.Root, tc.concept)), "%s: the node is a conjunct of the read", tc.concept)
		}
	}
	// A kind that declares no tier keeps RowAuthzInjected off, so its shared
	// cache entries stay shared (the actor is not folded into its key).
	plan := &QueryPlan{Root: authored(), BoundConcept: catalogAttachment}
	require.NoError(t, enforceRowAuthzOnPlan(plan))
	require.False(t, plan.RowAuthzInjected)
	bin := &QueryPlan{Root: authored(), BoundConcept: catalogBin}
	require.NoError(t, enforceRowAuthzOnPlan(bin))
	require.True(t, bin.RowAuthzInjected, "a declared tier still folds the actor in")
}

// onlyAndsAbove reports whether target sits under nothing but ANDs in expr.
func onlyAndsAbove(expr ExpressionNode, target ExpressionNode) bool {
	if expr == target {
		return true
	}
	n, ok := expr.(*LogicalExpression)
	if !ok || n.Op != LogicalAnd {
		return false
	}
	return onlyAndsAbove(n.Left, target) || onlyAndsAbove(n.Right, target)
}

func TestTheRuleNodeIsItsOwnKindOfNode(t *testing.T) {
	node := &AccountScopeExpression{UnplacedConcept: "v1:catalog:item"}
	require.True(t, treeHasUnplacedRule(node))
	require.True(t, treeHasUnplacedRule(&LogicalExpression{Op: LogicalAnd, Left: &constantBoolExpression{value: true}, Right: &NotExpression{Target: node}}),
		"found under a logical node and a negation, as the other account nodes are")
	require.False(t, treeHasAccountScope(node), "it is not the account grant: the grant's cache terms are not paid for it")
	require.False(t, treeHasClientBoundary(node), "nor the client boundary")
	require.False(t, treeHasUnplacedRule(&AccountScopeExpression{ContentConcept: "v1:catalog:item"}))
	require.False(t, treeHasUnplacedRule(&AccountScopeExpression{Field: accountField}))
}

func TestTheRuleFoldsForAReadPinnedToTheCaller(t *testing.T) {
	mountCatalogKinds(t)
	vt := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	e := unplacedTestEngine(t, &unplacedRowState{
		verifiedThrough: map[string]time.Time{catalogSheet: vt, catalogAttachment: vt},
		primaryOwner:    "po",
	})
	reader := bareActorCtx(&auth.AccessContext{UserId: "u", Role: auth.Role("viewer")})
	owner := func(field, value string) ExpressionNode {
		return &ComparisonExpression{Field: FieldReference{Raw: "payload." + field, Parts: []string{"payload", field}}, Operator: OpEq, Value: value}
	}
	read := func(filter ExpressionNode, concept string) ExpressionNode {
		return &LogicalExpression{Op: LogicalAnd, Left: filter, Right: &AccountScopeExpression{UnplacedConcept: concept}}
	}
	lowered := func(expr ExpressionNode) ExpressionNode {
		return e.lowerAccountScope(reader, expr).(*LogicalExpression).Right
	}
	always := &constantBoolExpression{value: true}

	for _, spelling := range []string{"u", conceptIdentityUser + ":u"} {
		require.Equal(t, always, lowered(read(owner("ownerUserId", spelling), catalogSheet)),
			"a read that requires the owner field to be the caller (%s) returns only the caller's own rows, which the owner arm admits", spelling)
	}
	require.Equal(t, always, lowered(read(&ComparisonExpression{Field: FieldReference{Raw: "payload.ownerUserId", Parts: []string{"payload", "ownerUserId"}}, Operator: OpIn, Value: []any{"u", conceptIdentityUser + ":u"}}, catalogSheet)),
		"a membership naming only the caller's spellings")
	for name, filter := range map[string]ExpressionNode{
		"another owner":                 owner("ownerUserId", "other"),
		"the caller beside another":     &ComparisonExpression{Field: FieldReference{Raw: "payload.ownerUserId", Parts: []string{"payload", "ownerUserId"}}, Operator: OpIn, Value: []any{"u", "other"}},
		"the caller under an OR":        &LogicalExpression{Op: LogicalOr, Left: owner("ownerUserId", "u"), Right: owner("title", "x")},
		"another field naming the user": owner("title", "u"),
	} {
		require.IsType(t, &LogicalExpression{}, lowered(read(filter, catalogSheet)), "%s: not folded, the rule stands", name)
	}
	require.IsType(t, &LogicalExpression{}, lowered(read(owner("uploadedBy", "u"), catalogAttachment)),
		"a kind with no owner arm is never folded: its leftovers are not the caller's however the read is pinned")
}

// The SQL twin of a blank account trims exactly the runes strings.TrimSpace
// removes, which accountValueIsTied asks.
func TestTheBlankRunesAreTheOnesTrimSpaceRemoves(t *testing.T) {
	require.Empty(t, strings.TrimSpace(accountBlankRunes))
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // a surrogate is not a rune a string holds
		}
		trimmed := strings.TrimSpace(string(r)) == ""
		require.Equal(t, trimmed, strings.ContainsRune(accountBlankRunes, r), "U+%04X", r)
	}
}

func TestTheLoweredRuleHasTheStatedShape(t *testing.T) {
	mountUnplacedKinds(t)
	vt := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	e := unplacedTestEngine(t, &unplacedRowState{
		verifiedThrough: map[string]time.Time{
			catalogSheet: vt, catalogAttachment: vt, catalogPreset: vt,
			catalogDispatch: vt, unplacedPass: vt,
		},
		primaryOwner: "po",
	})
	reader := bareActorCtx(&auth.AccessContext{UserId: "u", Role: auth.Role("viewer")})
	recordsAnAccount := &accountScopeMatch{field: accountField, everyAccount: true}
	// The cut is the pass's time less the job's own late-commit slack: the job
	// reads the rows of that minute again on its next pass, so it has not
	// judged them yet (unplacedCut).
	notJudgedYet := &ComparisonExpression{Field: FieldReference{Raw: "createdAt", Parts: []string{"createdAt"}}, Operator: OpGe, Value: vt.Add(-assignmentLateCommitSlack).Format(time.RFC3339Nano)}
	noAccountOrFresh := &LogicalExpression{Op: LogicalOr, Left: recordsAnAccount, Right: notJudgedYet}
	always := &constantBoolExpression{value: true}

	require.Equal(t, &LogicalExpression{Op: LogicalOr, Left: noAccountOrFresh, Right: &accountScopeMatch{
		field: "ownerUserId", accounts: []string{"u", conceptIdentityUser + ":u"},
	}}, e.unplacedPredicate(reader, catalogSheet), "a kind with an owner field: an account, not judged yet, or the reader's own")
	require.Equal(t, noAccountOrFresh, e.unplacedPredicate(reader, catalogAttachment),
		"a kind with no owner field has no owner arm: only the primary owner and the cluster reach its leftovers")
	require.Equal(t, noAccountOrFresh, e.unplacedPredicate(reader, catalogDispatch),
		"a tier that names no owner field (the cluster-owner tier) gives no owner arm either")
	require.Equal(t, &LogicalExpression{Op: LogicalOr, Left: noAccountOrFresh, Right: &accountScopeMatch{
		field: "userId", accounts: []string{"u", conceptIdentityUser + ":u"},
	}}, e.unplacedPredicate(reader, unplacedPass), "the owner arm reads the field the tier names")
	require.Equal(t, always, e.unplacedPredicate(reader, catalogPreset), "a kind the rule does not cover")
	require.Equal(t, always, e.unplacedPredicate(reader, catalogBin), "a ruled kind the job has not finished a pass of")
	require.Equal(t, always, e.unplacedPredicate(bareActorCtx(&auth.AccessContext{UserId: "po", Role: auth.RoleOwner}), catalogSheet), "the primary owner")
	require.Equal(t, always, e.unplacedPredicate(context.Background(), catalogSheet), "no actor")
	require.Equal(t, always, (*MemQLEngine)(nil).unplacedPredicate(reader, catalogSheet), "no engine")
}

func TestTheCacheTermNamesWhatTheRuleCutsBy(t *testing.T) {
	authtest.RolesDecide(t)
	mountCatalogKinds(t)
	vt := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	state := &unplacedRowState{
		verifiedThrough: map[string]time.Time{catalogSheet: vt, catalogBin: vt.Add(time.Hour), catalogPreset: vt},
		primaryOwner:    "po",
	}
	e := unplacedTestEngine(t, state)
	reader := func() context.Context {
		return contextWithAccountScopeMemo(bareActorCtx(&auth.AccessContext{UserId: "u", Role: auth.Role("viewer")}), e)
	}
	tree := func(concepts ...string) ExpressionNode {
		var expr ExpressionNode = &constantBoolExpression{value: true}
		for _, concept := range concepts {
			expr = &LogicalExpression{Op: LogicalAnd, Left: expr, Right: &AccountScopeExpression{UnplacedConcept: concept}}
		}
		return expr
	}
	cut := func(at time.Time) string { return unplacedCut(at).Format(time.RFC3339Nano) }

	require.Equal(t, "bound;"+catalogBin+"="+cut(vt.Add(time.Hour))+";"+catalogSheet+"="+cut(vt),
		e.unplacedFingerprint(reader(), tree(catalogSheet, catalogBin, catalogSheet)),
		"a reader the rule binds: each ruled kind of the tree once, sorted, with the cut its SQL compares")
	require.Equal(t, "bound", e.unplacedFingerprint(reader(), tree()),
		"a tree with no ruled kind still names a reader the rule binds: the rows an expansion reaches are decided per reader")
	require.Equal(t, "bound", e.unplacedFingerprint(reader(), tree(catalogPreset, catalogItem)),
		"a kind the rule does not cover, and a ruled kind with no finished pass, add nothing")

	for name, ctx := range map[string]context.Context{
		"the primary owner": contextWithAccountScopeMemo(ownSessionContext(t, context.Background(), "po", auth.RoleOwner), e),
		"the cluster":       contextWithAccountScopeMemo(auth.ContextWithSystemActor(context.Background(), "x"), e),
	} {
		require.Empty(t, e.unplacedFingerprint(ctx, tree(catalogSheet)), "%s: no term, so its keys are the ones with no rule", name)
	}
	require.Empty(t, unplacedTestEngine(t, &unplacedRowState{verifiedThrough: map[string]time.Time{catalogPreset: vt}}).unplacedFingerprint(reader(), tree(catalogSheet)),
		"no ruled kind in force anywhere: no term")
}
