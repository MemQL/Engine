package memql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The rule for rows with no account (unplaced_rows.go), measured without a
// database: which kinds it covers, whom it binds, the one predicate the SQL
// filter and the row gate are to share, and what the row half answers over
// one row. unplaced_rows_db_test.go holds what needs rows: the state read from
// the job's progress, on one replica and on another, and the primary owner.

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

func TestWhoTheRuleBinds(t *testing.T) {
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
		"the primary owner by his canonical id":     bareActorCtx(&auth.AccessContext{UserId: conceptIdentityUser + ":po", Role: auth.RoleWriter}),
	} {
		require.True(t, e.unplacedReaderExempt(ctx), "%s is the cluster acting for itself or the primary owner, and the rule binds them", name)
	}

	for name, ctx := range map[string]context.Context{
		"another owner-role person in their own session": ownSessionContext(t, background, "po2", auth.RoleOwner),
		"another owner-role person on a bare context":    bareActorCtx(&auth.AccessContext{UserId: "po2", Role: auth.RoleOwner}),
		"a developer":                        ownSessionContext(t, background, "dev", auth.RoleDeveloper),
		"a viewer":                           bareActorCtx(&auth.AccessContext{UserId: "viewer-person", Role: auth.Role("viewer")}),
		"work borrowed in another's name":    auth.ContextWithUserActor(background, "member"),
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
		require.False(t, engine.unplacedReaderExempt(ownSessionContext(t, background, "po", auth.RoleOwner)), "%s: po is exempt although nothing names him the primary owner", name)
		require.True(t, engine.unplacedReaderExempt(auth.ContextWithSystemActor(background, "x")), "%s: the cluster acting is bound", name)
	}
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
