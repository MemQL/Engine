package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// keyOf is what the engine keeps an answer to the plan under.
func keyOf(e *MemQLEngine, ctx context.Context, plan *QueryPlan) string {
	kinds, _ := e.kindsOfAnswer(ctx, plan)
	return e.planCacheSignature(ctx, plan, kinds)
}

func leadsTo(relType, direction, target string) RelationshipDefinition {
	return RelationshipDefinition{Type: relType, Direction: direction, Field: "x", TargetConcept: target}
}

func childOf(target ExpressionNode) ExpressionNode {
	return &RelationshipExpression{Function: RelChildOf, Target: target}
}

// The kinds that an answer is made of: a house leads to its rooms, a room to its desk and
// that one back to the room, a desk to its letters and to a person, and a letter to the one
// before it. A read goes from a parent to its children and not back. What a condition goes
// by besides is where a relationship in it starts from and leads to.
func TestTheKindsAnAnswerIsMadeOf(t *testing.T) {
	const house, room, desk, letter, person = "v1:home:house", "v1:home:room", "v1:home:desk", "v1:home:letter", "v1:home:person"
	e := &MemQLEngine{specs: newSpecRegistry()}
	e.setConceptRelationships(map[string][]RelationshipDefinition{
		house: {leadsTo(relationshipTypeContains, relationshipDirectionOutgoing, room)},
		room:  {leadsTo(relationshipTypeParent, relationshipDirectionIncoming, desk)},
		desk: {leadsTo(relationshipTypeParent, relationshipDirectionOutgoing, room), leadsTo(relationshipTypeOwns, relationshipDirectionOutgoing, letter),
			leadsTo(relationshipTypeReferences, relationshipDirectionOutgoing, person)},
		letter: {leadsTo(relationshipTypeAlias, relationshipDirectionOutgoing, "")},
	})
	spec := func(name string, body ExpressionNode) ExpressionNode {
		require.NoError(t, e.specs.add(&Spec{Name: name, Expr: body}))
		return &SpecReferenceExpression{Name: name}
	}
	ofADesk, onADesk := spec("ofADesk", conceptCmp(desk)), spec("onADesk", childOf(conceptCmp(desk)))
	asks := spec("asks", &BuiltinFunctionExpression{Name: "concepts"})
	named := &ComparisonExpression{Field: FieldReference{Raw: "id", Parts: []string{"id"}}, Operator: OpEq, Value: "one"}

	const all = 1 << 40
	none, every := kindReach{}, kindReach{every: true}
	of := func(names ...string) kindReach { return kindReach{names: names} }
	for name, asked := range map[string]struct {
		bound         string
		root          ExpressionNode
		steps         int
		kinds, goesBy kindReach
	}{
		"one step":                          {house, conceptCmp(house), 1, of(house, room), none},
		"a step to the children":            {desk, conceptCmp(desk), 1, of(desk, letter, person), none},
		"three steps":                       {house, conceptCmp(house), 3, of(desk, house, letter, person, room), none},
		"more steps than there are":         {letter, conceptCmp(letter), all, of(letter), none},
		"the kind of its query":             {house, conceptCmp(letter), 1, of(house, letter, room), none},
		"two kinds":                         {"", or(conceptCmp(house), conceptCmp(letter)), 1, of(house, letter, room), none},
		"a kind in a spec":                  {"", ofADesk, 1, of(desk, letter, person), none},
		"a condition of no kind":            {house, named, 1, every, none},
		"a relationship":                    {house, and(conceptCmp(house), childOf(conceptCmp(letter))), 1, of(house, letter, room), of(letter)},
		"a relationship in a spec":          {person, and(conceptCmp(person), &NotExpression{Target: onADesk}), 1, of(desk, letter, person, room), of(desk, letter, person, room)},
		"two relationships":                 {letter, or(childOf(conceptCmp(house)), childOf(conceptCmp(room))), 1, every, of(desk, house, room)},
		"a relationship of any row":         {letter, and(conceptCmp(letter), childOf(named)), 1, every, every},
		"a function of the engine":          {letter, and(conceptCmp(letter), &NotExpression{Target: asks}), 1, every, every},
		"a spec that is not there":          {letter, and(conceptCmp(letter), &SpecReferenceExpression{Name: "gone"}), 1, every, every},
		"a part that cannot be looked into": {letter, and(conceptCmp(letter), &FunctionCallExpression{Name: "gone"}), 1, every, every},
	} {
		kinds, goesBy := e.kindsOfAnswer(context.Background(), &QueryPlan{BoundConcept: asked.bound, Root: asked.root, Depth: &asked.steps})
		assert.Equal(t, asked.kinds, kinds, name)
		assert.Equal(t, asked.goesBy, goesBy, "%s: what its condition goes by besides", name)
	}
	plan := &QueryPlan{BoundConcept: house, Root: conceptCmp(house)}
	kinds, _ := e.kindsOfAnswer(context.Background(), plan)
	require.Equal(t, of(house, room), kinds, "one step unless it is asked for more")
	kinds, _ = e.kindsOfAnswer(ContextWithRootsOnlyRead(context.Background()), plan)
	require.Equal(t, of(house), kinds, "a read of the rows alone")

	answer := &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{Concept: house}, {Concept: room}}}
	require.False(t, holdsWhatItsKeyDoesNotSay(of(house, room), answer))
	require.True(t, holdsWhatItsKeyDoesNotSay(of(house), answer))
	require.False(t, holdsWhatItsKeyDoesNotSay(every, answer))
	answer.Nodes = append(answer.Nodes, &memqlv1.MemoryNode{Id: "one"})
	assert.True(t, holdsWhatItsKeyDoesNotSay(every, answer), "a row that does not say its kind")
}

// What a key says of its reader goes by the rules of the kinds that the answer is made of.
// Where those cannot be told, or a rule cannot be read, it says everything.
func TestWhatAKeySaysOfItsReader(t *testing.T) {
	const open, unsaid, owned, ranked, inAccount, unread = "v1:home:open", "v1:home:unsaid", "v1:home:owned", "v1:home:ranked", "v1:home:inaccount", "v1:home:unread"
	kinds := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(kinds) })
	mounted := concept.All()
	for name, rule := range map[string]*langparser.RowAuthzDecl{
		open: {Tier: langparser.RowAuthzPublic}, unsaid: nil, unread: {Tier: "nobody knows it"},
		owned: {Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"}, ranked: {Tier: langparser.RowAuthzOwned, Owner: "ownerUserId", RankVisible: true},
		inAccount: {Tier: langparser.RowAuthzOwned, Owner: "ownerUserId", Account: "accountId"}, conceptAccountsAccount: {Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"},
	} {
		mounted[name] = stubConcept(name)
		mounted[name].RowAuthz = rule
	}
	concept.ReplaceAll(mounted)

	person, visitor, nobody := piiActorCtx("bob", auth.RoleReader), auth.ContextWithAnonymousActor(context.Background()), context.Background()
	everything := keyParts{actor: true, rank: true, account: true, clientAccounts: true, told: true, everything: true}
	anyRow := &constantBoolExpression{value: true}
	for name, asked := range map[string]struct {
		reader       context.Context
		kind, target string
		and          ExpressionNode
		says         keyParts
	}{
		"rows that are everybody's":               {person, open, open, anyRow, keyParts{told: true}},
		"rows that are everybody's, to a visitor": {visitor, open, open, anyRow, keyParts{actor: true, told: true}},
		"rows that are everybody's, to nobody":    {nobody, open, open, anyRow, keyParts{actor: true, told: true}},
		"rows of which nothing is said":           {person, unsaid, unsaid, anyRow, keyParts{}},
		"the rows of whoever asks":                {person, unsaid, unsaid, ownerComparison(), keyParts{actor: true}},
		"to rows that are everybody's":            {person, unsaid, open, anyRow, keyParts{told: true}},
		"to somebody's rows":                      {person, unsaid, owned, anyRow, keyParts{actor: true}},
		"to the rows of whoever ranks below":      {person, unsaid, ranked, anyRow, keyParts{actor: true, rank: true}},
		"to an account's rows":                    {person, unsaid, inAccount, anyRow, keyParts{actor: true, account: true}},
		"to the accounts":                         {person, unsaid, conceptAccountsAccount, anyRow, keyParts{actor: true, account: true, clientAccounts: true}},
		"to a rule that cannot be read":           {person, unsaid, unread, anyRow, everything},
		"what any row leads to":                   {person, unsaid, unsaid, childOf(anyRow), everything},
	} {
		e := &MemQLEngine{}
		e.setConceptRelationships(map[string][]RelationshipDefinition{asked.kind: {leadsTo(relationshipTypeReferences, relationshipDirectionOutgoing, asked.target)}})
		says := func(plan *QueryPlan) keyParts {
			kinds, _ := e.kindsOfAnswer(asked.reader, plan)
			return e.partsOfTheKey(asked.reader, plan, kinds)
		}
		query := &QueryPlan{BoundConcept: asked.kind, Root: and(conceptCmp(asked.kind), asked.and)}
		require.Equal(t, asked.says, says(query), name)

		statement := &QueryPlan{Root: query.Root}
		require.Equal(t, everything, says(statement), "%s, asked for by no query", name)
		require.NotEqual(t, keyOf(e, asked.reader, query), keyOf(e, asked.reader, statement), "%s, by a query and by none", name)
	}

	// Whatever a condition or a rule can ask of the reader themselves, a key says.
	keys := map[string]string{}
	for asked, reader := range map[string]auth.AccessContext{
		"a person":             {UserId: "ann", Role: auth.RoleReader},
		"another person":       {UserId: "bob", Role: auth.RoleReader},
		"another role":         {UserId: "ann", Role: auth.RoleWriter},
		"another sign-in":      {UserId: "ann", Role: auth.RoleReader, IdentityId: "one"},
		"another address":      {UserId: "ann", Role: auth.RoleReader, PrimaryEmail: "ann@example.test"},
		"outside of the ranks": {UserId: "ann", Role: auth.RoleReader, Unranked: true},
	} {
		key := keyOf(&MemQLEngine{}, auth.ContextWithAccess(context.Background(), &reader), &QueryPlan{BoundConcept: owned, Root: conceptCmp(owned)})
		assert.Empty(t, keys[key], asked)
		keys[key] = asked
	}
}
