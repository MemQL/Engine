package memql

// WHAT AN ANSWER THAT IS KEPT IS KEPT BY.
//
// An answer holds the rows that a plan's condition admits and the rows those lead to,
// and the row gate decides about each by the rule of its own kind. The answer is kept
// for the next reader under a key (planCacheSignature), and is right for them where all
// of those rules say the same. So the key goes by the rules of every kind that has a
// part in the answer, and which kinds these are is read here from the plan.
//
// The set holds every kind whose rule decides about the rows, and may hold more. Which
// rows are found within the limit of a read is another matter: a relationship and the rest
// of the condition are each read up to the limit before they meet, and rows of any kind can
// take up places there.
//
// What a kind leads to can change while an answer is read, so the answer is compared with
// the kinds its key was made with, and one that holds a row of another is not kept.

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// kindsOfAnswer is the kinds whose rules decide about the rows of the answer to a plan:
// those that the condition admits, those that a read goes on to from these in as many
// steps as it takes (expandGraph), and those that a relationship in the condition starts
// from and leads to. every is all of them, where the plan does not tell.
//
// goesBy is the last of these alone. Which rows the condition admits goes by theirs, and
// the answer need not hold one. every is for a condition with a part that does not tell
// what it goes by: a relationship of any row, a function of the engine, whose answer goes
// by what it is asked and by who asks, or a part that cannot be looked into.
func (e *MemQLEngine) kindsOfAnswer(ctx context.Context, plan *QueryPlan) (kinds, goesBy kindReach) {
	told := e.eachPart(plan.Root, func(part ExpressionNode) {
		switch part := part.(type) {
		case *RelationshipExpression:
			goesBy = goesBy.with(e.withWhatTheyLeadTo(kindsReached(part.Target, e.specBody), 1, aConditionFollows))
		case *BuiltinFunctionExpression:
			goesBy = kindReach{every: true}
		}
	})
	if !told {
		goesBy = kindReach{every: true}
	}
	kinds = kindsReached(plan.Root, e.specBody)
	if bound := strings.TrimSpace(plan.BoundConcept); bound != "" {
		kinds = kinds.with(kindReach{names: []string{bound}})
	}
	steps := e.effectiveDepth(plan.Depth)
	if RootsOnlyReadFromContext(ctx) {
		steps = 0
	}
	return e.withWhatTheyLeadTo(kinds, steps, aReadFollows).with(goesBy), goesBy
}

func (r kindReach) with(other kindReach) kindReach {
	if r.every || other.every {
		return kindReach{every: true}
	}
	return kindReach{names: sortedOnce(slices.Concat(r.names, other.names))}
}

// aReadFollows reports whether a read goes on to the rows that a relationship leads to:
// all but the way from a row to its parent. A condition can ask for any of them.
func aReadFollows(relationship RelationshipDefinition) bool {
	return relationship.Type != relationshipTypeParent || strings.EqualFold(strings.TrimSpace(relationship.Direction), relationshipDirectionIncoming)
}

func aConditionFollows(RelationshipDefinition) bool { return true }

// withWhatTheyLeadTo adds the kinds that rows of these lead to in so many steps, over the
// relationships that are followed. One that names no kind leads to its own.
func (e *MemQLEngine) withWhatTheyLeadTo(kinds kindReach, steps int, follows func(RelationshipDefinition) bool) kindReach {
	names := slices.Clone(kinds.names)
	for from := names; steps > 0 && len(from) > 0; steps-- {
		var found []string
		for _, kind := range from {
			for _, relationship := range e.relationshipDefinitionsForConcept(kind) {
				target := cmp.Or(strings.TrimSpace(relationship.TargetConcept), kind)
				if follows(relationship) && !slices.Contains(names, target) && !slices.Contains(found, target) {
					found = append(found, target)
				}
			}
		}
		from, names = found, slices.Concat(names, found)
	}
	return kindReach{every: kinds.every, names: sortedOnce(names)}
}

// eachPart calls visit for every part of a condition, those of the specs that it names
// with them. It answers false for a condition with a part that it cannot look into.
func (e *MemQLEngine) eachPart(expr ExpressionNode, visit func(ExpressionNode)) bool {
	if expr == nil {
		return true
	}
	visit(expr)
	switch n := expr.(type) {
	case *LogicalExpression:
		left, right := e.eachPart(n.Left, visit), e.eachPart(n.Right, visit)
		return left && right
	case *NotExpression:
		return e.eachPart(n.Target, visit)
	case *RelationshipExpression:
		return e.eachPart(n.Target, visit)
	case *ArrayPredicateExpression:
		return e.eachPart(n.Pred, visit)
	case *SpecReferenceExpression:
		body := e.specBody(n.Name)
		return body != nil && e.eachPart(body, visit)
	case *ComparisonExpression, *constantBoolExpression, *BuiltinFunctionExpression, *RankScopeExpression, *ReadFloorExpression, *AccountScopeExpression:
		return true
	}
	return false
}

// holdsWhatItsKeyDoesNotSay reports whether the answer holds a row of a kind that its key
// was not made with. A row that does not say its kind is one, whatever the plan tells: no
// write to that kind would drop the answer.
func holdsWhatItsKeyDoesNotSay(kinds kindReach, bundle *memqlv1.GraphBundle) bool {
	return slices.ContainsFunc(bundle.GetNodes(), func(node *memqlv1.MemoryNode) bool {
		kind := node.GetConcept()
		return kind == "" || !kinds.every && !slices.Contains(kinds.names, kind)
	})
}

// keyParts is what the key of an answer has to say of its reader.
type keyParts struct {
	actor, rank, account, clientAccounts, told bool
	// everything is for a plan that does not tell its kinds. Rows of any kind can be in
	// its answer, so the key says all that a rule can go by.
	everything bool
}

// partsOfTheKey reads them from the plan's condition and from the rules of these kinds.
func (e *MemQLEngine) partsOfTheKey(ctx context.Context, plan *QueryPlan, kinds kindReach) keyParts {
	parts := keyParts{
		actor: plan.RowAuthzInjected || plan.RowAuthzGated || plan.RowAuthzRelaxedForConnector ||
			e.planReferencesActor(plan.Root) || !isPrincipal(ctx),
		rank:           treeHasRankScope(plan.Root),
		account:        treeHasAccountScope(plan.Root),
		clientAccounts: treeHasAccountInRow(plan.Root),
		everything:     kinds.every || planIsUnbound(plan),
	}
	for _, kind := range kinds.names {
		terms, tier, err := rowAuthzReadTerms(kind, false)
		parts.everything = parts.everything || err != nil
		if parts.everything {
			break
		}
		parts.actor = parts.actor || tier
		parts.told = parts.told || openToEverybody(kind)
		for _, term := range terms {
			parts.account = parts.account || treeHasAccountScope(term)
			parts.clientAccounts = parts.clientAccounts || treeHasAccountInRow(term)
			parts.rank = parts.rank || e.aRankDecides(ctx, term)
		}
	}
	if parts.everything {
		return keyParts{actor: true, rank: true, account: true, clientAccounts: true, told: true, everything: true}
	}
	return parts
}

// isPrincipal reports whether the reader is a principal: a person, or the server itself.
// For a connector and a visitor the row gate goes by a rule of its own, which no term of
// a kind says, and a request with no actor is nobody's.
func isPrincipal(ctx context.Context) bool {
	actor, _ := auth.AccessFromContext(ctx)
	_, connector := connectorAdmission(ctx, "")
	_, visitor := anonymousAdmission(ctx, "")
	return actor != nil && !connector && !visitor
}

// aRankDecides reports whether a rank has a part in what the rule of a kind says to this
// reader, with their own answers in it. Whom somebody ranks above is read from the roles
// of everybody, and most readers of most kinds are answered without: an account's row is
// for its members, a developer and the owner whatever their rank.
func (e *MemQLEngine) aRankDecides(ctx context.Context, rule ExpressionNode) bool {
	if !treeHasRankScope(rule) {
		return false
	}
	answered, err := resolveActorComparisonsToConstants(ctx, e.lowerAccountScope(ctx, rule))
	return err != nil || treeHasRankScope(foldConstants(answered))
}
