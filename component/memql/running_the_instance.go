package memql

// WHOEVER LOOKS AFTER HOW THE INSTANCE RUNS.
//
// Where places decide the Owner and a Manager do. What it takes is said with a right to how the
// instance is built or deployed (`construct`, `deployment`), and a construct that asks for one
// to change something lends its caller the write of the kinds that lentKinds names. It lends
// nothing else, no secret, no node, no person and no app's record, and a rank lends nothing.
//
// A VARIABLE ABOUT PEOPLE IS THE OWNER'S all the same: who gets in, how long somebody stays,
// when an account is deleted (aboutPeople).
//
// FOUR CONSTRUCTS WERE THE OWNER'S ALONE, by a rank. A definition is the same on every node, and
// the older roles have the right that these ask for now, so where roles decide the four ask for
// the owner's rank instead (asks).

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

const (
	conceptAuthActivity      = "v1:identity:authActivity"
	conceptClusterSettings   = "v1:identity:clusterSettings"
	conceptGlobalVariable    = "v1:platform:globalVariable"
	conceptPartitionVariable = "v1:platform:partitionVariable"
	stopsAutomations         = "identity.setAuthoredAutomationsEnabled"
	readsSignIns             = "identity.recentAuthActivity"
)

// CodeVariableOfTheOwner is what a manager is told who sets a variable about people.
const CodeVariableOfTheOwner = "variable_of_the_owner"

// theOwnersByRole is the constructs that are the owner's where roles decide.
var theOwnersByRole = map[string]bool{
	stopsAutomations:                true,
	readsSignIns:                    true,
	"platform.setGlobalVariable":    true,
	"platform.setPartitionVariable": true,
}

// asks is the rank and the right that a construct asks its caller for on this node: those of
// its definition, but for theOwnersByRole.
func (f *Function) asks() (rank string, right CapabilityRequirement) {
	if !auth.PlacesDecide() && theOwnersByRole[BuiltinConstructKey(f)] {
		return string(auth.RoleOwner), CapabilityRequirement{}
	}
	return strings.TrimSpace(f.RequiresRank), f.RequiresCapability
}

// lentKinds is, by hand, what a right to run the instance lends. A new kind is lent when it
// stands here. Never one that holds a secret, that says who signs in or may do what, or that
// says where the nodes are, what they run or what is sent out.
var lentKinds = map[string]bool{
	conceptGlobalVariable:    true,
	conceptPartitionVariable: true,
}

// isLent reports whether a kind is one that a right to run the instance lends: the engine's own.
func isLent(c *memorynodes.Concept) bool {
	return lentKinds[c.Name] && memqldsl.SameTree(c.DeclaredIn, "platform/concepts.memql")
}

// aboutPeople reports whether a variable is one that the engine goes by about people and how
// they sign in, by how its name begins: every one that dsl/identity reads does.
func aboutPeople(name string) bool {
	name = strings.ToUpper(strings.TrimSpace(name))
	return strings.HasPrefix(name, "MEMQL_IDENTITY_") || strings.HasPrefix(name, "IDENTITY_")
}

// refuseVariableOfTheOwner refuses a person who is not the Owner the write of a variable about
// people, by the row as it is stored or as it would be.
func refuseVariableOfTheOwner(ctx context.Context, concept string, row map[string]any) error {
	if !lentKinds[concept] || !goesByPlace(ctx) || auth.OriginFromContext(ctx).IsInternal() ||
		!aboutPeople(stringFromAny(row["name"])) {
		return nil
	}
	asking, failures := auth.ContextHearingReadFailures(ctx)
	if isTheOwner(asking) {
		return nil
	}
	if unread := failures.Err(); unread != nil {
		auth.NoteReadFailure(ctx, unread)
		return unreadRefusal(ctx, "organization_unavailable", "who you are in this organization", unread)
	}
	return &BuiltinRefusal{
		Status:   7, // PermissionDenied
		Code:     CodeVariableOfTheOwner,
		Sentence: "a variable about people and how they sign in is set by the Owner alone",
	}
}

// changesTheInstance reports whether a right is one to change how the instance is built or
// deployed.
func changesTheInstance(right CapabilityRequirement) bool {
	return right.complete() && right.Verb != auth.VerbRead && (right.Resource == auth.ResourceConstruct || right.Resource == auth.ResourceDeployment)
}

// lentForTheInstance reports whether whoever this context acts for writes a kind by the right
// to run the instance that the running construct asked for. The switch for authored
// automations is a setting of the instance that is kept with who may register, so of that kind
// the one mutation that turns it is lent, and no other write.
func lentForTheInstance(ctx context.Context, c *memorynodes.Concept, mutation MutationNode) bool {
	if !auth.PlacesDecide() || !isLent(c) && !(c.Name == conceptClusterSettings && mutation.Construct == stopsAutomations) {
		return false
	}
	ac, _ := auth.AccessFromContext(ctx)
	return ac != nil && auth.ForTheInstance(ctx, ac.UserId)
}

// readsSignInsOfOthers reports whether this read is the log of everybody's sign-ins, for a
// person who is not the Owner. Whoever holds the key of the instance is no person, and reads
// all of it.
func readsSignInsOfOthers(ctx context.Context, concept string) bool {
	return concept == conceptAuthActivity && goesByPlace(ctx) && !auth.OriginFromContext(ctx).IsInternal() &&
		rowAuthzReadIsGated(ctx, concept) && !isTheOwner(ctx)
}

// withoutTheOwnersSignIns is the condition of a gated read over a kind for this reader. The log
// of everybody's sign-ins is without the Owner's for whoever is not the Owner: those of whoever
// is the Owner, and what somebody did while they were, as the row says of its actor. It is part
// of the condition, so that a page is full, and of the key that an answer is kept under.
func (e *MemQLEngine) withoutTheOwnersSignIns(ctx context.Context, concept string, condition ExpressionNode) (ExpressionNode, error) {
	if !readsSignInsOfOthers(ctx, concept) {
		return condition, nil
	}
	owners, err := e.everyOwner(ctx)
	if err != nil {
		return nil, fmt.Errorf("the log of sign-ins: %w", err)
	}
	condition = &LogicalExpression{Op: LogicalAnd, Left: condition, Right: &NotExpression{Target: &accountScopeMatch{field: "actorRole", accounts: []string{string(auth.RoleOwner)}}}}
	for _, owner := range owners {
		condition = &LogicalExpression{Op: LogicalAnd, Left: condition, Right: &NotExpression{Target: contentOwnerMatch("actorUserId", owner)}}
	}
	return condition, nil
}

// everyOwner is the bare ids of the people who are stored as an owner, in whatever state.
func (e *MemQLEngine) everyOwner(ctx context.Context) ([]string, error) {
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	var rows []memorynodes.MemoryNode
	once := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).Column("id").
		Where("concept = ?", conceptIdentityUser).Where("lower(btrim(payload->>'role')) = ?", string(auth.RoleOwner))
	if err := db.NewSelect().Model(&rows).DistinctOn("id").Where("concept = ?", conceptIdentityUser).Where("id IN (?)", once).
		OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
		return nil, fmt.Errorf("read who the Owner is: %w", err)
	}
	var owners []string
	for _, row := range rows {
		if auth.StoredRoleInAnyState(accountRowPayload(row)) == auth.RoleOwner {
			owners = append(owners, BareShortId(row.ID))
		}
	}
	slices.Sort(owners)
	return owners, nil
}

// withoutAddress is a sign-in without where it came from, for whoever reads it in the log of
// everybody's and is not the Owner.
func withoutAddress(ctx context.Context, node memorynodes.MemoryNode) memorynodes.MemoryNode {
	if node.Concept != conceptAuthActivity || !readsSignInsOfOthers(ctx, node.Concept) {
		return node
	}
	var row map[string]any
	if json.Unmarshal(node.Payload, &row) != nil {
		node.Payload = json.RawMessage(`{}`)
		return node
	}
	delete(row, "sourceIP")
	node.Payload, _ = json.Marshal(row)
	return node
}
