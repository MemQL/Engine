package rbac

// THE ROLES OF THE TEAM, for whoever makes, changes and gives them where places decide.
//
// What may be done and what it comes to is the engine's to say (memql, team_roles_change.go).
// Here a call becomes one of its changes, and what it says an answer in words. The Owner and
// Managers are answered about every role and everybody. A member learns the names of their own
// from myPermissions.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// roleKeeper is what the engine does about roles.
type roleKeeper interface {
	tickKeeper
	TeamRoles(ctx context.Context) (roles []memql.RoleInUse, without []memql.TickedPerson, err error)
	CheckRoles(ctx context.Context, asker string, change memql.RoleChange) (memql.RoleOutcome, error)
	ChangeRoles(ctx context.Context, saver string, change memql.RoleChange) (memql.RoleOutcome, error)
	CheckRolesOf(ctx context.Context, asker, userID string, roles []string) (memql.GivenRoles, error)
	GiveRoles(ctx context.Context, saver, userID string, roles []string, revision string) (memql.GivenRoles, error)
}

var _ roleKeeper = (*memql.MemQLEngine)(nil)

func (i *Integration) roles(ctx context.Context) (roleKeeper, error) {
	if !componentAuth.PlacesDecide() {
		return nil, memql.ErrNoPermissionsHere
	}
	if keeper, ok := i.engine.(roleKeeper); ok {
		return keeper, nil
	}
	return nil, accessUnread(ctx, "the roles", errors.New("this node keeps no roles"))
}

func (i *Integration) handleRolesList(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	_, _, _, blocked, err := i.askedAbout(ctx, "")
	if err != nil {
		return refusedOr(err)
	}
	keeper, err := i.roles(ctx)
	if err != nil {
		return nil, err
	}
	all, without, err := keeper.TeamRoles(ctx)
	if err != nil {
		return nil, err
	}
	words := declaredPermissions()
	roles := make([]map[string]any, len(all))
	for i, role := range all {
		roles[i] = roleInWords(role.TeamRole, words)
		roles[i]["people"], roles[i]["sameAs"] = peopleInWords(role.People), rolesInWords(role.Same)
	}
	answer := map[string]any{"ok": true, "code": "", "message": "", "about": []string{}, "mayChange": blocked == nil, "needsApproval": needsApproval(ctx), "roles": roles, "withoutRole": peopleInWords(without)}
	if blocked != nil {
		answer["message"] = "Sign in as yourself to change roles."
	}
	return roleNodes(answer), nil
}

func (i *Integration) handleRoleCheck(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.roles(ctx)
	if err != nil {
		return nil, err
	}
	subject, _ := componentAuth.SubjectFromContext(ctx)
	change := memql.RoleChange{Does: stringArg(args, "change"), Role: roleArg(args, "roleId"), Replacement: roleArg(args, "replacementRoleId")}
	if change.Does == memql.RoleSaved {
		change.Name = stringArg(args, "name")
		if change.Permissions, change.Drops, err = permissionsIn(args); err != nil {
			return roleRefusedOr(err)
		}
	}
	outcome, err := keeper.CheckRoles(ctx, subject.UserId, change)
	if err != nil {
		return roleRefusedOr(err)
	}
	answer := outcomeInWords(outcome)
	answer["approval"] = outcome.Approval(change.Does)
	return roleNodes(answer), nil
}

func (i *Integration) handleRoleSave(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	permissions, drops, unsaid := permissionsIn(args)
	return i.changeRole(ctx, memql.RoleChange{
		Does: memql.RoleSaved, Role: roleArg(args, "roleId"), Name: stringArg(args, "name"), Permissions: permissions, Drops: drops, Revision: stringArg(args, "revision"),
	}, unsaid)
}

func (i *Integration) handleRoleReset(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	return i.changeRole(ctx, memql.RoleChange{Does: memql.RoleReset, Role: roleArg(args, "roleId"), Revision: stringArg(args, "revision")}, nil)
}

func (i *Integration) handleRoleDelete(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	return i.changeRole(ctx, memql.RoleChange{
		Does: memql.RoleDeleted, Role: roleArg(args, "roleId"), Replacement: roleArg(args, "replacementRoleId"), Revision: stringArg(args, "revision"),
	}, nil)
}

// changeRole makes a change of whoever memql.WhoChangesTheTeam lets. unsaid is why the call is none.
func (i *Integration) changeRole(ctx context.Context, change memql.RoleChange, unsaid error) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.roles(ctx)
	if err != nil {
		return nil, err
	}
	saver, err := memql.WhoChangesTheTeam(ctx)
	if err != nil {
		return nil, err
	}
	if unsaid != nil {
		return roleRefusedOr(unsaid)
	}
	outcome, err := keeper.ChangeRoles(ctx, saver, change)
	if err != nil {
		return roleRefusedOr(err)
	}
	answer := outcomeInWords(outcome)
	delete(answer, "revision") // it was good for this change
	return roleNodes(answer), nil
}

func (i *Integration) handlePersonRolesCheck(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.roles(ctx)
	if err != nil {
		return nil, err
	}
	roles, err := rolesIn(args)
	if err != nil {
		return roleRefusedOr(err)
	}
	subject, _ := componentAuth.SubjectFromContext(ctx)
	is, err := keeper.CheckRolesOf(ctx, subject.UserId, stringArg(args, "userId"), roles)
	if err != nil {
		return roleRefusedOr(err)
	}
	answer := givenInWords(is)
	answer["approval"] = memql.ApprovalOfRoles(is.Person.Name, is.Person.ID)
	return roleNodes(answer), nil
}

func (i *Integration) handlePersonRolesSet(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.roles(ctx)
	if err != nil {
		return nil, err
	}
	saver, err := memql.WhoChangesTheTeam(ctx)
	if err != nil {
		return nil, err
	}
	roles, err := rolesIn(args)
	if err != nil {
		return roleRefusedOr(err)
	}
	is, err := keeper.GiveRoles(ctx, saver, stringArg(args, "userId"), roles, stringArg(args, "revision"))
	if err != nil {
		return roleRefusedOr(err)
	}
	return roleNodes(givenInWords(is)), nil
}

func givenInWords(is memql.GivenRoles) map[string]any {
	answer := effectInWords(is.Effect, declaredPermissions())
	answer["ok"], answer["code"], answer["message"], answer["about"] = true, "", hintOf(answer), []string{}
	answer["roles"], answer["kept"] = rolesInWords(is.Person.Roles), append([]string{}, is.Person.Unknown...)
	answer["rolesRevision"] = is.Revision
	return answer
}

// rolesIn is the bare ids of the roles that somebody is to have, and a refusal where the call
// has no list of them.
func rolesIn(args map[string]any) ([]string, error) {
	named, ok := namesIn(args["roleIds"])
	if !ok {
		return nil, &memql.RoleRefusal{Code: "roles_invalid", Message: "Say which roles this person is to have."}
	}
	roles := make([]string, len(named))
	for i, role := range named {
		roles[i] = bareRole(role)
	}
	return roles, nil
}

// permissionsIn is the list of permissions that a role is to have and the one of those that it
// is to lose though no app here declares them, and a refusal where the call has no list.
func permissionsIn(args map[string]any) (permissions, drops []string, err error) {
	permissions, ok := namesIn(args["permissions"])
	if args["drop"] != nil && ok {
		drops, ok = namesIn(args["drop"])
	}
	if !ok {
		return nil, nil, &memql.RoleRefusal{Code: "role_invalid", Message: "Say which permissions the role is to have."}
	}
	return permissions, drops, nil
}

// roleArg is the bare id of the role that an argument names, in either spelling.
func roleArg(args map[string]any, name string) string { return bareRole(stringArg(args, name)) }

func bareRole(id string) string {
	return strings.TrimPrefix(strings.TrimSpace(id), "v1:rbac:permissionSet:")
}

func roleRefusedOr(err error) ([]memorynodes.MemoryNode, error) {
	var no *memql.RoleRefusal
	if errors.As(err, &no) {
		return roleNodes(map[string]any{"ok": false, "code": no.Code, "message": no.Message, "about": append([]string{}, no.About...), "people": effectsInWords(no.People)}), nil
	}
	return nil, err
}

// roleInWords is a role with its permissions in the words of their apps. One that no app
// declares any more has none, and gives nothing.
func roleInWords(role memql.TeamRole, words map[string]componentAuth.Permission) map[string]any {
	permissions := permissionsInWords(role.Permissions, words)
	for _, one := range permissions {
		one["gives"] = componentAuth.GivenByARole(one["permission"].(string))
	}
	return map[string]any{"roleId": role.ID, "name": role.Name, "shipped": role.Shipped, "edited": role.Edited, "permissions": permissions}
}

// permissionsInWords is these permissions, each with whether the instance has its app now.
func permissionsInWords(names []string, words map[string]componentAuth.Permission) []map[string]any {
	out := make([]map[string]any, len(names))
	for i, name := range names {
		app, _, _ := strings.Cut(name, "/")
		p, declared := words[name]
		out[i] = map[string]any{"permission": name, "app": app, "says": p.Says, "here": declared && componentAuth.InstanceHas(app)}
	}
	return out
}

func rolesInWords(roles []memql.TeamRole) []map[string]any {
	out := make([]map[string]any, len(roles))
	for i, role := range roles {
		out[i] = map[string]any{"roleId": role.ID, "name": role.Name}
	}
	return out
}

func peopleInWords(people []memql.TickedPerson) []map[string]any {
	out := make([]map[string]any, len(people))
	for i, person := range people {
		out[i] = map[string]any{"userId": person.ID, "name": person.Name, "suspended": person.Suspended}
	}
	return out
}

func effectsInWords(people []memql.RoleEffect) []map[string]any {
	words := declaredPermissions()
	out := make([]map[string]any, len(people))
	for i, one := range people {
		out[i] = effectInWords(one, words)
	}
	return out
}

// effectInWords is what somebody gains and loses, and which of it is money that ends for good.
func effectInWords(one memql.RoleEffect, words map[string]componentAuth.Permission) map[string]any {
	return map[string]any{"userId": one.ID, "name": one.Name, "gains": permissionsInWords(one.Gains, words),
		"loses": permissionsInWords(one.Loses, words), "ends": permissionsInWords(one.Ends, words)}
}

// countsWithItsApp is what a check says beside something given that waits for its app.
const countsWithItsApp = "This instance does not have the app of some of these now. They count when it does."

// hintOf is what an effect in words has to be read with, "" for nothing. What is
// taken away does not come back with its app, so only what is given has one.
func hintOf(effect map[string]any) string {
	for _, one := range effect["gains"].([]map[string]any) {
		if one["here"] == false {
			return countsWithItsApp
		}
	}
	return ""
}

func outcomeInWords(outcome memql.RoleOutcome) map[string]any {
	words := declaredPermissions()
	only := make([]map[string]any, len(outcome.OnlyThis))
	for i, one := range outcome.OnlyThis {
		only[i] = map[string]any{"userId": one.ID, "name": one.Name}
	}
	message := ""
	if len(outcome.Same) > 0 {
		names := make([]string, len(outcome.Same))
		for i, role := range outcome.Same {
			names[i] = "“" + role.Name + "”"
		}
		message = fmt.Sprintf("Exactly the same permissions are in the role %s. You can use that one instead.", strings.Join(names, " and "))
	}
	return map[string]any{
		"ok": true, "code": "", "message": message, "about": []string{}, "role": roleInWords(outcome.Role, words), "sameAs": rolesInWords(outcome.Same),
		"people": effectsInWords(outcome.People), "stayed": append([]string{}, outcome.Stayed...), "onlyThisRole": only, "invitations": outcome.Invitations, "needsReplacement": outcome.NeedsReplacement(), "revision": outcome.Revision,
	}
}

func roleNodes(answer map[string]any) []memorynodes.MemoryNode {
	payload, _ := json.Marshal(answer)
	return []memorynodes.MemoryNode{{
		ID: "integration:rbac:roles", Concept: "integration:rbac:roles", Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), Payload: payload,
	}}
}
