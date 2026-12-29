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
	TeamRoles(ctx context.Context) ([]memql.RoleInUse, error)
	CheckRoles(ctx context.Context, asker string, change memql.RoleChange) (memql.RoleOutcome, error)
	ChangeRoles(ctx context.Context, saver string, change memql.RoleChange) (memql.RoleOutcome, error)
	GiveRoles(ctx context.Context, saver, userID string, roles []string, revision string) (memql.TickedPerson, string, error)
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
	all, err := keeper.TeamRoles(ctx)
	if err != nil {
		return nil, err
	}
	words := declaredPermissions()
	roles := make([]map[string]any, len(all))
	for i, role := range all {
		roles[i] = roleInWords(role.TeamRole, words)
		roles[i]["people"], roles[i]["sameAs"] = peopleInWords(role.People), rolesInWords(role.Same)
	}
	answer := map[string]any{"ok": true, "code": "", "message": "", "about": []string{}, "mayChange": blocked == nil, "roles": roles}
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
		if change.Permissions, err = permissionsIn(args); err != nil {
			return roleRefusedOr(err)
		}
	}
	outcome, err := keeper.CheckRoles(ctx, subject.UserId, change)
	if err != nil {
		return roleRefusedOr(err)
	}
	return roleNodes(outcomeInWords(outcome)), nil
}

func (i *Integration) handleRoleSave(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	permissions, unsaid := permissionsIn(args)
	return i.changeRole(ctx, memql.RoleChange{
		Does: memql.RoleSaved, Role: roleArg(args, "roleId"), Name: stringArg(args, "name"), Permissions: permissions, Revision: stringArg(args, "revision"),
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

// changeRole makes a change in the caller's own session. unsaid is why the call is none.
func (i *Integration) changeRole(ctx context.Context, change memql.RoleChange, unsaid error) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.roles(ctx)
	if err != nil {
		return nil, err
	}
	saver, err := componentAuth.RequirePersonSession(ctx)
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

func (i *Integration) handlePersonRolesSet(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.roles(ctx)
	if err != nil {
		return nil, err
	}
	saver, err := componentAuth.RequirePersonSession(ctx)
	if err != nil {
		return nil, err
	}
	roles, ok := namesIn(args["roleIds"])
	if !ok {
		return roleRefusedOr(&memql.RoleRefusal{Code: "roles_invalid", Message: "Say which roles this person is to have."})
	}
	for i := range roles {
		roles[i] = bareRole(roles[i])
	}
	after, revision, err := keeper.GiveRoles(ctx, saver, stringArg(args, "userId"), roles, stringArg(args, "revision"))
	if err != nil {
		return roleRefusedOr(err)
	}
	return roleNodes(map[string]any{
		"ok": true, "code": "", "message": "", "about": []string{}, "userId": after.ID, "roles": rolesInWords(after.Roles), "rolesRevision": revision,
	}), nil
}

// permissionsIn is the list of permissions that a role is to have, and a refusal where the
// call has none.
func permissionsIn(args map[string]any) ([]string, error) {
	permissions, ok := namesIn(args["permissions"])
	if !ok {
		return nil, &memql.RoleRefusal{Code: "role_invalid", Message: "Say which permissions the role is to have."}
	}
	return permissions, nil
}

// roleArg is the bare id of the role that an argument names, in either spelling.
func roleArg(args map[string]any, name string) string { return bareRole(stringArg(args, name)) }

func bareRole(id string) string {
	return strings.TrimPrefix(strings.TrimSpace(id), "v1:rbac:permissionSet:")
}

func roleRefusedOr(err error) ([]memorynodes.MemoryNode, error) {
	var no *memql.RoleRefusal
	if errors.As(err, &no) {
		return roleNodes(map[string]any{"ok": false, "code": no.Code, "message": no.Message, "about": append([]string{}, no.About...)}), nil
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

func permissionsInWords(names []string, words map[string]componentAuth.Permission) []map[string]any {
	out := make([]map[string]any, len(names))
	for i, name := range names {
		app, _, _ := strings.Cut(name, "/")
		out[i] = map[string]any{"permission": name, "app": app, "says": words[name].Says}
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

func outcomeInWords(outcome memql.RoleOutcome) map[string]any {
	words := declaredPermissions()
	people, only := make([]map[string]any, len(outcome.People)), make([]map[string]any, len(outcome.OnlyThis))
	for i, one := range outcome.People {
		people[i] = map[string]any{"userId": one.ID, "name": one.Name, "gains": permissionsInWords(one.Gains, words), "loses": permissionsInWords(one.Loses, words)}
	}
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
		"people": people, "onlyThisRole": only, "invitations": outcome.Invitations, "needsReplacement": outcome.NeedsReplacement(), "revision": outcome.Revision,
	}
}

func roleNodes(answer map[string]any) []memorynodes.MemoryNode {
	payload, _ := json.Marshal(answer)
	return []memorynodes.MemoryNode{{
		ID: "integration:rbac:roles", Concept: "integration:rbac:roles", Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), Payload: payload,
	}}
}
