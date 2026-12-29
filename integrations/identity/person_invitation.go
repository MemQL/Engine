package identity

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/memql"
)

// person_invitation.go -- personInvite, personInviteCheck and personInvitationCallOff, for
// the apps of the instance. Who may, and where the link of an invitation goes, is
// component/identity/adminops, person_invitation.go. No answer here has the link.

func (i *IdentityIntegration) handlePersonInvite(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	const name = "personInvite"
	result, err := i.invites(ctx, name, args, (*adminops.Service).InvitePerson)
	if err != nil {
		return nil, err
	}
	answer := map[string]any{
		"invitationId": result.InvitationID,
		"expires":      result.InvitationExpiresAt.UTC().Format(time.RFC3339),
		"given":        result.InvitationGiven,
	}
	if auth.PlacesDecide() {
		answer["roles"] = rolesInWords(result.InvitationRoles, false)
	}
	return appReplyNode(name, answer), nil
}

func (i *IdentityIntegration) handlePersonInviteCheck(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	const name = "personInviteCheck"
	result, err := i.invites(ctx, name, args, (*adminops.Service).CheckInvitation)
	if err != nil {
		return nil, err
	}
	answer := map[string]any{"ok": true}
	if auth.PlacesDecide() {
		answer["roles"] = rolesInWords(result.InvitationRoles, true)
		answer["approval"] = adminops.RolesForApproval(result.InvitationRoles)
	}
	return appReplyNode(name, answer), nil
}

// rolesInWords is the roles of an invitation for an app, and with holds each permission that
// they hold in the words of its app. One that no app here declares gives nothing and has none.
func rolesInWords(roles []memql.TeamRole, holds bool) []map[string]any {
	out := make([]map[string]any, len(roles))
	for i, role := range roles {
		out[i] = map[string]any{"roleId": role.ID, "name": role.Name}
		if holds {
			out[i]["permissions"] = memql.PermissionsInWords(role.Permissions)
		}
	}
	return out
}

// invites is whether somebody is invited or could be, by the same inputs.
func (i *IdentityIntegration) invites(ctx context.Context, name string, args map[string]any, how func(*adminops.Service, context.Context, adminops.PersonInvitation) adminops.Result) (adminops.Result, error) {
	var roles []string
	args = maps.Clone(args)
	if list, given := args["roleIds"].([]any); given {
		for _, one := range list {
			role, isText := one.(string)
			if !isText {
				return adminops.Result{}, unsupported(name, "roleIds")
			}
			roles = append(roles, role)
		}
		delete(args, "roleIds")
	}
	if args["roleIds"] == nil {
		delete(args, "roleIds")
	}
	service, in, err := i.personCall(name, args, "email", "role", "accountId", "groupId")
	if err != nil {
		return adminops.Result{}, err
	}
	result := how(service, ctx, adminops.PersonInvitation{Email: in["email"], Role: in["role"], AccountId: in["accountId"], GroupId: in["groupId"], RoleIds: roles})
	if !result.OK {
		return result, refusedBy(name, result)
	}
	return result, nil
}

func (i *IdentityIntegration) handlePersonInvitationCallOff(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	const name = "personInvitationCallOff"
	service, in, err := i.personCall(name, args, "invitationId")
	if err != nil {
		return nil, err
	}
	result := service.CallOffInvitation(ctx, in["invitationId"])
	if !result.OK {
		return nil, refusedBy(name, result)
	}
	return appReplyNode(name, map[string]any{"ok": true, "invitationId": memql.BareShortId(in["invitationId"])}), nil
}

// personCall is the node's own service, and the inputs of a call by their names. Any other
// input, and one that is no text, is refused.
func (i *IdentityIntegration) personCall(name string, args map[string]any, takes ...string) (*adminops.Service, map[string]string, error) {
	if i == nil || i.admin == nil {
		return nil, nil, fmt.Errorf("identity.%s: this node was given no service to do it with", name)
	}
	in := map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(args)) {
		value, isText := args[key].(string)
		if !slices.Contains(takes, key) || !isText && args[key] != nil {
			return nil, nil, unsupported(name, key)
		}
		in[key] = value
	}
	return i.admin, in, nil
}

func unsupported(name, argument string) error {
	return &memql.BuiltinRefusal{Status: adminops.CodeInvalidArgument, Code: "unsupported_argument",
		Sentence: fmt.Sprintf("identity.%s: unsupported argument %q", name, argument)}
}

// refusedBy is what became of a call that was not done: a refusal with its reason, or the
// node's own failure, which has none.
func refusedBy(name string, result adminops.Result) error {
	sentence := fmt.Sprintf("identity.%s: %s", name, result.ErrorMessage)
	if result.AuditEventId != "" {
		sentence += fmt.Sprintf(" (audit %s)", result.AuditEventId)
	}
	if result.Reason == "" {
		return errors.New(sentence)
	}
	return &memql.BuiltinRefusal{Status: result.Code, Code: result.Reason, Sentence: sentence}
}
