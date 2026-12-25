package identity

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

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
	return appReplyNode(name, map[string]any{
		"invitationId": result.InvitationID,
		"expires":      result.InvitationExpiresAt.UTC().Format(time.RFC3339),
		"given":        result.InvitationGiven,
	}), nil
}

func (i *IdentityIntegration) handlePersonInviteCheck(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	const name = "personInviteCheck"
	if _, err := i.invites(ctx, name, args, (*adminops.Service).CheckInvitation); err != nil {
		return nil, err
	}
	return appReplyNode(name, map[string]any{"ok": true}), nil
}

// invites is whether somebody is invited or could be, by the same inputs.
func (i *IdentityIntegration) invites(ctx context.Context, name string, args map[string]any, how func(*adminops.Service, context.Context, adminops.PersonInvitation) adminops.Result) (adminops.Result, error) {
	service, in, err := i.personCall(name, args, "email", "role", "accountId", "groupId")
	if err != nil {
		return adminops.Result{}, err
	}
	result := how(service, ctx, adminops.PersonInvitation{Email: in["email"], Role: in["role"], AccountId: in["accountId"], GroupId: in["groupId"]})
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
			return nil, nil, &memql.BuiltinRefusal{Status: adminops.CodeInvalidArgument, Code: "unsupported_argument",
				Sentence: fmt.Sprintf("identity.%s: unsupported argument %q", name, key)}
		}
		in[key] = value
	}
	return i.admin, in, nil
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
