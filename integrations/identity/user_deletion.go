package identity

import (
	"context"
	"errors"
	"fmt"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/memql"
)

// handleCancelUserDeletion calls off the pending deletion of a person's
// account, through the administrators' gate and audit trail
// (adminops.CancelUserDeletion). What the gate refuses and what fails on the
// node leave as they do when a session is ended (handleRevokeUserSession).
func (i *IdentityIntegration) handleCancelUserDeletion(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	if err := inTheirOwnSession(ctx); err != nil {
		return nil, err
	}
	service, err := i.adminService("cancelUserDeletion")
	if err != nil {
		return nil, err
	}
	for key := range args {
		if key != "userId" {
			return nil, &memql.BuiltinRefusal{Status: adminops.CodeInvalidArgument, Code: "unsupported_argument",
				Sentence: fmt.Sprintf("identity.cancelUserDeletion: unsupported argument %q", key)}
		}
	}
	userID, _ := args["userId"].(string)
	result := service.CancelUserDeletion(ctx, userID)
	if !result.OK {
		sentence := fmt.Sprintf("identity.cancelUserDeletion: %s (audit %s)", result.ErrorMessage, result.AuditEventId)
		if result.Reason == "" {
			return nil, errors.New(sentence)
		}
		return nil, &memql.BuiltinRefusal{Status: result.Code, Code: result.Reason, Sentence: sentence}
	}
	return appReplyNode("cancelUserDeletion", map[string]any{
		"ok":           true,
		"userId":       memql.BareShortId(userID),
		"auditEventId": result.AuditEventId,
	}), nil
}
