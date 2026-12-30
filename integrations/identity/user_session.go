package identity

import (
	"context"
	"errors"
	"fmt"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/memql"
)

// handleRevokeUserSession ends one sign-in session of a person, through the
// administrators' gate and audit trail (adminops.RevokeUserSession). The reason
// recorded with the end is the gate's own, so it is no argument.
//
// What the gate refuses leaves as a memql.BuiltinRefusal under the reason its
// audit event records, so the caller can tell why. What fails on the node
// leaves as any other error.
func (i *IdentityIntegration) handleRevokeUserSession(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	if err := inTheirOwnSession(ctx); err != nil {
		return nil, err
	}
	service, err := i.adminService("revokeUserSession")
	if err != nil {
		return nil, err
	}
	for key := range args {
		if key != "sessionId" {
			return nil, &memql.BuiltinRefusal{Status: adminops.CodeInvalidArgument, Code: "unsupported_argument",
				Sentence: fmt.Sprintf("identity.revokeUserSession: unsupported argument %q", key)}
		}
	}
	sessionID, _ := args["sessionId"].(string)
	result := service.RevokeUserSession(ctx, sessionID)
	if !result.OK {
		sentence := fmt.Sprintf("identity.revokeUserSession: %s (audit %s)", result.ErrorMessage, result.AuditEventId)
		if result.Reason == "" {
			return nil, errors.New(sentence)
		}
		return nil, &memql.BuiltinRefusal{Status: result.Code, Code: result.Reason, Sentence: sentence}
	}
	return appReplyNode("revokeUserSession", map[string]any{
		"ok":           true,
		"sessionId":    memql.BareShortId(sessionID),
		"alreadyEnded": result.Unchanged,
		"auditEventId": result.AuditEventId,
	}), nil
}
