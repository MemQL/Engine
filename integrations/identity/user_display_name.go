package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	componentIdentity "github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/memql"
)

// The ordinary integration factory supplies the engine on every node. Reuse
// the admin service's authority and audit path instead of exposing a general
// identity mutation or borrowing a server actor for the whole call.
func (i *IdentityIntegration) handleSetUserDisplayName(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	service, err := i.adminService("setUserDisplayName")
	if err != nil {
		return nil, err
	}
	for key := range args {
		if key != "userId" && key != "displayName" {
			return nil, fmt.Errorf("identity.setUserDisplayName: unsupported argument %q", key)
		}
	}
	userID, _ := args["userId"].(string)
	displayName, _ := args["displayName"].(string)
	result := service.SetUserDisplayName(ctx, userID, displayName)
	if !result.OK {
		return nil, fmt.Errorf("identity.setUserDisplayName: %s (audit %s)", result.ErrorMessage, result.AuditEventId)
	}
	return appReplyNode("setUserDisplayName", map[string]any{
		"ok":           true,
		"userId":       memql.BareShortId(strings.TrimSpace(userID)),
		"displayName":  strings.TrimSpace(displayName),
		"auditEventId": result.AuditEventId,
	}), nil
}

// adminService is the administrators' gate and audit trail over this node's
// engine, for the capability named.
func (i *IdentityIntegration) adminService(capability string) (*adminops.Service, error) {
	if i == nil || i.engine == nil {
		return nil, fmt.Errorf("identity.%s: engine unavailable", capability)
	}
	return adminops.New(&adminops.Service{
		Engine: i.engine,
		Logger: i.logger,
		Audit: &componentIdentity.SlogAuditLogger{
			Logger: i.logger,
			DB:     &componentIdentity.EngineAuditSink{Engine: i.engine, Logger: i.logger},
		},
	})
}

// appReplyNode is the one shape a capability here answers, keyed the way the
// SDK unwraps a builtin's reply.
func appReplyNode(name string, payload map[string]any) []memorynodes.MemoryNode {
	raw, err := json.Marshal(payload)
	if err != nil {
		raw = []byte(`{}`)
	}
	return []memorynodes.MemoryNode{{
		ID:      name,
		Concept: "integration:identity:" + name,
		Type:    memorynodes.NodeTypeObject,
		Payload: raw,
	}}
}
