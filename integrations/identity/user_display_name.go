package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	componentIdentity "github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/memql"
)

// The ordinary integration factory supplies the engine on every node. Reuse
// the admin service's authority and audit path instead of exposing a general
// identity mutation or borrowing a server actor for the whole call.
//
// That the caller's rights could not be read leaves as a memql.BuiltinRefusal,
// so they are told to try again. Whatever else stops the call leaves as an error.
func (i *IdentityIntegration) handleSetUserDisplayName(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	if err := inTheirOwnSession(ctx); err != nil {
		return nil, err
	}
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
		sentence := fmt.Sprintf("identity.setUserDisplayName: %s (audit %s)", result.ErrorMessage, result.AuditEventId)
		if result.Code == adminops.CodeUnavailable {
			return nil, &memql.BuiltinRefusal{Status: result.Code, Code: result.Reason, Sentence: sentence}
		}
		return nil, errors.New(sentence)
	}
	return appReplyNode("setUserDisplayName", map[string]any{
		"ok":           true,
		"userId":       memql.BareShortId(strings.TrimSpace(userID)),
		"displayName":  strings.TrimSpace(displayName),
		"auditEventId": result.AuditEventId,
	}), nil
}

// inTheirOwnSession refuses, where places decide, whoever is not somebody signed in as
// themselves: a connection, a token, a badge or a machine changes nobody and moves nobody's
// rows. The operator credential and a cluster whose sign-in is turned off do, since they are
// there for when nobody can sign in.
func inTheirOwnSession(ctx context.Context) error {
	if !auth.PlacesDecide() {
		return nil
	}
	if ac, _ := auth.AccessFromContext(ctx); ac != nil && auth.ServerMadeClusterOwner(ctx, ac.UserId) {
		return nil
	}
	_, err := auth.RequirePersonSession(ctx)
	return err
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
