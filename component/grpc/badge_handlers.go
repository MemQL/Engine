package memql

// The stream messages that register and end an operator badge.
//
// The GRANT exchange (badge id -> short-lived class="badge" operator
// token) is NOT here -- it lives on the identity HTTP surface
// (POST /auth/badge/grant), because minting requires the identity
// node's signing keys.
//
// Who may register a badge for whom, the row, and the audit event are
// component/identity/adminops' (badges.go). This file is the envelope: the
// number arrives once in the request (over the TLS stream) and never echoes
// back.

import (
	"context"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// handleCreateBadge registers a badge for the caller, or for the person the
// message names when the caller manages them.
func (s *streamSession) handleCreateBadge(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.CreateBadgeMsg) error {
	if msg == nil {
		return nil
	}
	result := &memqlv1.CreateBadgeResult{ErrorCode: "unavailable", ErrorMessage: "this node has no identity service wired"}
	if svc := s.service.identityAdminHandler; svc != nil {
		registered, res := svc.RegisterBadge(s.badgeCaller(), adminops.BadgeRegistration{
			BadgeId:     msg.GetBadgeId(),
			Label:       msg.GetLabel(),
			OwnerUserId: msg.GetOwnerUserId(),
		})
		result = &memqlv1.CreateBadgeResult{
			Success:      res.OK,
			IdentityId:   registered.IdentityId,
			OwnerUserId:  registered.OwnerUserId,
			ErrorCode:    badgeErrorCode(res),
			ErrorMessage: res.ErrorMessage,
		}
	}
	result.RequestId = s.normalizeRequestId(envelope, msg.GetRequestId())
	return s.sendServerMessage(envelope.GetMessageId(), &memqlv1.MemqlServerMessage{
		Payload: &memqlv1.MemqlServerMessage_CreateBadgeResult{CreateBadgeResult: result},
	})
}

// handleRevokeBadge ends a badge of the caller's, or of somebody they manage.
func (s *streamSession) handleRevokeBadge(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.RevokeBadgeMsg) error {
	if msg == nil {
		return nil
	}
	result := &memqlv1.RevokeBadgeResult{ErrorCode: "unavailable", ErrorMessage: "this node has no identity service wired"}
	if svc := s.service.identityAdminHandler; svc != nil {
		res := svc.EndBadge(s.badgeCaller(), msg.GetIdentityId())
		result = &memqlv1.RevokeBadgeResult{
			Success:      res.OK,
			ErrorCode:    badgeErrorCode(res),
			ErrorMessage: res.ErrorMessage,
		}
	}
	result.RequestId = s.normalizeRequestId(envelope, msg.GetRequestId())
	return s.sendServerMessage(envelope.GetMessageId(), &memqlv1.MemqlServerMessage{
		Payload: &memqlv1.MemqlServerMessage_RevokeBadgeResult{RevokeBadgeResult: result},
	})
}

// badgeCaller is the context the operations read the caller and, for the audit
// event, the address they called from.
func (s *streamSession) badgeCaller() context.Context {
	ctx := s.stream.Context()
	if ac := s.ensureAccess(ctx); ac != nil {
		ctx = s.bindCaller(ctx, ac)
	}
	return adminops.ContextWithSourceIP(ctx, streamSourceAddress(ctx))
}

// badgeErrorCode maps adminops' canonical gRPC codes onto the string codes the
// two replies carry. Empty on success.
func badgeErrorCode(res adminops.Result) string {
	switch res.Code {
	case adminops.CodeOK:
		return ""
	case adminops.CodeUnauthenticated:
		return "unauthenticated"
	case adminops.CodeInvalidArgument:
		return "bad_request"
	case adminops.CodePermissionDenied:
		if res.Reason == memqlengine.ErrNoPlace.Code {
			return res.Reason
		}
		return "permission_denied"
	case adminops.CodeNotFound:
		return "not_found"
	case adminops.CodeAlreadyExists:
		return "already_registered"
	case adminops.CodeFailedPrecondition, adminops.CodeUnavailable:
		if res.Reason == memqlengine.ErrOwnAddressNotShown.Code {
			return res.Reason // they came in by a link, and sign in by email or through the directory first
		}
		// What had to be read first could not be: the registered badges, who
		// owns the organization, or which client accounts the person is in.
		return "lookup_failed"
	case adminops.CodeInternal:
		return "persist_failed"
	default:
		return "internal"
	}
}
